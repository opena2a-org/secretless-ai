/**
 * .env file importer — parse and import secrets from .env files.
 *
 * Supports KEY=VALUE, quoted values, comments, blank lines, and `export` prefix.
 * Does NOT expand $VAR references (keep it simple).
 */

import * as fs from 'fs';
import * as path from 'path';
import { SecretStore } from './secret-store';
import type { SecretStoreOptions } from './secret-store';
import { repositoryProjectNote } from './backends/gcp-project';

/** Known .env file names to auto-detect. */
const ENV_FILE_NAMES = [
  '.env',
  '.env.local',
  '.env.development',
  '.env.production',
  '.env.staging',
];

export interface EnvEntry {
  name: string;
  value: string;
}

/**
 * Parse a .env file content into key-value pairs.
 *
 * Handles:
 * - KEY=VALUE (basic)
 * - KEY="VALUE" and KEY='VALUE' (strips quotes)
 * - # comments and blank lines (skipped)
 * - export KEY=VALUE (strips export prefix)
 * - Does NOT expand $VAR references
 */
export function parseEnvFile(content: string): EnvEntry[] {
  const entries: EnvEntry[] = [];
  const lines = content.split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trim();

    // Skip empty lines and comments
    if (!line || line.startsWith('#')) continue;

    // Strip optional 'export ' prefix
    const stripped = line.startsWith('export ')
      ? line.slice(7).trim()
      : line;

    // Find first = sign
    const eqIdx = stripped.indexOf('=');
    if (eqIdx === -1) continue;

    const name = stripped.slice(0, eqIdx).trim();
    if (!name) continue;

    let value = stripped.slice(eqIdx + 1).trim();

    // Strip surrounding quotes
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }

    // Strip inline comment (only for unquoted values)
    // For quoted values, the comment would be inside the quotes if present
    if (!stripped.slice(eqIdx + 1).trim().startsWith('"') &&
        !stripped.slice(eqIdx + 1).trim().startsWith("'")) {
      const commentIdx = value.indexOf(' #');
      if (commentIdx !== -1) {
        value = value.slice(0, commentIdx).trim();
      }
    }

    entries.push({ name, value });
  }

  return entries;
}

/**
 * Values a template puts where a secret goes, each matched against the whole
 * value. A word such as `todo` or `xxx` inside a longer value says nothing
 * about it: a real password can hold one, and leaving a real secret out of the
 * store is worse than storing a placeholder.
 */
const PLACEHOLDER_VALUES: RegExp[] = [
  /^(?:placeholder_key|placeholder|changeme|change_me|replace_me|todo)$/i,
  /^your_[a-z0-9_-]+_here$/i,
  /^<[^<>]+>$/,
  /^x{3,}$/i,
];

/** Whether the entire value is a placeholder. When unsure, it is not. */
function isPlaceholderValue(value: string): boolean {
  return PLACEHOLDER_VALUES.some((pattern) => pattern.test(value));
}

export interface ImportResult {
  imported: number;
  skipped: number;
  entries: string[];
}

export interface ImportEnvOptions extends SecretStoreOptions {
  /**
   * Called once before the first write with the line naming the GCP project
   * the entries go to when this repository's .secretless named it, so the
   * caller can print it before anything is written (#177). Not called when
   * the file holds nothing to write, nor for any other destination.
   */
  beforeWrite?: (projectNote: string) => void;
}

/**
 * A file's import stopped at an entry after earlier entries were stored.
 *
 * The message is the store's own. `partial` is what the store took before the
 * stop, so no caller has to treat a failed import as one that stored nothing.
 */
export class EnvImportError extends Error {
  constructor(
    /** What the store threw. */
    readonly reason: unknown,
    /** The entries stored before the stop. */
    readonly partial: ImportResult,
    /** The name of the entry the import stopped at; it and those after it were not stored. */
    readonly stoppedAt: string,
  ) {
    super(reason instanceof Error ? reason.message : String(reason));
    this.name = 'EnvImportError';
  }
}

/** One stored entry, told to the caller that asked. The value never leaves this module. */
type OnStored = (name: string, value: string) => void;

async function importEntries(
  filePath: string,
  options: ImportEnvOptions | undefined,
  onStored?: OnStored,
  /** When given, an entry whose whole value is a placeholder is not stored, and its name is passed here. */
  onPlaceholder?: (name: string) => void,
): Promise<ImportResult> {
  const content = fs.readFileSync(filePath, 'utf-8');
  const entries = parseEnvFile(content);
  const store = new SecretStore(options);

  let imported = 0;
  let skipped = 0;
  const names: string[] = [];

  for (const entry of entries) {
    // Validate name is safe for storage
    if (!/^[a-zA-Z0-9_-]+$/.test(entry.name)) {
      skipped++;
      continue;
    }

    if (onPlaceholder && isPlaceholderValue(entry.value)) {
      onPlaceholder(entry.name);
      continue;
    }

    try {
      if (imported === 0) {
        const projectNote = repositoryProjectNote(store.backendName);
        if (projectNote) options?.beforeWrite?.(projectNote);
      }
      await store.setSecret(entry.name, entry.value);
    } catch (err) {
      // Nothing stored yet: the store's error as it is. Otherwise the same
      // message, with what was stored before it.
      if (imported === 0) throw err;
      throw new EnvImportError(err, { imported, skipped, entries: names }, entry.name);
    }
    imported++;
    names.push(entry.name);
    onStored?.(entry.name, entry.value);
  }

  return { imported, skipped, entries: names };
}

/**
 * Import secrets from a .env file into the secret store.
 *
 * Throws `EnvImportError` when an entry fails after earlier ones were stored.
 */
export async function importEnvFile(
  filePath: string,
  options?: ImportEnvOptions,
): Promise<ImportResult> {
  return importEntries(filePath, options);
}

/** What importing one of several files did, and what the store holds of it afterwards. */
export interface FileImport extends ImportResult {
  /** The path as it was given. */
  file: string;
  /** The message of the error that stopped this file. `imported` and `entries` are what was stored before it. */
  error?: string;
  /** With `error` after at least one stored entry: the entry the file stopped at. It and those after it were not stored. */
  stoppedAt?: string;
  /**
   * Names this file stored whose value here is not the one the store holds
   * after the run. The store keeps one value per name, so a later line or a
   * later file with another value replaced it. `by` is the file whose value
   * the store holds.
   */
  replaced: Array<{ name: string; by: string }>;
  /**
   * Names not stored because their whole value is a placeholder, in file
   * order. Empty unless `skipPlaceholders` was set. `skipped` does not count
   * them.
   */
  placeholders: string[];
}

export interface ImportEnvFilesOptions extends ImportEnvOptions {
  /** Leave out an entry whose whole value is a placeholder, such as `changeme`. Off by default. */
  skipPlaceholders?: boolean;
}

/**
 * Import several .env files into the one store, in order.
 *
 * A file that fails does not stop the others. Each result says what the file
 * stored and which of those names the store now holds another value for, so
 * a caller can say which lines are safe to delete and which are not.
 */
export async function importEnvFiles(
  files: string[],
  options?: ImportEnvFilesOptions,
): Promise<FileImport[]> {
  const results: FileImport[] = [];
  const writes: Array<{ at: number; name: string; value: string }> = [];

  for (const file of files) {
    const at = results.length;
    const placeholders: string[] = [];
    try {
      const result = await importEntries(
        file,
        options,
        (name, value) => writes.push({ at, name, value }),
        options?.skipPlaceholders ? (name) => placeholders.push(name) : undefined,
      );
      results.push({ file, ...result, replaced: [], placeholders });
    } catch (err) {
      const error = err instanceof Error ? err.message : String(err);
      if (err instanceof EnvImportError) {
        results.push({ file, ...err.partial, error, stoppedAt: err.stoppedAt, replaced: [], placeholders });
      } else {
        results.push({ file, imported: 0, skipped: 0, entries: [], error, replaced: [], placeholders });
      }
    }
  }

  // The last write of a name is what the store holds.
  const held = new Map<string, { at: number; value: string }>();
  for (const write of writes) held.set(write.name, write);
  for (const write of writes) {
    const last = held.get(write.name)!;
    if (last.value === write.value) continue;
    const replaced = results[write.at].replaced;
    if (!replaced.some((r) => r.name === write.name)) {
      replaced.push({ name: write.name, by: results[last.at].file });
    }
  }
  return results;
}

/**
 * Detect .env files in the given directory.
 * Returns absolute paths to existing .env files.
 */
export function detectEnvFiles(dir: string): string[] {
  const found: string[] = [];
  for (const name of ENV_FILE_NAMES) {
    const fullPath = path.join(dir, name);
    if (fs.existsSync(fullPath)) {
      found.push(fullPath);
    }
  }
  return found;
}
