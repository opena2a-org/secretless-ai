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
import { KNOWN_EXAMPLE_KEYS, PLACEHOLDER_INDICATORS } from './patterns';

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

export interface ImportResult {
  imported: number;
  skipped: number;
  entries: string[];
  /** Names left out because their value is a placeholder; empty unless `skipPlaceholders`. */
  placeholders: string[];
}

/**
 * The value rule of the scanner's allowlist (`isKnownExample` in scan.ts, and
 * the prompt check): a documented example key, a value holding one of
 * `PLACEHOLDER_INDICATORS`, or a long run of very few distinct characters.
 */
function isPlaceholderValue(value: string): boolean {
  if (KNOWN_EXAMPLE_KEYS.has(value)) return true;
  const lower = value.toLowerCase();
  if (PLACEHOLDER_INDICATORS.some((p) => lower.includes(p))) return true;
  return value.length >= 20 && new Set(value).size <= 6;
}

export interface ImportEnvOptions extends SecretStoreOptions {
  /**
   * Called once before the first write with the line naming the GCP project
   * the entries go to when this repository's .secretless named it, so the
   * caller can print it before anything is written (#177). Not called when
   * the file holds nothing to write, nor for any other destination.
   */
  beforeWrite?: (projectNote: string) => void;
  /**
   * Leave out an entry whose value is a placeholder (`your-api-key`,
   * `PLACEHOLDER_KEY`) and name it in the result. `import --detect` sets it:
   * it reads files the user did not name, where a template's entry is not a
   * secret. Off by default, so `import <file>` stores every entry.
   */
  skipPlaceholders?: boolean;
}

/**
 * Import secrets from a .env file into the secret store.
 */
export async function importEnvFile(
  filePath: string,
  options?: ImportEnvOptions,
): Promise<ImportResult> {
  const content = fs.readFileSync(filePath, 'utf-8');
  const entries = parseEnvFile(content);
  const store = new SecretStore(options);

  let imported = 0;
  let skipped = 0;
  const names: string[] = [];
  const placeholders: string[] = [];

  for (const entry of entries) {
    // Validate name is safe for storage
    if (!/^[a-zA-Z0-9_-]+$/.test(entry.name)) {
      skipped++;
      continue;
    }

    if (options?.skipPlaceholders && isPlaceholderValue(entry.value)) {
      placeholders.push(entry.name);
      continue;
    }

    if (imported === 0) {
      const projectNote = repositoryProjectNote(store.backendName);
      if (projectNote) options?.beforeWrite?.(projectNote);
    }
    await store.setSecret(entry.name, entry.value);
    imported++;
    names.push(entry.name);
  }

  return { imported, skipped, entries: names, placeholders };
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
