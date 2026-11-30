/**
 * Backend configuration manager.
 *
 * Reads and writes the user's backend preference from ~/.secretless-ai/config.json.
 * Resolution priority: explicit CLI flag > config file > default ('local').
 */

import * as fs from 'fs';
import * as path from 'path';
import { escapeForDisplay } from '../display-safe';
import { readWrapperVersion } from '../mcp/wrapper-version';

/** Writable backend types that can be selected by the user. */
export type SelectableBackendType = 'local' | 'keychain' | '1password' | 'vault' | 'gcp-sm';

const CONFIG_FILENAME = 'config.json';
const DEFAULT_BACKEND: SelectableBackendType = 'local';

/** The backends this version implements, in the order they are listed to a user. */
export const SUPPORTED_BACKENDS: readonly SelectableBackendType[] = ['local', 'keychain', '1password', 'vault', 'gcp-sm'];

let installed: string | undefined;

/**
 * This installed version of secretless-ai, read when first asked. Not a
 * `require` of package.json: the wrapper's standalone copy of `dist/` that
 * protect-mcp installs has none above it, and records its version in
 * wrapper-version.json beside it (readWrapperVersion).
 */
function installedVersion(): string {
  installed ??= readWrapperVersion(path.join(__dirname, '..'));
  return installed;
}

function isSelectable(value: unknown): value is SelectableBackendType {
  return typeof value === 'string' && (SUPPORTED_BACKENDS as readonly string[]).includes(value);
}

/** Default cache TTL: 5 minutes (in seconds). */
export const DEFAULT_CACHE_TTL_SECONDS = 300;

interface SecretlessConfig {
  /** A backend this version implements, or a name another version wrote. */
  backend?: SelectableBackendType | string;
  /** Cache TTL in seconds. 0 = disabled. Default: 300 (5 minutes). */
  cacheTtl?: number;
}

function configDir(): string {
  const home = process.env.HOME ?? process.env.USERPROFILE ?? '/tmp';
  return path.join(home, '.secretless-ai');
}

function configPath(): string {
  return path.join(configDir(), CONFIG_FILENAME);
}

/** The config file as `~/...` when it is under the home directory. */
function shownConfigPath(): string {
  const home = process.env.HOME ?? process.env.USERPROFILE ?? '/tmp';
  const fp = configPath();
  return fp.startsWith(home + path.sep) ? `~${fp.slice(home.length)}` : fp;
}

/** The user config file the backend preference is read from. */
export function backendConfigPath(): string {
  return configPath();
}

/**
 * What the config file says about the backend.
 *
 * `none`: no file, no `backend` key, or a file that cannot be parsed.
 * `supported`: a backend this version implements.
 * `unsupported`: a `backend` this version does not implement, such as a name
 * a later version wrote. It is never read as "none": that turned a store the
 * user chose into the local default, and a secret was written where nothing
 * reads it (#182).
 */
export type ConfiguredBackend =
  | { kind: 'none' }
  | { kind: 'supported'; type: SelectableBackendType }
  | { kind: 'unsupported'; name: string };

/** Read the backend the config file names. File reads only. */
export function readConfiguredBackend(): ConfiguredBackend {
  let config: SecretlessConfig;
  try {
    const parsed = JSON.parse(fs.readFileSync(configPath(), 'utf-8')) as unknown;
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return { kind: 'none' };
    config = parsed as SecretlessConfig;
  } catch {
    return { kind: 'none' };
  }
  const backend: unknown = config.backend;
  if (backend === undefined) return { kind: 'none' };
  if (isSelectable(backend)) return { kind: 'supported', type: backend };
  return { kind: 'unsupported', name: typeof backend === 'string' ? backend : JSON.stringify(backend) };
}

/**
 * Read the current backend configuration. Returns undefined if no config file
 * exists or it names no backend. A config naming a backend this version does
 * not implement throws `UnsupportedBackendError`.
 */
export function readBackendConfig(): SelectableBackendType | undefined {
  const configured = readConfiguredBackend();
  if (configured.kind === 'unsupported') throw new UnsupportedBackendError(configured.name);
  return configured.kind === 'supported' ? configured.type : undefined;
}

/** `unsupported by secretless-ai <version>`, the words `status` shows a backend with. */
export function unsupportedByLabel(): string {
  return `unsupported by secretless-ai ${installedVersion()}`;
}

/** `<name> (unsupported by secretless-ai <version>)`, the name escaped for a terminal. */
export function describeUnsupportedBackend(name: string): string {
  return `${escapeForDisplay(name)} (${unsupportedByLabel()})`;
}

/**
 * The config names a backend this version does not implement. Every command
 * that reads or writes a secret refuses with it rather than use another store.
 */
export class UnsupportedBackendError extends Error {
  readonly backendName: string;
  readonly installedVersion: string;

  constructor(backendName: string) {
    const shown = escapeForDisplay(backendName);
    const supported = SUPPORTED_BACKENDS.join(', ');
    const version = installedVersion();
    super([
      `Configured backend "${shown}" is not supported by secretless-ai ${version}.`,
      '',
      `  ${escapeForDisplay(shownConfigPath())} names it.`,
      `  Versions:  installed ${version}, which supports ${supported}.`,
      `             First version that supports "${shown}": none up to ${version}; a later version may.`,
      '',
      '  Nothing was read from or written to any store. Secretless will not',
      '  silently use a different one, because a secret written to the wrong',
      '  store looks like success and is found by nothing.',
      '',
      `  Fix:     secretless-ai backend set <${SUPPORTED_BACKENDS.join('|')}>`,
      '  If a later version wrote this config, install it instead:',
      '  Fix:     npm install -g secretless-ai@latest',
    ].join('\n'));
    this.name = 'UnsupportedBackendError';
    this.backendName = backendName;
    this.installedVersion = version;
  }
}

/**
 * Read the existing config for a read-modify-write.
 *
 * "Missing" and "present but unparseable" are different answers and must not
 * collapse into the same `{}`. Starting fresh over a file we failed to parse
 * silently drops every sibling key — set the backend and `cacheTtl` is gone,
 * set the TTL and the backend reverts to `local`. For a tool that decides
 * where credentials get written, quietly resetting that choice is the same
 * class of defect as `init` clobbering settings.json (#122): a destructive
 * write reported as a success.
 *
 * Throws when the file exists and cannot be parsed. Callers surface the
 * message; nothing is written.
 */
function readConfigForUpdate(fp: string): SecretlessConfig {
  let raw: string;
  try {
    raw = fs.readFileSync(fp, 'utf-8');
  } catch {
    return {}; // No existing config — a fresh document is correct here.
  }

  if (raw.trim() === '') return {};

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `${fp} is not valid JSON, so it was left unchanged (${(err as Error).message}). `
      + `Fix or delete the file, then retry.`,
    );
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(
      `${fp} does not contain a JSON object, so it was left unchanged. `
      + `Fix or delete the file, then retry.`,
    );
  }

  return parsed as SecretlessConfig;
}

function writeConfig(fp: string, config: SecretlessConfig): void {
  const tmpPath = fp + '.tmp';
  fs.writeFileSync(tmpPath, JSON.stringify(config, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmpPath, fp);
}

/** Write the backend preference to the config file. */
export function writeBackendConfig(backend: SelectableBackendType): void {
  const dir = configDir();
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

  const fp = configPath();
  const config = readConfigForUpdate(fp);
  config.backend = backend;
  writeConfig(fp, config);
}

/**
 * Resolve which backend type to use.
 *
 * Priority: explicit flag > config file > default ('local'). A config naming
 * a backend this version does not implement throws `UnsupportedBackendError`
 * unless a flag names one it does: there is no default to fall back to.
 */
export function resolveBackendType(explicitFlag?: string): SelectableBackendType {
  if (isSelectable(explicitFlag)) {
    return explicitFlag;
  }
  return readBackendConfig() ?? DEFAULT_BACKEND;
}

/** Read the cache TTL from config (in seconds). Returns default if not set. */
export function readCacheTtl(): number {
  try {
    const raw = fs.readFileSync(configPath(), 'utf-8');
    const config = JSON.parse(raw) as SecretlessConfig;
    if (typeof config.cacheTtl === 'number' && config.cacheTtl >= 0) {
      return config.cacheTtl;
    }
    return DEFAULT_CACHE_TTL_SECONDS;
  } catch {
    return DEFAULT_CACHE_TTL_SECONDS;
  }
}

/** Write the cache TTL to the config file (in seconds). 0 = disabled. */
export function writeCacheTtl(ttlSeconds: number): void {
  const dir = configDir();
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

  const fp = configPath();
  const config = readConfigForUpdate(fp);
  config.cacheTtl = ttlSeconds;
  writeConfig(fp, config);
}

/**
 * Parse a human-readable duration string into seconds.
 * Supports: "5m", "1h", "1d", "300", "off" (0), "0".
 * Returns -1 if the format is invalid.
 */
export function parseDuration(input: string): number {
  const trimmed = input.trim().toLowerCase();
  if (trimmed === 'off' || trimmed === '0') return 0;

  // Pure number = seconds
  if (/^\d+$/.test(trimmed)) return parseInt(trimmed, 10);

  // Number + unit
  const match = trimmed.match(/^(\d+)\s*(s|m|h|d)$/);
  if (!match) return -1;

  const amount = parseInt(match[1], 10);
  switch (match[2]) {
    case 's': return amount;
    case 'm': return amount * 60;
    case 'h': return amount * 3600;
    case 'd': return amount * 86400;
    default: return -1;
  }
}

/**
 * Format a TTL in seconds as a human-readable string.
 */
export function formatTtl(seconds: number): string {
  if (seconds <= 0) return 'off';
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${seconds / 60}m`;
  if (seconds < 86400) return `${seconds / 3600}h`;
  return `${seconds / 86400}d`;
}
