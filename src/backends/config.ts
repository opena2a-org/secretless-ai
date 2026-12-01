/**
 * Backend configuration manager.
 *
 * Reads and writes the user's backend preference from ~/.secretless-ai/config.json.
 * Resolution priority: explicit CLI flag > config file (the active profile's
 * backend when a profile is selected, see profile.ts) > default ('local').
 */

import * as fs from 'fs';
import * as path from 'path';
import { escapeForDisplay } from '../display-safe';
import { readWrapperVersion } from '../mcp/wrapper-version';
import { readActiveProfile, ProfileError } from './profile';

/** Writable backend types that can be selected by the user. */
export type SelectableBackendType = 'local' | 'keychain' | '1password' | 'vault' | 'gcp-sm';

/** The backends this version implements, in the order they are listed to a user. */
export const SUPPORTED_BACKENDS: readonly SelectableBackendType[] = ['local', 'keychain', '1password', 'vault', 'gcp-sm'];

/**
 * The first version that implements a backend, for the names a version has
 * implemented. A backend this version does not implement is looked up here
 * for the version that adds it; one with no entry is implemented by no
 * version known to this one.
 */
const FIRST_SUPPORTING_VERSION: Readonly<Record<string, string>> = {};

const CONFIG_FILENAME = 'config.json';
const DEFAULT_BACKEND: SelectableBackendType = 'local';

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

/** The user config file the backend preference is read from. */
export function backendConfigPath(): string {
  return configPath();
}

function isSelectable(value: unknown): value is SelectableBackendType {
  return typeof value === 'string' && (SUPPORTED_BACKENDS as readonly string[]).includes(value);
}

let installed: string | undefined;

/**
 * The installed version of secretless-ai, read when first asked. Not a
 * `require` of package.json: the standalone copy of `dist/` that protect-mcp
 * installs has none above it and records its version in wrapper-version.json
 * beside it (readWrapperVersion).
 */
export function installedVersion(): string {
  installed ??= readWrapperVersion(path.join(__dirname, '..'));
  return installed;
}

/**
 * What the user's config says about the backend. `none`: no file, no
 * `backend` key, or a file that cannot be parsed. `supported`: a backend this
 * version implements. `unsupported`: a `backend` it does not implement, such
 * as a name a later version wrote. That is never read as `none`: it turned a
 * store the user chose into the local default, and a secret went where
 * nothing reads it (#182).
 */
export type ConfiguredBackend =
  | { kind: 'none' }
  | { kind: 'supported'; type: SelectableBackendType }
  | { kind: 'unsupported'; name: string }
  | { kind: 'profile-error'; error: ProfileError };

/**
 * Read the backend the config file names: the active profile's (profile.ts)
 * when one is selected, otherwise the top-level `backend`. A selected profile
 * that cannot be used is `profile-error`, never `none`: the default store is
 * not the one the profile names. File and environment reads only; never
 * throws.
 */
export function readConfiguredBackend(): ConfiguredBackend {
  const active = readActiveProfile();
  if ('error' in active) return { kind: 'profile-error', error: active.error };
  if (active.profile) {
    const named = active.profile.settings.backend;
    if (named === undefined) return { kind: 'none' };
    return isSelectable(named) ? { kind: 'supported', type: named } : { kind: 'unsupported', name: named };
  }
  let config: SecretlessConfig;
  try {
    const parsed = JSON.parse(fs.readFileSync(configPath(), 'utf-8')) as unknown;
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return { kind: 'none' };
    config = parsed as SecretlessConfig;
  } catch {
    return { kind: 'none' };
  }
  const backend: unknown = config.backend;
  // An absent key and an explicit null name no backend; any other value is a name.
  if (backend === undefined || backend === null) return { kind: 'none' };
  if (isSelectable(backend)) return { kind: 'supported', type: backend };
  return { kind: 'unsupported', name: typeof backend === 'string' ? backend : JSON.stringify(backend) };
}

/** The facts every report of an unsupported backend carries. */
export interface UnsupportedBackend {
  /** The name the config holds, as written (not escaped). */
  name: string;
  /** The installed version of secretless-ai. */
  installed: string;
  /** The first version that implements the backend, or undefined when none known does. */
  firstSupportedIn: string | undefined;
}

/**
 * THE decision: is the backend the user's config names one this version
 * implements, and when it is not, what are its name, the installed version
 * and the first version that supports it? Every command asks this and only
 * this; none reads the config for the answer itself. File reads only.
 *
 * `undefined` when the config names no backend or a supported one.
 */
export function unsupportedBackend(): UnsupportedBackend | undefined {
  const configured = readConfiguredBackend();
  if (configured.kind !== 'unsupported') return undefined;
  return {
    name: configured.name,
    installed: installedVersion(),
    firstSupportedIn: FIRST_SUPPORTING_VERSION[configured.name],
  };
}

/** `<first version>`, or the words that say no version known to this one implements it. */
function firstSupportingText(info: UnsupportedBackend): string {
  return info.firstSupportedIn ?? `none known (no release up to ${info.installed} implements it)`;
}

/**
 * `<name> (unsupported by <version>)`, the name escaped for a terminal: how
 * `status`, `backend` and `cache` show the backend the config names.
 */
export function describeUnsupportedBackend(info: UnsupportedBackend): string {
  return `${escapeForDisplay(info.name)} (unsupported by ${info.installed})`;
}

/**
 * The one line a report command prints for the part of its answer that
 * needs the store: what was not read, why, and how many entries it skips
 * where it knows. `what` is the lower-case subject, such as `stored values
 * not compared`.
 */
export function notReadLine(info: UnsupportedBackend, what: string, entries?: number): string {
  const count = entries === undefined ? '' : ` (${entries} ${entries === 1 ? 'entry' : 'entries'})`;
  return `${what}: backend ${escapeForDisplay(info.name)} is not supported by this version${count}`;
}

/** The config file as `~/...` when it is under the home directory. */
function shownConfigPath(): string {
  const home = process.env.HOME ?? process.env.USERPROFILE ?? '/tmp';
  const fp = configPath();
  return fp.startsWith(home + path.sep) ? `~${fp.slice(home.length)}` : fp;
}

/**
 * The config names a backend this version does not implement. Every command
 * that reads, writes, lists, imports, exports or runs with secrets refuses
 * with it, and never uses another store in its place. A report command
 * catches it, or asks `unsupportedBackend()` first, and prints its
 * `notReadLine` instead.
 */
export class UnsupportedBackendError extends Error {
  readonly info: UnsupportedBackend;

  constructor(info: UnsupportedBackend) {
    const shown = escapeForDisplay(info.name);
    super([
      `Backend "${shown}" is not supported by secretless-ai ${info.installed}.`,
      '',
      `  Backend:        ${shown}`,
      `  Installed:      ${info.installed}`,
      `  First version that supports it: ${firstSupportingText(info)}`,
      '',
      `  ${escapeForDisplay(shownConfigPath())} names it. Nothing was read from or written to any`,
      '  store: secretless-ai will not use a different one in its place, because a',
      '  secret written to the wrong store looks like success and is found by nothing.',
      '',
      '  Fix:     secretless-ai backend set local',
      '  A newer version may have written this config; install it instead with: npm install -g secretless-ai@latest',
    ].join('\n'));
    this.name = 'UnsupportedBackendError';
    this.info = info;
  }
}

/**
 * Read the current backend configuration. Returns undefined if no config file
 * exists or it names no backend. A config naming a backend this version does
 * not implement throws `UnsupportedBackendError`; a selected profile that
 * cannot be used throws its `ProfileError`.
 */
export function readBackendConfig(): SelectableBackendType | undefined {
  const configured = readConfiguredBackend();
  if (configured.kind === 'profile-error') throw configured.error;
  if (configured.kind === 'unsupported') throw new UnsupportedBackendError(unsupportedBackend()!);
  return configured.kind === 'supported' ? configured.type : undefined;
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
 * unless a flag names one it does: there is no default to fall back to. A
 * selected profile that cannot be used throws its `ProfileError` whatever the
 * flag says: the profile names the project and identity as well.
 */
export function resolveBackendType(explicitFlag?: string): SelectableBackendType {
  const configured = readConfiguredBackend();
  if (configured.kind === 'profile-error') throw configured.error;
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
