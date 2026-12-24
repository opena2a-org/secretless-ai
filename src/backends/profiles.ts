/**
 * Named profiles, part 1 (#181).
 *
 * A profile is a store the user defined in `~/.secretless-ai/config.json`:
 *
 *   "profiles": {
 *     "work": { "backend": "gcp-sm", "gcp": { "projectId": "acme-prod" },
 *               "identity": { "adcAccount": "me@acme.example" } }
 *   },
 *   "defaultProfile": "work"
 *
 * USE follows a selection. A command that reads or writes secrets for use
 * (`run`, `env`, `secret ...`) resolves one profile, in this order: the
 * `--profile` flag; SECRETLESS_PROFILE; the repository's `.secretless`
 * `profile:` line, only when the user has trusted that file
 * (`secretless-ai trust`); the user's `defaultProfile`. With none of them it
 * uses the store the config names without a profile, as before. A profile
 * that cannot be resolved is an error, never a fallback.
 *
 * DETECTION follows no selection: see detection-stores.ts.
 *
 * Trust is kept in the user's own config directory, never in the repository:
 * the path of the `.secretless` file and the sha256 of its bytes. A file whose
 * bytes changed is untrusted again.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { escapeForDisplay } from '../display-safe';
import { backendConfigPath, SUPPORTED_BACKENDS, type SelectableBackendType } from './config';
import { isGcpProjectRef, projectManifestCandidates } from './gcp-project';

/** The environment variable that selects a profile. */
export const PROFILE_ENV = 'SECRETLESS_PROFILE';

/** The manifest key that selects a profile. */
export const PROFILE_KEY = 'profile';

/** The file the user's trust in a repository's `.secretless` is kept in. */
const TRUST_FILENAME = 'trusted-repositories.json';

/** A profile name: letters, digits, '_' and '-', up to 64. */
const PROFILE_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

export function isProfileName(value: string): boolean {
  return PROFILE_NAME.test(value);
}

/** One profile as the user config defines it. */
export interface ProfileSpec {
  backend: SelectableBackendType;
  gcp?: { projectId: string };
  identity?: { adcAccount?: string; serviceAccountKey?: string };
}

export interface ProfilesConfig {
  /** The profiles this version can use, by name. */
  profiles: Record<string, ProfileSpec>;
  /** Profiles the config defines that cannot be used, with the reason. */
  invalid: Record<string, string>;
  defaultProfile?: string;
}

/** Every profile name the config defines, usable or not, sorted. */
export function definedProfileNames(config: ProfilesConfig): string[] {
  return [...new Set([...Object.keys(config.profiles), ...Object.keys(config.invalid)])].sort();
}

/** Whether the user config defines any profile. */
export function hasProfiles(config: ProfilesConfig = readProfiles()): boolean {
  return definedProfileNames(config).length > 0;
}

function describeSpec(raw: unknown): ProfileSpec | string {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return 'is not an object';
  const r = raw as Record<string, unknown>;
  const backend = r.backend;
  if (typeof backend !== 'string' || !(SUPPORTED_BACKENDS as readonly string[]).includes(backend)) {
    return `names backend ${escapeForDisplay(JSON.stringify(backend ?? null))}, which this version does not implement (${SUPPORTED_BACKENDS.join(', ')})`;
  }
  const spec: ProfileSpec = { backend: backend as SelectableBackendType };
  if (r.gcp !== undefined) {
    const g = r.gcp as Record<string, unknown> | null;
    const projectId = g && typeof g === 'object' ? g.projectId : undefined;
    if (typeof projectId !== 'string' || !isGcpProjectRef(projectId)) return 'has a gcp.projectId that is not a GCP project id or number';
    spec.gcp = { projectId };
  }
  if (r.identity !== undefined) {
    const id = r.identity as Record<string, unknown> | null;
    if (!id || typeof id !== 'object' || Array.isArray(id)) return 'has an identity that is not an object';
    const adc = id.adcAccount;
    const key = id.serviceAccountKey;
    if (adc !== undefined && key !== undefined) return 'names both identity.adcAccount and identity.serviceAccountKey; keep one';
    if (adc !== undefined && (typeof adc !== 'string' || adc === '')) return 'has an identity.adcAccount that is not an account';
    if (key !== undefined && (typeof key !== 'string' || key === '')) return 'has an identity.serviceAccountKey that is not a path';
    spec.identity = adc !== undefined ? { adcAccount: adc as string } : key !== undefined ? { serviceAccountKey: key as string } : {};
  }
  if (spec.backend !== 'gcp-sm' && (spec.gcp || spec.identity?.adcAccount || spec.identity?.serviceAccountKey)) {
    return `names gcp settings, which only the gcp-sm backend reads`;
  }
  // A gcp-sm profile names its project itself: a repository's
  // `gcp.projectId` line never chooses which project a profile reads.
  if (spec.backend === 'gcp-sm' && !spec.gcp) return 'uses gcp-sm and names no gcp.projectId';
  return spec;
}

/** The profiles and default the user config holds. File reads only; never throws. */
export function readProfiles(): ProfilesConfig {
  const out: ProfilesConfig = { profiles: {}, invalid: {} };
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(backendConfigPath(), 'utf-8'));
  } catch {
    return out;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return out;
  const config = parsed as { profiles?: unknown; defaultProfile?: unknown };
  if (config.profiles !== undefined && config.profiles !== null) {
    if (typeof config.profiles !== 'object' || Array.isArray(config.profiles)) {
      out.invalid['(profiles)'] = 'the profiles key is not an object';
    } else {
      for (const [name, raw] of Object.entries(config.profiles as Record<string, unknown>)) {
        if (!isProfileName(name)) {
          out.invalid[escapeForDisplay(name)] = 'is not a profile name (letters, digits, _ and -)';
          continue;
        }
        const spec = describeSpec(raw);
        if (typeof spec === 'string') out.invalid[name] = spec;
        else out.profiles[name] = spec;
      }
    }
  }
  if (typeof config.defaultProfile === 'string') out.defaultProfile = config.defaultProfile;
  else if (config.defaultProfile !== undefined && config.defaultProfile !== null) out.defaultProfile = JSON.stringify(config.defaultProfile);
  return out;
}

/** The backend type and its config for a profile. */
export function profileBackend(spec: ProfileSpec): { type: SelectableBackendType; config: Record<string, unknown> } {
  const config: Record<string, unknown> = {};
  if (spec.gcp?.projectId) config.projectId = spec.gcp.projectId;
  if (spec.identity?.adcAccount) config.adcAccount = spec.identity.adcAccount;
  if (spec.identity?.serviceAccountKey) config.keyFilePath = spec.identity.serviceAccountKey;
  return { type: spec.backend, config };
}

// --- the selection ---------------------------------------------------------

let profileFlag: string | undefined;

/** The `--profile` value of this run, set by the CLI before a command runs. */
export function setProfileFlag(name: string | undefined): void {
  profileFlag = name;
}

/** The `--profile` value of this run, or undefined when none was given. */
export function profileFlagValue(): string | undefined {
  return profileFlag;
}

/** A profile that could not be resolved. Commands print it and exit non-zero. */
export class ProfileSelectionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProfileSelectionError';
  }
}

export type ProfileSource = 'flag' | 'environment' | 'repository' | 'default';

export interface ProfileSelection {
  name: string;
  spec: ProfileSpec;
  source: ProfileSource;
  /** Where it was named, for display. */
  from: string;
}

export type RepositoryProfileLine =
  | { file: string; line: number; name: string }
  | { file: string; line: number; reason: string };

/**
 * The `profile:` line of the nearest `.secretless` that has one, as written,
 * or undefined when none does. Two lines in one file are an error.
 */
export function repositoryProfileLine(cwd: string = process.cwd()): RepositoryProfileLine | undefined {
  for (const file of projectManifestCandidates(cwd)) {
    let content: string;
    try {
      content = fs.readFileSync(file, 'utf-8');
    } catch {
      continue;
    }
    let found: RepositoryProfileLine | undefined;
    const lines = content.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const directive = parseProfileDirective(lines[i]);
      if (directive === undefined) continue;
      if (found) return { file, line: i + 1, reason: `${PROFILE_KEY} is set twice (first on line ${found.line}); keep one` };
      found = { file, line: i + 1, ...directive };
    }
    if (found) return found;
  }
  return undefined;
}

/** A `.secretless` line read as a `profile:` line, or undefined when it is not one. */
export function parseProfileDirective(line: string): { name: string } | { reason: string } | undefined {
  const commentIdx = line.indexOf('#');
  const beforeComment = (commentIdx !== -1 ? line.slice(0, commentIdx) : line).trim();
  if (!/^profile\s*:/.test(beforeComment)) return undefined;
  const tokens = beforeComment.slice(beforeComment.indexOf(':') + 1).split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return { reason: `${PROFILE_KEY} needs a profile name after the colon` };
  if (tokens.length > 1) return { reason: `${PROFILE_KEY} takes one profile name; only a # comment may follow it` };
  if (!isProfileName(tokens[0])) return { reason: `${PROFILE_KEY} value is not a profile name (letters, digits, _ and -)` };
  return { name: tokens[0] };
}

function trustPath(): string {
  return path.join(path.dirname(backendConfigPath()), TRUST_FILENAME);
}

function readTrust(): Record<string, string> {
  try {
    const parsed = JSON.parse(fs.readFileSync(trustPath(), 'utf-8')) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed as Record<string, string>;
  } catch {
    // No trust recorded, or a file that cannot be read: nothing is trusted.
  }
  return {};
}

function sha256(file: string): string | undefined {
  try {
    return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  } catch {
    return undefined;
  }
}

/** Whether the user trusted this `.secretless` file as its bytes are now. */
export function isTrusted(file: string): boolean {
  const resolved = path.resolve(file);
  const recorded = readTrust()[resolved];
  return recorded !== undefined && recorded === sha256(resolved);
}

/**
 * Trust the nearest `.secretless` for commands run in `cwd`: record its path
 * and the sha256 of its bytes in the user's config directory. Throws when
 * there is no `.secretless` to trust.
 */
export function trustRepository(cwd: string = process.cwd()): { file: string; sha256: string } {
  const file = projectManifestCandidates(cwd).find((f) => {
    try {
      return fs.statSync(f).isFile();
    } catch {
      return false;
    }
  });
  const digest = file === undefined ? undefined : sha256(file);
  if (file === undefined || digest === undefined) {
    throw new ProfileSelectionError(`No .secretless file was found for ${cwd}, so nothing was trusted.`);
  }
  const trust = readTrust();
  trust[path.resolve(file)] = digest;
  const fp = trustPath();
  fs.mkdirSync(path.dirname(fp), { recursive: true, mode: 0o700 });
  fs.writeFileSync(fp + '.tmp', JSON.stringify(trust, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(fp + '.tmp', fp);
  return { file: path.resolve(file), sha256: digest };
}

/** The one line printed when an untrusted `profile:` line is not followed. */
export function untrustedLine(file: string): string {
  return `Secretless: the profile line in ${escapeForDisplay(file)} is not followed because you have not trusted that file; to trust it, run: secretless-ai trust`;
}

let noticed = new Set<string>();

function defaultNotice(line: string): void {
  if (noticed.has(line)) return;
  noticed.add(line);
  process.stderr.write(line + '\n');
}

/** For tests: print the untrusted-line notice again. */
export function resetProfileNotices(): void {
  noticed = new Set();
}

export interface SelectProfileOptions {
  cwd?: string;
  /** The `--profile` value; the one the CLI set when not given. */
  flag?: string;
  env?: NodeJS.ProcessEnv;
  /** Where the untrusted-line notice goes; stderr, once per run, when not given. */
  notice?: (line: string) => void;
}

/**
 * The profile a command that uses secrets reads and writes, or undefined when
 * none is selected and the store the config names is used. Throws
 * `ProfileSelectionError` for a profile that cannot be resolved.
 */
export function selectProfile(options: SelectProfileOptions = {}): ProfileSelection | undefined {
  const config = readProfiles();
  const flag = options.flag ?? profileFlag;
  const env = options.env ?? process.env;

  const resolve = (name: string, source: ProfileSource, from: string): ProfileSelection => {
    const spec = config.profiles[name];
    if (spec) return { name, spec, source, from };
    const shown = escapeForDisplay(name);
    const defined = definedProfileNames(config);
    const list = defined.length > 0 ? `Defined: ${defined.join(', ')}.` : 'No profile is defined.';
    const why = config.invalid[name]
      ? `Profile "${shown}", named by ${from}, cannot be used: it ${config.invalid[name]}.`
      : `Profile "${shown}", named by ${from}, is not defined in ${backendConfigPath()}. ${list}`;
    throw new ProfileSelectionError(`${why} Nothing was read or written.`);
  };

  if (flag !== undefined) return resolve(flag, 'flag', '--profile');
  const fromEnv = env[PROFILE_ENV];
  if (fromEnv !== undefined && fromEnv !== '') return resolve(fromEnv, 'environment', PROFILE_ENV);

  const line = repositoryProfileLine(options.cwd ?? process.cwd());
  if (line) {
    if (!isTrusted(line.file)) {
      (options.notice ?? defaultNotice)(untrustedLine(line.file));
    } else {
      const from = `${line.file} line ${line.line}`;
      if ('reason' in line) {
        throw new ProfileSelectionError(`${escapeForDisplay(from)}: ${line.reason}. Nothing was read or written.`);
      }
      return resolve(line.name, 'repository', escapeForDisplay(from));
    }
  }

  if (config.defaultProfile !== undefined) return resolve(config.defaultProfile, 'default', `defaultProfile in ${backendConfigPath()}`);
  return undefined;
}
