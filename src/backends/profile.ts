/**
 * Named profiles (#181): sets of backend, GCP project and identity kept side
 * by side in `~/.secretless-ai/config.json`, one of which a run uses.
 *
 *   {
 *     "profiles": {
 *       "work": { "backend": "gcp-sm", "gcp": { "projectId": "acme-prod" },
 *                 "identity": { "serviceAccountKey": "~/keys/acme.json" } },
 *       "home": { "backend": "gcp-sm", "gcp": { "projectId": "my-own-proj" },
 *                 "identity": { "adcAccount": "me@example.com" } }
 *     },
 *     "defaultProfile": "home"
 *   }
 *
 * The profile a run uses is the first of: the `--profile` flag, the
 * `SECRETLESS_PROFILE` variable, a `profile: <name>` line in the repository's
 * `.secretless`, and `defaultProfile`. With none of them, no profile is used
 * and the top-level `backend` and `gcp.projectId` apply as they always have.
 * With one, only that profile's settings apply: a key it leaves out takes the
 * default, never the top-level value or another profile's.
 *
 * A name that selects no usable profile is an error (ProfileError), never a
 * reason to use the top-level settings in its place: a secret written to the
 * store of the wrong organisation looks like success.
 *
 * Kept free of imports from the rest of the tool, so the config reader, the
 * GCP project resolver and the manifest parser can all read it.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/** The manifest file, as in manifest.ts. */
const MANIFEST_FILENAME = '.secretless';

/** The manifest key that names the profile. */
export const PROFILE_KEY = 'profile';

/** The variable that names the profile, below the flag. */
export const PROFILE_ENV = 'SECRETLESS_PROFILE';

/** The flag that names the profile for one run. */
export const PROFILE_FLAG = '--profile';

/** A profile name: a letter or digit, then letters, digits, '.', '_' or '-'. */
const PROFILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/** As in gcp-project.ts, which imports this module. */
const PROJECT_ID = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const PROJECT_NUMBER = /^[1-9][0-9]{0,19}$/;

/** An e-mail shaped account name. */
const ACCOUNT = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$/;

export function isProfileName(value: string): boolean {
  return PROFILE_NAME.test(value);
}

/** Who signs gcp-sm's requests under a profile. */
export type ProfileIdentity =
  | { adcAccount: string }
  | { serviceAccountKey: string };

/** A profile's settings, checked. */
export interface ProfileSettings {
  /** As written; config.ts decides whether this version implements it. */
  backend?: string;
  gcpProjectId?: string;
  identity?: ProfileIdentity;
}

export type ProfileSource = 'flag' | 'env' | 'manifest' | 'user-config';

export interface ActiveProfile {
  name: string;
  source: ProfileSource;
  /** What named it, for display: `--profile`, the variable, a manifest line or the config key. */
  from: string;
  settings: ProfileSettings;
}

/**
 * The profile a run names cannot be used: it is not defined, it is not well
 * formed, or the config that would define it cannot be read. Every command
 * that reads, writes or compares secrets refuses with it, and none uses
 * another profile or the top-level settings in its place.
 */
export class ProfileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProfileError';
  }
}

let flagProfile: string | undefined;

/** The `--profile` value of this run, or undefined to clear it. */
export function setProfileFlag(name: string | undefined): void {
  flagProfile = name;
}

/** The `--profile` value of this run, if one was given. */
export function profileFlag(): string | undefined {
  return flagProfile;
}

/**
 * Remove every `--profile NAME` and `--profile=NAME` before the first bare
 * `--` from `args`, and return the value with the rest. A second value is an
 * error, as it is for every other value flag (#120). `value` is undefined
 * when the flag is not given; `error` is set when it is given without a value
 * or more than once.
 */
export function takeProfileFlag(args: readonly string[]): { args: string[]; value?: string; error?: string } {
  const out: string[] = [];
  let value: string | undefined;
  let error: string | undefined;
  const take = (v: string | undefined): void => {
    if (v === undefined || v === '' || v.startsWith('-')) {
      error ??= `${PROFILE_FLAG} needs a profile name.`;
      return;
    }
    if (value !== undefined && value !== v) {
      error ??= `${PROFILE_FLAG} was given more than once; only one profile can apply, so give it once.`;
      return;
    }
    value = v;
  };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      out.push(...args.slice(i));
      break;
    }
    if (arg === PROFILE_FLAG) {
      const next = args[i + 1];
      take(next);
      if (next !== undefined && next !== '--' && !next.startsWith('-')) i++;
      continue;
    }
    if (arg.startsWith(`${PROFILE_FLAG}=`)) {
      take(arg.slice(PROFILE_FLAG.length + 1));
      continue;
    }
    out.push(arg);
  }
  return { args: out, value, error };
}

let repositoryProfileIgnoredDepth = 0;

/**
 * Run `fn` with the repository's `.secretless` `profile:` line left out of
 * the selection: only `--profile`, SECRETLESS_PROFILE and `defaultProfile`
 * choose the profile then. The prompt check builds its store this way, so a
 * file that arrives with a cloned repository never chooses which of the
 * user's stores a prompt is compared with. The repository's `gcp.projectId`
 * line is still read, as for every other command (#177): it names the project
 * within the store the user's settings chose, signed in as the user's own
 * identity.
 */
export function withRepositoryProfileIgnored<T>(fn: () => T): T {
  repositoryProfileIgnoredDepth++;
  try {
    return fn();
  } finally {
    repositoryProfileIgnoredDepth--;
  }
}

/** Whether a `withRepositoryProfileIgnored` call is running. */
export function repositoryProfileIgnored(): boolean {
  return repositoryProfileIgnoredDepth > 0;
}

/**
 * The manifests that may name settings for commands run in `startDir`,
 * nearest first: `startDir` and its parents up to the repository root (the
 * nearest directory holding `.git`). Outside a repository only `startDir`
 * itself is consulted, so a `.secretless` in a shared parent such as `/tmp`
 * or the home directory is never picked up by accident.
 */
export function projectManifestCandidates(startDir: string): string[] {
  const start = path.resolve(startDir);
  const dirs: string[] = [];
  for (let dir = start; ; dir = path.dirname(dir)) {
    dirs.push(dir);
    if (fs.existsSync(path.join(dir, '.git'))) break;
    if (path.dirname(dir) === dir) {
      dirs.length = 1;
      break;
    }
  }
  return dirs.map((dir) => path.join(dir, MANIFEST_FILENAME));
}

export type ProfileDirective = { name: string } | { reason: string };

/**
 * Read one manifest line, comment removed and trimmed, as a `profile:` line.
 * Undefined when the line is not one. A reason never contains text copied
 * from the line.
 */
export function parseProfileDirective(beforeComment: string): ProfileDirective | undefined {
  if (!beforeComment.startsWith(`${PROFILE_KEY}:`)) return undefined;
  const tokens = beforeComment.slice(PROFILE_KEY.length + 1).split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return { reason: `${PROFILE_KEY} needs a profile name after the colon` };
  if (tokens.length > 1) return { reason: `${PROFILE_KEY} takes one profile name; only a # comment may follow it` };
  if (!isProfileName(tokens[0])) {
    return { reason: `${PROFILE_KEY} value is not a profile name (a letter or digit, then letters, digits, '.', '_' or '-')` };
  }
  return { name: tokens[0] };
}

export type ProfileSetting = { line: number; name: string } | { line: number; reason: string };

/** The `profile:` setting of a manifest, or undefined when it has none. A second line is an error. */
export function readProfileSetting(content: string): ProfileSetting | undefined {
  let setting: ProfileSetting | undefined;
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const commentIdx = lines[i].indexOf('#');
    const beforeComment = (commentIdx !== -1 ? lines[i].slice(0, commentIdx) : lines[i]).trim();
    const directive = parseProfileDirective(beforeComment);
    if (!directive) continue;
    if (setting) return { line: i + 1, reason: `${PROFILE_KEY} is set twice (first on line ${setting.line}); keep one` };
    setting = { line: i + 1, ...directive };
    if ('reason' in setting) return setting;
  }
  return setting;
}

function userConfigPath(): string {
  const home = process.env.HOME ?? process.env.USERPROFILE ?? '/tmp';
  return path.join(home, '.secretless-ai', 'config.json');
}

/** The config file as `~/...` when it is under the home directory. */
function shownUserConfigPath(): string {
  const fp = userConfigPath();
  const home = process.env.HOME ?? process.env.USERPROFILE ?? os.homedir();
  return fp.startsWith(home + path.sep) ? `~${fp.slice(home.length)}` : fp;
}

type ConfigRead = { kind: 'missing' } | { kind: 'unreadable'; reason: string } | { kind: 'object'; value: Record<string, unknown> };

function readUserConfig(): ConfigRead {
  let raw: string;
  try {
    raw = fs.readFileSync(userConfigPath(), 'utf-8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { kind: 'missing' };
    return { kind: 'unreadable', reason: 'it could not be read' };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { kind: 'unreadable', reason: 'it is not valid JSON' };
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { kind: 'unreadable', reason: 'it does not hold a JSON object' };
  }
  return { kind: 'object', value: parsed as Record<string, unknown> };
}

interface Selection {
  name: string;
  source: ProfileSource;
  from: string;
}

/**
 * The repository's `profile:` line for `projectDir`, nearest manifest first:
 * where it is, and the name it gives or why it gives none. Undefined when no
 * manifest has one. File reads only; never throws.
 */
export function repositoryProfileLine(projectDir: string = process.cwd()): { from: string; name: string } | { from: string; reason: string } | undefined {
  for (const manifest of projectManifestCandidates(projectDir)) {
    let content: string;
    try {
      if (!fs.statSync(manifest).isFile()) continue;
      content = fs.readFileSync(manifest, 'utf-8');
    } catch {
      continue;
    }
    const setting = readProfileSetting(content);
    if (!setting) continue;
    const from = `${manifest} line ${setting.line}`;
    return 'reason' in setting ? { from, reason: setting.reason } : { from, name: setting.name };
  }
  return undefined;
}

/** The manifest's profile line for `projectDir` as a selection. */
function manifestSelection(projectDir: string): Selection | undefined {
  const line = repositoryProfileLine(projectDir);
  if (!line) return undefined;
  if ('reason' in line) throw new ProfileError(`${line.from}: ${line.reason}. No profile was used in its place.`);
  return { name: line.name, source: 'manifest', from: line.from };
}

/**
 * The repository's `profile:` line a `withRepositoryProfileIgnored` call set
 * aside in `projectDir`: one that would have chosen the profile (no
 * `--profile`, no SECRETLESS_PROFILE) and names another than `inEffect`, the
 * profile used instead (undefined for none). Undefined when nothing was set
 * aside. Never throws.
 */
export function setAsideRepositoryProfile(projectDir: string, inEffect: string | undefined): { from: string; name?: string } | undefined {
  if (flagProfile !== undefined) return undefined;
  const env = process.env[PROFILE_ENV];
  if (env !== undefined && env !== '') return undefined;
  const line = repositoryProfileLine(projectDir);
  if (!line) return undefined;
  if ('reason' in line) return { from: line.from };
  return line.name === inEffect ? undefined : { from: line.from, name: line.name };
}

function checkedName(name: string, from: string): string {
  if (!isProfileName(name)) {
    throw new ProfileError(`The profile named by ${from} is not a profile name (a letter or digit, then letters, digits, '.', '_' or '-'). No profile was used in its place.`);
  }
  return name;
}

/**
 * Which profile is selected, by the order the module comment gives, before it
 * is looked up. Throws ProfileError for a name that is not one.
 */
function selectProfile(config: Record<string, unknown> | undefined, projectDir: string): Selection | undefined {
  if (flagProfile !== undefined) return { name: checkedName(flagProfile, PROFILE_FLAG), source: 'flag', from: PROFILE_FLAG };
  const env = process.env[PROFILE_ENV];
  if (env !== undefined && env !== '') return { name: checkedName(env, PROFILE_ENV), source: 'env', from: PROFILE_ENV };
  if (!repositoryProfileIgnored()) {
    const fromManifest = manifestSelection(projectDir);
    if (fromManifest) return fromManifest;
  }
  const fallback = config?.defaultProfile;
  if (fallback === undefined || fallback === null) return undefined;
  const from = `${shownUserConfigPath()} (defaultProfile)`;
  if (typeof fallback !== 'string') throw new ProfileError(`${from} is not a profile name. No profile was used in its place.`);
  return { name: checkedName(fallback, from), source: 'user-config', from };
}

function expandHome(p: string): string {
  if (p === '~') return os.homedir();
  return p.startsWith('~/') ? path.join(os.homedir(), p.slice(2)) : p;
}

/** Check one profile's settings. Throws ProfileError naming what is wrong, never a value. */
function checkSettings(name: string, raw: unknown): ProfileSettings {
  const where = `Profile "${name}" in ${shownUserConfigPath()}`;
  const bad = (what: string): ProfileError => new ProfileError(`${where}: ${what}. Nothing was read from or written to any store.`);
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw bad('is not a JSON object');
  const p = raw as Record<string, unknown>;
  const settings: ProfileSettings = {};
  if (p.backend !== undefined && p.backend !== null) {
    if (typeof p.backend !== 'string' || p.backend === '') throw bad('backend is not a backend name');
    settings.backend = p.backend;
  }
  if (p.gcp !== undefined && p.gcp !== null) {
    if (typeof p.gcp !== 'object' || Array.isArray(p.gcp)) throw bad('gcp is not a JSON object');
    const projectId = (p.gcp as Record<string, unknown>).projectId;
    if (projectId !== undefined && projectId !== null) {
      if (typeof projectId !== 'string' || !(PROJECT_ID.test(projectId) || PROJECT_NUMBER.test(projectId))) {
        throw bad('gcp.projectId is not a GCP project id or project number');
      }
      settings.gcpProjectId = projectId;
    }
  }
  if (p.identity !== undefined && p.identity !== null) {
    if (typeof p.identity !== 'object' || Array.isArray(p.identity)) throw bad('identity is not a JSON object');
    const id = p.identity as Record<string, unknown>;
    const keys = Object.keys(id).filter((k) => id[k] !== undefined && id[k] !== null);
    if (keys.length !== 1 || !(keys[0] === 'adcAccount' || keys[0] === 'serviceAccountKey')) {
      throw bad('identity takes exactly one of adcAccount and serviceAccountKey');
    }
    const value = id[keys[0]];
    if (keys[0] === 'adcAccount') {
      if (typeof value !== 'string' || !ACCOUNT.test(value)) throw bad('identity.adcAccount is not an e-mail address');
      settings.identity = { adcAccount: value };
    } else {
      if (typeof value !== 'string' || value.trim() === '') throw bad('identity.serviceAccountKey is not a file path');
      settings.identity = { serviceAccountKey: path.resolve(expandHome(value)) };
    }
  }
  return settings;
}

/**
 * The profile this run uses, or undefined when none is selected (the
 * top-level settings apply). Throws ProfileError when one is selected and
 * cannot be used. File and environment reads only.
 *
 * `projectDir` is where the repository's `.secretless` is looked for; the
 * working directory unless given.
 */
export function activeProfile(projectDir: string = process.cwd()): ActiveProfile | undefined {
  const config = readUserConfig();
  const object = config.kind === 'object' ? config.value : undefined;
  const selection = selectProfile(object, projectDir);
  if (!selection) return undefined;
  if (config.kind === 'unreadable') {
    throw new ProfileError(`Profile "${selection.name}" is named by ${selection.from}, but ${shownUserConfigPath()} cannot be used: ${config.reason}. Nothing was read from or written to any store.`);
  }
  const profiles = object?.profiles;
  const defined = profiles !== null && typeof profiles === 'object' && !Array.isArray(profiles)
    ? profiles as Record<string, unknown>
    : undefined;
  if (!defined || !Object.prototype.hasOwnProperty.call(defined, selection.name)) {
    const names = defined ? Object.keys(defined).filter(isProfileName) : [];
    throw new ProfileError([
      `Profile "${selection.name}" is named by ${selection.from}, but ${shownUserConfigPath()} defines no profile of that name.`,
      `  Defined profiles: ${names.length > 0 ? names.join(', ') : 'none'}.`,
      '  Nothing was read from or written to any store, and no other profile was used in its place.',
    ].join('\n'));
  }
  return { ...selection, settings: checkSettings(selection.name, defined[selection.name]) };
}

/** `activeProfile`, as a result rather than a throw. Never throws. */
export function readActiveProfile(projectDir?: string): { profile?: ActiveProfile } | { error: ProfileError } {
  try {
    return { profile: activeProfile(projectDir) };
  } catch (err) {
    if (err instanceof ProfileError) return { error: err };
    return { error: new ProfileError(`The profile could not be resolved: ${(err as Error).message}`) };
  }
}
