/**
 * Secret store — CRUD operations for user-managed secrets.
 *
 * Stores secrets with key prefix `secret/` to separate them from MCP secrets
 * (`mcp/` prefix). Uses the same pluggable backend infrastructure (local
 * encrypted file or OS keychain).
 */

import { createBackend } from './backends/factory';
import { resolveBackendType } from './backends/config';
import { profileBackend, readProfiles, selectProfile, ProfileSelectionError } from './backends/profiles';
import type { WritableSecretBackend } from './backends/types';
import type { SelectableBackendType } from './backends/config';
import { findSecretValueProblem, unstorableSecretError } from './secret-value';
import { editDistance, NEAR_MISS_MAX } from './near-miss';
import { escapeForDisplay } from './display-safe';
import { SecretAnnotations, checkAnnotation, defaultAnnotationsPath, isEmptyUpdate } from './secret-annotations';
import type { AnnotationMap, AnnotationUpdate, SecretAnnotation } from './secret-annotations';
import { exposureUpdate, openExposure, rotationUpdate } from './secret-exposure';
import type { OpenExposure } from './secret-exposure';

/** Key prefix for user secrets: `secret/<NAME>` in every backend. */
export const SECRET_PREFIX = 'secret';

/** Validates secret names: alphanumeric, dash, underscore only. */
const SAFE_NAME = /^[a-zA-Z0-9_-]+$/;

/**
 * The names `secret set` stores: a letter, then letters, digits, '_' or '-'.
 * The store holds names that start with a digit, '_' or '-' as well (a sync
 * or an import can write them), so ask `isSettableSecretName` before offering
 * `secret set NAME` for a name `secret set` did not check itself.
 */
const SETTABLE_NAME = /^[a-zA-Z][a-zA-Z0-9_-]*$/;

export interface SecretStoreOptions {
  /** Backend type to use. Resolved from config if not provided. */
  backendType?: SelectableBackendType;
  /**
   * Set when `backendType` was named for this run by a flag, as
   * `setup --backend` does, rather than read from config. `local` is then the
   * encrypted file even with no backend configured, and an unreachable backend
   * is not reported as the configured one (#365). Unless it is the store this
   * machine uses anyway, it is read and written without the value cache, so
   * nothing it holds is later served as the configured backend's (#367).
   * Without a `backendType` this names nothing and is ignored.
   */
  backendNamed?: boolean;
  /** Pre-constructed backend instance (overrides backendType). For DI/testing. */
  backend?: WritableSecretBackend;
  /**
   * File holding descriptions and metadata. Defaults to
   * `~/.secretless-ai/secret-annotations.json`, except with an injected
   * `backend`, where they are kept in memory unless a path is given here.
   */
  annotationsPath?: string;
  /**
   * Which profile's store (#181). Unset: the profile the run selects
   * (`--profile`, SECRETLESS_PROFILE, a trusted `.secretless` line, the
   * user's `defaultProfile`), or the store the config names when none is
   * selected. A name: that profile, whatever is selected. `false`: the store
   * the config names, whatever is selected. Ignored with `backend` or
   * `backendType`.
   */
  profile?: string | false;
}

export class SecretStore {
  private readonly backend: WritableSecretBackend;
  private readonly annotations: SecretAnnotations;
  /** The profile whose store this is, or undefined for the store the config names (#181). */
  readonly profile: string | undefined;

  constructor(options?: SecretStoreOptions) {
    this.annotations = new SecretAnnotations(
      options?.annotationsPath ?? (options?.backend ? null : defaultAnnotationsPath()),
    );
    if (options?.backend) {
      this.backend = options.backend;
      return;
    }

    if (options?.backendType === undefined && options?.profile !== false) {
      const selected = options?.profile !== undefined
        ? { name: options.profile, spec: namedProfile(options.profile) }
        : selectProfile();
      if (selected) {
        const { type, config } = profileBackend(selected.spec);
        this.backend = createBackend(type, config, true, { role: 'profile' });
        this.profile = selected.name;
        return;
      }
    }

    const backendType = resolveBackendType(options?.backendType);
    const named = options?.backendNamed === true && options.backendType !== undefined;
    this.backend = createBackend(backendType, undefined, true, named ? { role: 'named' } : undefined);
  }

  /**
   * Human-readable name of the active backend (e.g. `local`, `keychain-macos`,
   * `1password`). Surfaced so commands can disclose WHERE secrets live — the
   * store is machine-global (one backend per machine config), not per-project.
   */
  get backendName(): string {
    // Unwrap the cache decorator's `cached(<inner>)` name — the in-memory cache
    // layer is an implementation detail, not a backend the user chose.
    return this.backend.name.replace(/^cached\((.*)\)$/, '$1');
  }

  /**
   * Store a secret by name.
   *
   * Validated here rather than in the prompt: `secret set` and `import` both
   * arrive at this method. The MCP write path does not, and applies the same
   * check in `McpVault.storeServerSecrets` (#104).
   *
   * `annotation` records what the secret is for (#172). It is checked against
   * the value, and the annotation file is read, BEFORE the value is stored, so
   * a refused annotation stores nothing. Without one, an existing annotation is
   * left as it is: rotating a value does not change what it is for.
   *
   * When the name has an open exposure (#236), the stored value is read and
   * compared with the new one in memory: a different value closes the exposure
   * and records `rotatedAt`; the same value leaves it open. Without an open
   * exposure the stored value is not read. A plain set whose annotation file
   * cannot be read still stores the value, and says the exposure could not be
   * checked, so a damaged metadata file never blocks a rotation.
   */
  async setSecret(name: string, value: string, annotation?: AnnotationUpdate): Promise<SetSecretResult> {
    validateSecretName(name);
    const problem = findSecretValueProblem(value);
    if (problem) throw unstorableSecretError(name, problem);
    const annotate = !isEmptyUpdate(annotation);
    if (annotate) {
      const reason = checkAnnotation(annotation!, value);
      if (reason) throw unrecordableAnnotationError(name, reason);
    }

    const key = `${SECRET_PREFIX}/${name}`;
    let rotation: RotationOutcome = { kind: 'none' };
    let current: SecretAnnotation | undefined;
    try {
      current = this.annotations.get(name);
    } catch (err) {
      if (annotate) throw err;
      rotation = { kind: 'unknown', reason: err instanceof Error ? err.message : String(err) };
    }
    let update = annotation;
    const exposure = openExposure(current);
    if (exposure) {
      const previous = await this.getSecret(name);
      if (previous === value) {
        rotation = { kind: 'still-open', exposure };
      } else {
        const now = new Date();
        rotation = { kind: 'closed', exposure, rotatedAt: now.toISOString() };
        update = rotationUpdate(now, annotation);
      }
    }

    const write = !isEmptyUpdate(update);
    // An unreadable file or too many keys refuses here, before the value
    // changes, rather than after it as a half-done write.
    if (write) this.annotations.preview(name, update!);
    await this.backend.store(key, value);
    if (!write) return { rotation };
    try {
      this.annotations.update(name, update!);
    } catch (err) {
      const what = rotation.kind === 'closed'
        ? 'the rotation was not recorded, so it is still listed as exposed'
        : 'its description and metadata were not recorded';
      throw new Error(`Stored ${name}, but ${what}: ${err instanceof Error ? err.message : String(err)}`);
    }
    return { rotation };
  }

  /**
   * Record that `name`'s stored value was exposed at `at`, and where (#236).
   *
   * The value is read to confirm it is stored and to refuse a note that holds
   * it; it goes no further. An open exposure is replaced, and returned so the
   * caller can say so.
   */
  async recordExposure(name: string, where: string, at: Date): Promise<{ previous: OpenExposure | null }> {
    validateSecretName(name);
    const value = await this.getSecret(name);
    if (value === undefined) throw notStoredError(name);
    const update = exposureUpdate(at, where);
    const reason = checkAnnotation(update, value);
    if (reason) throw unrecordableExposureError(name, reason.replace('--meta exposedWhere', '--where'));
    const previous = openExposure(this.annotations.get(name));
    this.annotations.update(name, update);
    return { previous };
  }

  /** Description and metadata recorded for a name. Never reads the value. */
  getAnnotation(name: string): SecretAnnotation | undefined {
    validateSecretName(name);
    return this.annotations.get(name);
  }

  /** Every recorded description and metadata, keyed by name. Never reads a value. */
  listAnnotations(): AnnotationMap {
    return this.annotations.all();
  }

  /**
   * Retrieve a secret value by name. Returns undefined if not found.
   *
   * Asked of the backend as an exact read: a name holds no '/', so
   * `secret/<name>` is one entry and not a prefix of others (#375).
   */
  async getSecret(name: string): Promise<string | undefined> {
    validateSecretName(name);
    const key = `${SECRET_PREFIX}/${name}`;
    const result = await this.backend.resolve(key, { exact: true });
    return result[key];
  }

  /**
   * The stored secret names for `secret list`, and the names the store would
   * not answer for. Where the backend lists its own keys (`listEntryKeys`), no
   * value is handed back and one entry that cannot be read does not hide the
   * others: it is named in `unread` with the error the store gave. The local
   * store has no such listing and is read as `listSecrets` reads it.
   */
  async listSecretNames(): Promise<SecretNameListing> {
    if (typeof this.backend.listEntryKeys !== 'function') {
      return { names: await this.listSecrets(), unread: [], valuesNotChecked: 0, indexedWithoutEntry: 0, withoutCurrentVersion: 0 };
    }
    const nameOf = (fullKey: string) => fullKey.slice(SECRET_PREFIX.length + 1);
    const listing = await this.backend.listEntryKeys(SECRET_PREFIX);
    const names = listing.keys.map(nameOf).filter((name) => name).sort();
    return {
      names,
      valuesNotChecked: listing.noteValuesNotChecked ? names.length : 0,
      indexedWithoutEntry: listing.indexedWithoutEntry ?? 0,
      withoutCurrentVersion: listing.withoutCurrentVersion ?? 0,
      unread: listing.unread
        .map(({ key, error }) => ({ name: nameOf(key), error }))
        .filter((entry) => entry.name)
        .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
    };
  }

  /** List all stored secret names (no values). */
  async listSecrets(): Promise<string[]> {
    const all = await this.backend.resolve(SECRET_PREFIX);
    const names: string[] = [];
    for (const fullKey of Object.keys(all)) {
      // Keys are in format: secret/{name}
      const name = fullKey.slice(SECRET_PREFIX.length + 1);
      if (name) {
        names.push(name);
      }
    }
    return names.sort();
  }

  /**
   * Remove a secret by name, and its description and metadata. Returns true if
   * the secret existed.
   *
   * The value goes first: a damaged annotation file must not keep a credential
   * in the store. If the annotation cannot be dropped afterwards, that is
   * thrown with the value's removal stated, not hidden behind a success.
   */
  async removeSecret(name: string): Promise<boolean> {
    validateSecretName(name);
    const key = `${SECRET_PREFIX}/${name}`;
    const removed = await this.backend.delete(key);
    try {
      this.annotations.remove(name);
    } catch (err) {
      const head = removed
        ? `Removed ${name} from the store, but its description and metadata were not removed`
        : `${name} is not in the store, and its description and metadata could not be removed`;
      throw new Error(`${head}: ${err instanceof Error ? err.message : String(err)}`);
    }
    return removed;
  }

  /**
   * Load all secrets as key-value pairs. Optionally filter by name list
   * (case-insensitive); see `loadScoped` for what is read then.
   *
   * Throws if any REQUESTED name resolved to nothing. This function used to
   * filter only what the backend RETURNED, so an unmatched name left no trace
   * and was indistinguishable downstream from a name nobody asked for. Callers
   * saw a count and guessed at the cause: `run --only MISSING` blamed the
   * backend, `run --only PRESENT,MISSING` ran the command a credential short and
   * exited 0, and on an empty store `--only` was ignored entirely and the
   * command ran with nothing injected (#110).
   *
   * Requested-vs-resolved is compared here because this is the only place both
   * are in scope. Failing closed matters more than the count: a command that
   * runs without a credential it asked for surfaces later as an auth error that
   * never mentions secretless.
   */
  async loadSecrets(only?: string[]): Promise<Record<string, string>> {
    return (await this.loadScoped(only)).secrets;
  }

  /**
   * `loadSecrets`, with the names the store holds that `only` did not ask
   * for. `run --only` keeps those out of the command's environment when the
   * calling shell already exports them. Names, never their values; empty
   * without `only`.
   *
   * With `only`, a backend that can name its keys without their values
   * (`listKeyNames`) is asked for the named entries alone (`loadNamed`):
   * every backend this tool ships. A store without it (a test's stand-in)
   * is read whole and filtered, as it is without `only`.
   */
  async loadScoped(only?: string[]): Promise<{ secrets: Record<string, string>; unrequested: string[] }> {
    const normalizedOnly = only?.map((k) => k.toUpperCase());
    if (normalizedOnly && typeof this.backend.listKeyNames === 'function') {
      return this.loadNamed([...new Set(normalizedOnly)]);
    }

    const all = await this.backend.resolve(SECRET_PREFIX);
    const result: Record<string, string> = {};

    const available: string[] = [];
    for (const [fullKey, value] of Object.entries(all)) {
      const name = fullKey.slice(SECRET_PREFIX.length + 1);
      if (!name) continue;
      available.push(name);
      if (normalizedOnly && !normalizedOnly.includes(name.toUpperCase())) continue;
      result[name] = value;
    }

    if (normalizedOnly) {
      if (normalizedOnly.length === 0) throw emptyOnlyError();
      const resolved = new Set(Object.keys(result).map((n) => n.toUpperCase()));
      const unmatched = [...new Set(normalizedOnly)].filter((n) => !resolved.has(n));
      if (unmatched.length > 0) {
        throw unmatchedSecretsError(unmatched, available);
      }
    }
    const unrequested = normalizedOnly ? available.filter((name) => !Object.prototype.hasOwnProperty.call(result, name)) : [];
    return { secrets: result, unrequested };
  }

  /**
   * The entries `wanted` names (upper-cased, as `--only` compares names), each
   * asked of the backend as one exact read, and no other entry's value.
   *
   * The stored names come from `listKeyNames`, which asks for no value: they
   * settle which stored name each requested one means, whatever its case, feed
   * the near-miss hint, and are the `unrequested` names. A requested name the
   * listing does not hold is refused before any value is asked for. An entry
   * the backend refuses stops the load only when it was named, with the error
   * the backend gave for it; one that was not named is never asked.
   *
   * The listing is the backend's record of its keys, and a record can name a
   * key the store no longer holds. The exact read answers for it: a named
   * entry that reads as absent is unmatched, as it was when every entry was
   * read, and is left out of the names offered as a near miss.
   */
  private async loadNamed(wanted: string[]): Promise<{ secrets: Record<string, string>; unrequested: string[] }> {
    if (wanted.length === 0) throw emptyOnlyError();

    const stored: string[] = [];
    for (const fullKey of new Set(await this.backend.listKeyNames!(SECRET_PREFIX))) {
      const name = fullKey.slice(SECRET_PREFIX.length + 1);
      if (name) stored.push(name);
    }
    const named = stored.filter((name) => wanted.includes(name.toUpperCase()));
    const listed = new Set(named.map((name) => name.toUpperCase()));
    const unlisted = wanted.filter((n) => !listed.has(n));
    if (unlisted.length > 0) throw unmatchedSecretsError(unlisted, stored);

    const secrets: Record<string, string> = {};
    const absent = new Set<string>();
    for (const name of named) {
      const key = `${SECRET_PREFIX}/${name}`;
      const found = await this.backend.resolve(key, { exact: true });
      if (Object.prototype.hasOwnProperty.call(found, key)) secrets[name] = found[key];
      else absent.add(name);
    }

    const held = stored.filter((name) => !absent.has(name));
    const resolved = new Set(Object.keys(secrets).map((n) => n.toUpperCase()));
    const unmatched = wanted.filter((n) => !resolved.has(n));
    if (unmatched.length > 0) throw unmatchedSecretsError(unmatched, held);
    return {
      secrets,
      unrequested: held.filter((name) => !Object.prototype.hasOwnProperty.call(secrets, name)),
    };
  }
}

/** A profile named by the caller; throws when the config cannot describe it. */
function namedProfile(name: string) {
  const config = readProfiles();
  const spec = config.profiles[name];
  if (spec) return spec;
  throw new ProfileSelectionError(config.invalid[name]
    ? `Profile "${name}" cannot be used: it ${config.invalid[name]}.`
    : `Profile "${name}" is not defined.`);
}

/** A stored name `listSecretNames` could not read, and the error the store gave for it. */
export interface UnreadSecret {
  name: string;
  error: Error;
}

/** What `listSecretNames` found. */
export interface SecretNameListing {
  names: string[];
  unread: UnreadSecret[];
  /**
   * How many of `names` the command says were listed without their value being
   * looked up (`KeyListing.noteValuesNotChecked`): the store may still refuse
   * one of those values. 0 where the backend looked each value up, or has no
   * listing of its own.
   */
  valuesNotChecked: number;
  /** How many names of the backend's index have no entry in the store. Not in `names`. */
  indexedWithoutEntry: number;
  /**
   * How many names the store's own listing gave that hold no latest version
   * (`KeyListing.withoutCurrentVersion`, Vault). Not in `names`.
   */
  withoutCurrentVersion: number;
}

/** What `setSecret` did about an open exposure (#236). */
export type RotationOutcome =
  /** No exposure was open. */
  | { kind: 'none' }
  /** The new value differs from the stored one: the exposure is closed. */
  | { kind: 'closed'; exposure: OpenExposure; rotatedAt: string }
  /** The new value is the stored one: the exposure stays open. */
  | { kind: 'still-open'; exposure: OpenExposure }
  /** The annotation file could not be read, so it is not known. */
  | { kind: 'unknown'; reason: string };

export interface SetSecretResult {
  rotation: RotationOutcome;
}

/**
 * `recordExposure` on a name with no stored value. The Fix stores the value,
 * so a name `secret set` refuses gets a line saying so in its place.
 */
function notStoredError(name: string): Error {
  const lines = [
    `Secret not found: ${name}`,
    '',
    '  Nothing was recorded. An exposure is recorded against a stored value.',
    '',
  ];
  const settable = isSettableSecretName(name);
  if (!settable) lines.push(`  ${notSettableReason(name)}; give the name the secret is stored under.`, '');
  lines.push('  Verify:  secretless-ai secret list');
  if (settable) lines.push(`  Fix:     secretless-ai secret set ${name}`);
  return new Error(lines.join('\n'));
}

/** An exposure note refused by `checkAnnotation`. Nothing was recorded. */
function unrecordableExposureError(name: string, reason: string): Error {
  return new Error(
    [
      reason,
      '',
      `  Nothing was recorded for ${name}.`,
      '',
      `  Fix:     secretless-ai secret exposed ${name} --where "where it was exposed, without the value"`,
    ].join('\n'),
  );
}

/** An annotation refused by `checkAnnotation`. Nothing was stored. */
function unrecordableAnnotationError(name: string, reason: string): Error {
  return new Error(
    [
      `${reason}`,
      '',
      `  Nothing was stored, and nothing recorded for ${name} changed.`,
      '',
      `  Verify:  secretless-ai secret show ${name}`,
      `  Fix:     secretless-ai secret set ${name} --description "what it is for" --meta key=value`,
    ].join('\n'),
  );
}

/**
 * `--only ,,` parses to an empty list, which would otherwise filter
 * everything out and inject nothing while looking like a successful run.
 */
function emptyOnlyError(): Error {
  return new Error(
    '--only was given but named no secrets.\n\n' +
    '  Nothing was injected and the command was not run.\n\n' +
    '  Verify:  secretless-ai secret list\n' +
    '  Fix:     secretless-ai run --only NAME1,NAME2 -- <command>',
  );
}

/** Most unmatched names we compute a near-miss hint for. */
const MAX_HINTED = 10;


/**
 * Error for `--only` names that matched nothing.
 *
 * Names only NAMES, never values — `secret list` already prints names, and the
 * Verify line points at it. The near-miss hint is drawn from names actually in
 * the store, so it cannot suggest something that does not exist.
 */
/** `run --only` named secrets the store does not hold. */
export class UnmatchedSecretsError extends Error {
  constructor(message: string, readonly unmatched: string[]) {
    super(message);
    this.name = 'UnmatchedSecretsError';
  }
}

function unmatchedSecretsError(unmatched: string[], available: string[]): UnmatchedSecretsError {
  const plural = unmatched.length === 1 ? '' : 's';
  const lines = [
    `Requested secret${plural} not found in the store: ${unmatched.join(', ')}`,
    '',
    '  Nothing was injected and the command was not run.',
  ];

  // Hints are a bonus on top of naming every unmatched entry, so bound the work
  // rather than letting a long `--only` list multiply against a large store.
  const hints: string[] = [];
  for (const miss of unmatched.slice(0, MAX_HINTED)) {
    const near = available
      .map((name) => ({ name, d: editDistance(miss, name) }))
      .filter((c) => c.d > 0 && c.d <= NEAR_MISS_MAX)
      .sort((a, b) => a.d - b.d)[0];
    if (near) hints.push(`${miss} -> ${near.name}`);
  }
  if (hints.length > 0) {
    lines.push('', `  Did you mean:  ${hints.join('   ')}`);
  }

  // `--only` names are not checked before they arrive here, and `secret set`
  // refuses one that starts with a digit, '_' or '-' or holds another
  // character. Such a name gets a line saying so, and the Fix names the first
  // unmatched name `secret set` takes; with none, there is no Fix line.
  const refused = unmatched.filter((name) => !isSettableSecretName(name));
  if (refused.length > 0) {
    lines.push('', ...refused.map((name) => `  ${notSettableReason(name)}; give the name the secret is stored under.`));
  }

  lines.push('', '  Verify:  secretless-ai secret list');
  const settable = unmatched.find((name) => isSettableSecretName(name));
  if (settable !== undefined) lines.push(`  Fix:     secretless-ai secret set ${settable}`);
  return new UnmatchedSecretsError(lines.join('\n'), unmatched);
}

/**
 * Whether a string is usable as a secret name. Shared so the manifest parser
 * applies the SAME rule as the store instead of restating it — `.secretless`
 * used to accept `required:` and `-` as names and report them as missing
 * secrets (#112).
 */
export function isValidSecretName(name: string): boolean {
  return SAFE_NAME.test(name);
}

/** Whether `secret set` stores under this name. Narrower than the store's own rule. */
export function isSettableSecretName(name: string): boolean {
  return SETTABLE_NAME.test(name);
}

/**
 * Why a line does not offer `secret set NAME` for a name `secret set` refuses:
 * one clause with no full stop, for the caller to say what to do instead.
 * True of any refused string, so it also serves a name the store would refuse.
 */
export function notSettableReason(name: string): string {
  return `"${escapeForDisplay(name)}" cannot be stored by \`secret set\`, which takes a letter, then letters, digits, '_' or '-'`;
}

function validateSecretName(name: string): void {
  if (!SAFE_NAME.test(name)) {
    // Escaped: a command prints this message, and a line feed in the refused
    // name started a line of its own under it.
    throw new Error(
      `Invalid secret name: "${escapeForDisplay(name)}". Only alphanumeric, dash, and underscore allowed.`,
    );
  }
}
