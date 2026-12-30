/**
 * Warm command — interactive session warmup for credential access.
 *
 * Intended to be run once before starting an AI coding session.
 * Warms the biometric session so subsequent credential access
 * doesn't trigger repeated Touch ID / 1Password prompts.
 *
 * After biometric auth, pre-loads all secrets from the configured backend
 * (1Password, keychain, etc.) into the AES-256-GCM encrypted file cache.
 * This ensures no backend CLI calls (op, security, etc.) happen during the
 * warm window — all resolve() calls hit the cache instead.
 *
 * Also ensures the broker daemon is running.
 */

import { warmSession, isMacOS, isTouchIDAvailable, type TouchIdFailure, type WarmSessionOptions, type WarmSessionStatus } from './touchid';
import { getSessionStatus, writeSessionState, type SessionStatus } from './session-state';
import { isDaemonRunning, spawnDaemon, getDaemonStatus } from '../broker/daemon';
import { createBackend, effectiveBackendName } from '../backends/factory';
import { resolveBackendType, readCacheTtl, writeCacheTtl, unsupportedBackend, UnsupportedBackendError } from '../backends/config';
import { KeychainInteractionRefusedError } from '../backends/keychain-refusal';

/** The prefixes a preload reads: the user's secrets and the MCP servers' secrets. */
const PRELOAD_PREFIXES = ['secret', 'mcp'] as const;

/**
 * What the store refused of a preload. Every text here is the store's own
 * error, as the other commands print it: it names an entry and never holds a
 * value.
 */
export interface CachePreloadRefusal {
  /** The first line of the error the store gave. */
  reason: string;
  /**
   * What the store said under that line. For a Keychain that answered "User
   * interaction is not allowed" it is the cause and the command that unlocks
   * it (keychainRefusalAdvice); for any other error, the lines of its message
   * after the first. Empty when the store said one line.
   */
  detail: string;
  /** The prefixes the store refused, in whole or for some entries: `secret`, `mcp` or both. */
  prefixes: string[];
  /**
   * The entries that were not preloaded: every name recorded under a prefix
   * whose read was refused, and each entry a store left out of a read it
   * otherwise answered. Null when the store could not name them: then all
   * under those prefixes were not preloaded and the count is not known.
   */
  names: string[] | null;
}

/** How the preload went. */
export interface CachePreload {
  /**
   * False when the store is the encrypted file of the `local` backend: it
   * reads its own file and asks for no prompt. True for every other store,
   * the OS keychain that `local` is built as while no backend is configured
   * among them.
   */
  needed: boolean;
  /** Entries the store answered for, now in the cache. */
  preloaded: number;
  /**
   * Set when the store refused all or part of the preload. With `preloaded`
   * at 0 nothing was preloaded; above 0, the store answered for some entries
   * and refused others. Absent with `preloaded` at 0: the store answered and
   * holds no entry.
   */
  refused?: CachePreloadRefusal;
}

/** The refusal an error of the store stands for. Reads the error's text and nothing else. */
function refusalOf(err: unknown, prefixes: string[], names: string[] | null): CachePreloadRefusal {
  const message = err instanceof Error ? err.message : String(err);
  const [first, ...rest] = message.split('\n');
  const detail = err instanceof KeychainInteractionRefusedError
    ? err.advice
    : rest.join('\n').replace(/^(?:[ \t]*\n)+/, '').replace(/\s+$/, '');
  return { reason: first.trim(), detail, prefixes, names };
}

export interface WarmResult {
  /** Whether the session is now warm. */
  sessionWarm: boolean;
  /** Session status after warming. */
  session: SessionStatus;
  /** Whether the broker daemon is running. */
  brokerRunning: boolean;
  /** Whether the broker was started by this command. */
  brokerStarted: boolean;
  /** Whether Touch ID was used (macOS only). */
  touchIdUsed: boolean;
  /** Number of secrets preloaded into cache. */
  cachePreloaded: number;
  /**
   * How the preload went: what was read, and what the store refused. Absent
   * when no preload ran (the session was warm already, or warming failed).
   */
  cachePreload?: CachePreload;
  /** Error message if warming failed. */
  error?: string;
  /** Why the Touch ID helper did not authenticate, in its own words. Set when it failed, also where the session was then started without it. */
  failure?: TouchIdFailure;
  /** The helper could show no prompt, and `withoutPrompt` took something else as the authentication. */
  startedWithoutPrompt?: boolean;
}

export interface WarmOptions extends WarmSessionOptions {
  /**
   * Asked when the helper says no prompt can be shown in this shell, and only
   * then. True: the caller has taken something else as the authentication (in
   * a shell with no screen, the keychain unlocked there by the person), and the
   * session is written without the prompt. Without it, or on false, nothing
   * is written. A prompt that was shown, dismissed or timed out never gets
   * here.
   */
  withoutPrompt?: (failure: TouchIdFailure) => boolean;
  /**
   * The TTL the cache TTL is raised to. Default: the session TTL asked for.
   * The `warm` command gives the TTL as the session file holds it, cut to the
   * longest a session may last, so a cached value is kept no longer than the
   * session.
   */
  cacheTtlSeconds?: number;
}

/**
 * Warm the session: authenticate once, preload cache, start broker if needed.
 *
 * @param ttlSeconds - Session TTL in seconds (default: 300 = 5 minutes)
 * @param startBrokerIfStopped - Whether to start the broker if not running
 */
export async function warm(
  ttlSeconds?: number,
  startBrokerIfStopped = true,
  options: WarmOptions = {},
): Promise<WarmResult> {
  const ttl = ttlSeconds ?? 300;

  // A config naming a backend this version does not implement is refused
  // before anything is authenticated or preloaded (#182): without this the
  // session was reported warm for a backend nothing could read.
  const unsupported = unsupportedBackend();
  if (unsupported) throw new UnsupportedBackendError(unsupported);

  const result: WarmResult = {
    sessionWarm: false,
    session: getSessionStatus(),
    brokerRunning: false,
    brokerStarted: false,
    touchIdUsed: false,
    cachePreloaded: 0,
  };

  // Check if session is already warm
  const currentStatus = getSessionStatus(ttl);
  if (currentStatus.warm) {
    result.sessionWarm = true;
    result.session = currentStatus;
    result.brokerRunning = isDaemonRunning();
    return result;
  }

  // Warm the biometric session
  try {
    result.touchIdUsed = options.helper !== undefined || (isMacOS() && isTouchIDAvailable());
    // The helper options are for tests; without one the call is as it was.
    const session: WarmSessionStatus = options.helper === undefined && options.helperTimeoutMs === undefined
      ? await warmSession(ttl)
      : await warmSession(ttl, { helper: options.helper, helperTimeoutMs: options.helperTimeoutMs });
    result.session = session;
    result.sessionWarm = session.warm;
    if (session.failure) {
      result.failure = session.failure;
      if (session.failure.reason === 'no-prompt' && options.withoutPrompt?.(session.failure) === true) {
        writeSessionState(ttl);
        result.session = getSessionStatus();
        result.sessionWarm = result.session.warm;
        result.startedWithoutPrompt = result.sessionWarm;
        result.touchIdUsed = false;
      }
    }
  } catch (err) {
    result.error = err instanceof Error ? err.message : String(err);
    return result;
  }

  // Pre-load secrets into cache so no backend CLI calls happen during the warm window.
  // This is what actually prevents 1Password popups — all subsequent resolve() calls
  // hit the encrypted file cache instead of calling `op` CLI.
  //
  // A store that refuses the preload does not stop the warm-up: the session
  // is warm and the broker is still started. What it refused is carried in
  // `cachePreload`, so the caller can say it: the first read of a secret
  // would meet the same refusal.
  if (result.sessionWarm) {
    result.cachePreload = await preloadCacheOutcome(options.cacheTtlSeconds ?? ttl);
    result.cachePreloaded = result.cachePreload.preloaded;
  }

  // Start broker if not running. It goes in a detached process of its own:
  // started in this process, it would end when the warm command exits, right
  // after being reported as started. spawnDaemon resolves only once the new
  // process answers on its port.
  result.brokerRunning = isDaemonRunning();
  if (!result.brokerRunning && startBrokerIfStopped) {
    try {
      await spawnDaemon();
      result.brokerRunning = true;
      result.brokerStarted = true;
    } catch {
      // Broker start failure is non-fatal for warm
      // Session is still warm even if broker isn't running
    }
  }

  return result;
}

/**
 * Pre-load all secrets from the configured backend into the encrypted file cache.
 *
 * Creates the configured backend (which may be CachedBackend wrapping 1Password/keychain),
 * resolves all stored secret and MCP prefixes, and writes results to the cache file.
 * This triggers one round of backend CLI calls (op, security) NOW — during warmup when
 * the user expects it — so no calls happen later during the AI coding session.
 *
 * Also syncs the cache TTL with the session TTL so cache entries don't expire
 * before the session does.
 *
 * A read the store refuses is not counted and stops nothing here: the number
 * is what was preloaded. `WarmResult.cachePreload` says what was refused.
 *
 * @param sessionTtlSeconds - Session TTL to sync cache TTL with
 * @returns Number of secrets preloaded into cache
 */
export async function preloadCache(sessionTtlSeconds: number): Promise<number> {
  return (await readIntoCache(sessionTtlSeconds)).preloaded;
}

/**
 * The preload of the run that has just authenticated, with a store that could
 * not be opened at all given as a refusal of the whole preload and not
 * thrown. It throws one thing: a backend this version does not implement,
 * which is refused and is no failure to preload (#182).
 *
 * Not exported: it takes a TTL and saves it as the cache TTL, so it is for
 * the run that has just authenticated, which is `warm()` and nothing else. A
 * run that authenticates nothing calls `preloadCacheForWarmSession`.
 *
 * @param sessionTtlSeconds - Session TTL to sync cache TTL with
 */
async function preloadCacheOutcome(sessionTtlSeconds: number): Promise<CachePreload> {
  return refusalNotThrown(() => readIntoCache(sessionTtlSeconds));
}

/** A store that could not be opened at all, as a refusal of the whole preload. */
async function refusalNotThrown(preload: () => Promise<CachePreload>): Promise<CachePreload> {
  try {
    return await preload();
  } catch (err) {
    if (err instanceof UnsupportedBackendError) throw err;
    return { needed: true, preloaded: 0, refused: refusalOf(err, [...PRELOAD_PREFIXES], null) };
  }
}

/**
 * The preload for a session that is warm already, run by the `warm` command
 * when it authenticates nothing: the run that warmed the session may have met
 * a refusal, and this is the run made after mending it. Entries the cache
 * holds are served from it, so a preload that went through asks the store
 * nothing.
 *
 * It takes no TTL, and that is the point of it. Whether the session is warm
 * is read here from the session mark with its own TTL, the one it was
 * authenticated for, as the hook and the broker read it. `warm --ttl` reads
 * the mark with the TTL of its flag and calls a mark warm whose own TTL ended
 * long ago: that word opens no store here. Null is the answer then, and for a
 * mark that is absent or was changed, and nothing was opened or read.
 *
 * It writes no cache TTL either: the run that authenticated set it, and a run
 * that authenticates nothing lengthens nothing.
 */
export async function preloadCacheForWarmSession(): Promise<CachePreload | null> {
  if (!getSessionStatus().warm) return null;
  return refusalNotThrown(() => readIntoCache());
}

/**
 * The preload, with what it met: how many entries the store answered for, and
 * what it refused. A read of a prefix the store refuses puts nothing of that
 * prefix in the cache (CachedBackend caches a prefix once its read returned),
 * so the entries not preloaded are every name recorded under it. They are
 * taken from the backend's listing of names, which asks for no value; where
 * the backend has none, or it does not answer either, `names` is null.
 *
 * A store whose prefix read leaves out an entry it would not answer for and
 * goes on (Vault) names each through `ResolveOptions.unread`: those are not
 * preloaded either, and are reported with the store's error for the first.
 *
 * Throws only what opening the backend throws. No value is kept, returned or
 * put in an error text.
 *
 * With `sessionTtlSeconds` the cache TTL is raised to it first, for the run
 * that has just authenticated a session of that TTL; without it no setting
 * is written.
 *
 * @param sessionTtlSeconds - Session TTL to sync cache TTL with
 */
async function readIntoCache(sessionTtlSeconds?: number): Promise<CachePreload> {
  const backendType = resolveBackendType();

  // Only preload for backends that trigger external CLI prompts.
  // Local backend uses file-based encryption with no OS prompts.
  //
  // Asked of the store `createBackend` builds, not of the configured word:
  // with no backend configured the type is `local` and the store is the OS
  // keychain where there is one (#34). Deciding by the word skipped the
  // preload there and reported a keychain that refuses as needing none.
  if (effectiveBackendName(backendType) === 'local') {
    return { needed: false, preloaded: 0 };
  }

  // Sync cache TTL with session TTL so entries stay valid for the entire session.
  // This prevents the scenario where cache expires mid-session and triggers a popup.
  if (sessionTtlSeconds !== undefined) {
    const currentCacheTtl = readCacheTtl();
    if (currentCacheTtl < sessionTtlSeconds) {
      writeCacheTtl(sessionTtlSeconds);
    }
  }

  // Create the backend — factory wraps it with CachedBackend automatically.
  // The CachedBackend will call the inner backend (1Password/keychain/vault)
  // on cache miss, then store results in the encrypted file cache.
  const backend = createBackend(backendType);

  let count = 0;
  let firstError: unknown;
  const refusedPrefixes: string[] = [];
  let names: string[] | null = [];

  // The user's secrets (secret/ prefix), then the MCP secrets (mcp/ prefix).
  // A store that holds none under a prefix answers with no entry; a throw is
  // a read the store did not answer.
  for (const prefix of PRELOAD_PREFIXES) {
    // Entries the store left out of a read it otherwise answered.
    const leftOut: string[] = [];
    try {
      const found = await backend.resolve(prefix, {
        unread: (key, error) => {
          if (refusedPrefixes.length === 0 && leftOut.length === 0) firstError = error;
          leftOut.push(key);
        },
      });
      count += Object.keys(found).length;
      if (leftOut.length > 0) {
        refusedPrefixes.push(prefix);
        if (names !== null) names = [...names, ...leftOut];
      }
    } catch (err) {
      if (refusedPrefixes.length === 0 && leftOut.length === 0) firstError = err;
      refusedPrefixes.push(prefix);
      let recorded: string[] | null = null;
      try {
        recorded = typeof backend.listKeyNames === 'function' ? await backend.listKeyNames(prefix) : null;
      } catch {
        // The listing did not answer either: the names are not known.
      }
      names = names !== null && recorded !== null && recorded.length > 0 ? [...names, ...recorded] : null;
    }
  }

  if (refusedPrefixes.length === 0) return { needed: true, preloaded: count };
  return { needed: true, preloaded: count, refused: refusalOf(firstError, refusedPrefixes, names) };
}
