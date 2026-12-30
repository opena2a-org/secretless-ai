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

import { warmSession, isMacOS, isTouchIDAvailable } from './touchid';
import { getSessionStatus, type SessionStatus } from './session-state';
import { isDaemonRunning, spawnDaemon, getDaemonStatus } from '../broker/daemon';
import { createBackend } from '../backends/factory';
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
  /** The prefixes whose read the store refused: `secret`, `mcp` or both. */
  prefixes: string[];
  /**
   * The names recorded under those prefixes, none of which was preloaded, or
   * null when the store could not name them: then all of them were not
   * preloaded and the count is not known.
   */
  names: string[] | null;
}

/** How the preload went. */
export interface CachePreload {
  /** False for the `local` backend: it reads its own file and asks for no prompt. */
  needed: boolean;
  /** Entries the store answered for, now in the cache. */
  preloaded: number;
  /**
   * Set when the store refused all or part of the preload. With `preloaded`
   * at 0 nothing was preloaded; above 0, one prefix answered and the other
   * was refused. Absent with `preloaded` at 0: the store answered and holds
   * no entry.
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
    result.touchIdUsed = isMacOS() && isTouchIDAvailable();
    const session = await warmSession(ttl);
    result.session = session;
    result.sessionWarm = session.warm;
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
    try {
      result.cachePreload = await preloadCacheReport(ttl);
    } catch (err) {
      // A backend this version does not implement is not a failure to
      // preload: it is refused (#182).
      if (err instanceof UnsupportedBackendError) throw err;
      // The store could not be opened at all: nothing was preloaded.
      result.cachePreload = { needed: true, preloaded: 0, refused: refusalOf(err, [...PRELOAD_PREFIXES], null) };
    }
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
 * is what was preloaded. `preloadCacheReport` says what was refused.
 *
 * @param sessionTtlSeconds - Session TTL to sync cache TTL with
 * @returns Number of secrets preloaded into cache
 */
export async function preloadCache(sessionTtlSeconds: number): Promise<number> {
  return (await preloadCacheReport(sessionTtlSeconds)).preloaded;
}

/**
 * The preload, with what it met: how many entries the store answered for, and
 * what it refused. A read of a prefix the store refuses puts nothing of that
 * prefix in the cache (CachedBackend caches a prefix once its read returned),
 * so the entries not preloaded are every name recorded under it. They are
 * taken from the backend's listing of names, which asks for no value; where
 * the backend has none, or it does not answer either, `names` is null.
 *
 * Throws only what opening the backend throws. No value is kept, returned or
 * put in an error text.
 *
 * @param sessionTtlSeconds - Session TTL to sync cache TTL with
 */
export async function preloadCacheReport(sessionTtlSeconds: number): Promise<CachePreload> {
  const backendType = resolveBackendType();

  // Only preload for backends that trigger external CLI prompts.
  // Local backend uses file-based encryption with no OS prompts.
  if (backendType === 'local') {
    return { needed: false, preloaded: 0 };
  }

  // Sync cache TTL with session TTL so entries stay valid for the entire session.
  // This prevents the scenario where cache expires mid-session and triggers a popup.
  const currentCacheTtl = readCacheTtl();
  if (currentCacheTtl < sessionTtlSeconds) {
    writeCacheTtl(sessionTtlSeconds);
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
    try {
      count += Object.keys(await backend.resolve(prefix)).length;
    } catch (err) {
      if (refusedPrefixes.length === 0) firstError = err;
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
