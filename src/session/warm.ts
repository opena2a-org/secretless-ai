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
import { createBackend } from '../backends/factory';
import { resolveBackendType, readCacheTtl, writeCacheTtl, unsupportedBackend, UnsupportedBackendError } from '../backends/config';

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
   * a remote shell, the keychain unlocked there by the person), and the
   * session is written without the prompt. Without it, or on false, nothing
   * is written. A prompt that was shown, dismissed or timed out never gets
   * here.
   */
  withoutPrompt?: (failure: TouchIdFailure) => boolean;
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
  // before anything is authenticated or preloaded (#182). The preload below
  // discards its errors, so without this the session was reported warm for a
  // backend nothing could read.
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
    const session: WarmSessionStatus = await warmSession(ttl, { helper: options.helper, helperTimeoutMs: options.helperTimeoutMs });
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
  if (result.sessionWarm) {
    try {
      result.cachePreloaded = await preloadCache(ttl);
    } catch (err) {
      // Preload failure is non-fatal — session is still warm,
      // but individual secret accesses may trigger backend prompts.
      // A backend this version does not implement is not a failure to
      // preload: it is refused (#182).
      if (err instanceof UnsupportedBackendError) throw err;
    }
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
 * @param sessionTtlSeconds - Session TTL to sync cache TTL with
 * @returns Number of secrets preloaded into cache
 */
export async function preloadCache(sessionTtlSeconds: number): Promise<number> {
  const backendType = resolveBackendType();

  // Only preload for backends that trigger external CLI prompts.
  // Local backend uses file-based encryption with no OS prompts.
  if (backendType === 'local') {
    return 0;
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

  // Resolve all user secrets (secret/ prefix)
  try {
    const secrets = await backend.resolve('secret');
    count += Object.keys(secrets).length;
  } catch {
    // No user secrets stored — that is fine
  }

  // Resolve all MCP secrets (mcp/ prefix)
  try {
    const mcpSecrets = await backend.resolve('mcp');
    count += Object.keys(mcpSecrets).length;
  } catch {
    // No MCP secrets stored — that is fine
  }

  return count;
}
