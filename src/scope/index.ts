/**
 * Credential scope discovery orchestrator.
 *
 * Auto-detects the provider from the credential format and runs
 * provider-specific scope discovery, comparing results against stored baselines.
 */

export type {
  ScopeBaseline, ScopeCheckResult, ScopeProvider, ScopeLookup, DiscoverOptions,
} from './types';
export { GCPScopeProvider, parseServiceAccountKey, createSignedJwt } from './gcp';
export { AWSScopeProvider } from './aws';
export { VaultScopeProvider } from './vault';
export {
  saveBaseline, loadBaseline, listBaselines,
  compareToBaseline, resetBaseline,
} from './baselines';

import type { ScopeCheckResult, ScopeLookup, ScopeProvider } from './types';
import { GCPScopeProvider } from './gcp';
import { AWSScopeProvider } from './aws';
import { VaultScopeProvider } from './vault';
import { saveBaseline, compareToBaseline } from './baselines';

/**
 * Detect the scope provider from a credential's format.
 *
 * - JSON with `type: "service_account"` -> GCP
 * - Starts with `hvs.` or `s.` -> Vault
 * - Starts with `AKIA` or `ASIA` -> AWS
 */
export function detectProvider(credential: string): string | null {
  const trimmed = credential.trim();

  // GCP service account key JSON
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed.type === 'service_account') return 'gcp';
    } catch {
      // Not valid JSON
    }
  }

  // Vault token
  if (trimmed.startsWith('hvs.') || trimmed.startsWith('s.')) {
    return 'vault';
  }

  // AWS access key (AKIA for permanent, ASIA for STS temporary)
  if (/^A[KS]IA[0-9A-Z]{16}$/.test(trimmed)) {
    return 'aws';
  }

  return null;
}

/**
 * Create a ScopeProvider instance for a given provider name and credential.
 */
export function createScopeProvider(provider: string, credential: string): ScopeProvider {
  switch (provider) {
    case 'gcp':
      return new GCPScopeProvider(credential);
    case 'vault':
      // credential IS the vault token -- use it for scope inspection
      // VAULT_ADDR still comes from env (the server address doesn't change)
      return new VaultScopeProvider(undefined, credential);
    case 'aws':
      return awsProviderFor(credential);
    default:
      throw new Error(`Unsupported scope provider: "${provider}"`);
  }
}

/**
 * An AWS credential's stored value is its access key ID; the secret key that
 * signs requests comes from the environment. Every request is signed with the
 * stored key ID, so AWS either answers for that key or rejects the signature,
 * and never reports another principal's permissions under this credential's
 * name. An environment whose AWS_ACCESS_KEY_ID names a different key is refused
 * before any request: its secret key and session token belong to that key.
 */
function awsProviderFor(credential: string): AWSScopeProvider {
  const accessKeyId = credential.trim();
  const ambientKeyId = process.env.AWS_ACCESS_KEY_ID?.trim();
  if (ambientKeyId && ambientKeyId !== accessKeyId) {
    throw new Error(
      'AWS_ACCESS_KEY_ID in the environment names a different access key than this credential, ' +
      'so the secret key beside it cannot sign for this credential. Set AWS_ACCESS_KEY_ID and ' +
      'AWS_SECRET_ACCESS_KEY to this credential\'s key pair, then run the command again.',
    );
  }
  return new AWSScopeProvider(accessKeyId);
}

/**
 * Run scope discovery on a credential.
 *
 * 1. Auto-detects the provider from the credential format
 * 2. Runs provider-specific discovery to get current permissions
 * 3. Compares against the stored baseline
 * 4. Returns a ScopeCheckResult with expansion/contraction details
 *
 * If `saveAsBaseline` is true (default), the current permissions are saved
 * as the new baseline.
 */
export async function discoverScope(
  credentialName: string,
  credentialValue: string,
  options?: { saveAsBaseline?: boolean },
): Promise<ScopeCheckResult> {
  const shouldSave = options?.saveAsBaseline ?? true;

  const providerName = detectProvider(credentialValue);
  if (!providerName) {
    throw new Error(
      'Unable to detect credential provider. Supported formats: ' +
      'GCP service account key (JSON), Vault token (hvs./s. prefix), AWS access key (AKIA/ASIA prefix)',
    );
  }

  const provider = createScopeProvider(providerName, credentialValue);
  const currentPermissions = await provider.discover(credentialValue);

  const result = compareToBaseline(credentialName, providerName, currentPermissions);

  if (shouldSave) {
    saveBaseline({
      credentialName,
      provider: providerName,
      permissions: currentPermissions,
      checkedAt: result.checkedAt,
    });
  }

  return result;
}

/** Longest a lookup made to decide access may take, in milliseconds. */
export const SCOPE_LOOKUP_TIMEOUT_MS = 5_000;

/**
 * Look up what a credential can do now, for a caller that decides access on it.
 *
 * A LOOKUP THAT DOES NOT SUCCEED IS NEVER AN EMPTY LIST. An empty or short list
 * compares as "nothing was added", so a check fed one would pass exactly when
 * it could not see. A provider that is not detected, not configured, not
 * reachable, refuses, or answers in part gives `{ ok: false }`, and so does one
 * that has not answered within the time limit; the caller denies on it.
 *
 * Never rejects, saves no baseline, and carries no provider message: one may
 * quote what it was sent. `scope check <name>` prints that message on the
 * operator's own terminal.
 */
export async function lookUpScope(
  credentialValue: string,
  options?: { timeoutMs?: number },
): Promise<ScopeLookup> {
  const providerName = detectProvider(credentialValue);
  if (!providerName) return { ok: false, cause: 'failed' };

  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  // Raced as well as aborted: a request that ignores its signal must not hold
  // the decision past the limit.
  const limit = new Promise<ScopeLookup>((resolve) => {
    timer = setTimeout(() => {
      resolve({ ok: false, cause: 'timed-out' });
      controller.abort();
    }, options?.timeoutMs ?? SCOPE_LOOKUP_TIMEOUT_MS);
  });
  const lookup = async (): Promise<ScopeLookup> => {
    try {
      const permissions = await createScopeProvider(providerName, credentialValue)
        .discover(credentialValue, { signal: controller.signal, requireComplete: true });
      return { ok: true, provider: providerName, permissions };
    } catch {
      return { ok: false, cause: 'failed' };
    }
  };

  try {
    return await Promise.race([lookup(), limit]);
  } finally {
    clearTimeout(timer);
  }
}
