/**
 * Two decisions that no other test held.
 *
 * - `formatRemainingTime` reads `expired` once no time is left, and a duration
 *   while any is left.
 * - `createBackend('vault')` needs the server address and the token. With one
 *   of the two missing it refuses, as it does with both missing.
 *
 * Both functions are imported from their source files. HOME is a temporary
 * directory for every test, and building a backend sends no request.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { UnreachableBackendError, createBackend } from './backends/factory';
import { LocalBackend } from './backends/local';
import { formatRemainingTime } from './commands/utils';

describe('formatRemainingTime: where remaining time turns into "expired"', () => {
  it('reads "expired" when exactly no time is left', () => {
    expect(formatRemainingTime(0)).toBe('expired');
  });

  it('reads "expired" one second past the end', () => {
    expect(formatRemainingTime(-1)).toBe('expired');
  });

  it('reads a duration while one second is left', () => {
    expect(formatRemainingTime(1)).toBe('1s');
  });
});

describe('createBackend("vault"): the address and the token are both required', () => {
  const REASON = 'VAULT_ADDR and VAULT_TOKEN must be set';
  // Placeholders, joined here so that the file holds neither as one string.
  // The host is under .invalid, which resolves nowhere.
  const ADDR = ['https://', ['vault', 'invalid'].join('.')].join('');
  const TOKEN = ['placeholder', 'for', 'this', 'test'].join('-');

  /** Each environment that holds only one of the two. */
  const ONE_MISSING: ReadonlyArray<{ when: string; addr: string | undefined; token: string | undefined }> = [
    { when: 'the address is set and the token is not', addr: ADDR, token: undefined },
    { when: 'the token is set and the address is not', addr: undefined, token: TOKEN },
    { when: 'the address is set and the token is empty', addr: ADDR, token: '' },
    { when: 'the token is set and the address is empty', addr: '', token: TOKEN },
  ];

  let home: string;

  function setVaultEnv(addr: string | undefined, token: string | undefined): void {
    vi.stubEnv('VAULT_ADDR', addr);
    vi.stubEnv('VAULT_TOKEN', token);
  }

  beforeEach(() => {
    // The backend configuration and the value cache are read under HOME.
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-vault-env-'));
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    fs.rmSync(home, { recursive: true, force: true });
  });

  it.each(ONE_MISSING)('refuses and returns no backend when $when', ({ addr, token }) => {
    setVaultEnv(addr, token);

    let built: unknown;
    let thrown: unknown;
    try {
      built = createBackend('vault');
    } catch (err) {
      thrown = err;
    }

    expect(built).toBeUndefined();
    expect(thrown).toBeInstanceOf(UnreachableBackendError);
    const refusal = thrown as UnreachableBackendError;
    expect(refusal.backendType).toBe('vault');
    expect(refusal.reason).toBe(REASON);
  });

  it.each(ONE_MISSING)('gives a non-strict caller the local store, and says so, when $when', ({ addr, token }) => {
    setVaultEnv(addr, token);
    const stderr = vi.spyOn(console, 'error').mockImplementation(() => {});

    const backend = createBackend('vault', { storeDir: path.join(home, 'store') }, false);

    expect(backend).toBeInstanceOf(LocalBackend);
    const printed = stderr.mock.calls.map((call) => call.join(' ')).join('\n');
    expect(printed).toContain(`backend "vault" unreachable (${REASON})`);
  });

  it('refuses when neither is set', () => {
    setVaultEnv(undefined, undefined);
    expect(() => createBackend('vault')).toThrow(UnreachableBackendError);
  });

  it('builds the Vault backend when both are set', () => {
    setVaultEnv(ADDR, TOKEN);
    // A source is built without the cache layer, so the name is Vault's own.
    expect(createBackend('vault', undefined, true, { role: 'source' }).name).toBe('vault');
  });
});
