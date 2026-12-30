import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * `warm` says how its preload went: N preloaded, nothing stored, or NOT
 * preloaded with the store's own reason, and it exits 1 for the last.
 *
 * The store is the real macOS Keychain backend behind the real value cache,
 * with the recorder of child-recorder.test-support.ts in the place of
 * `/usr/bin/security`: the backend's own child process path runs, and no
 * Keychain is read, listed or written. Its index and the cache are in a
 * directory made for the test. Touch ID, the session file and the broker are
 * stand-ins, so nothing asks for a person and no process is left running.
 * Every stored value is made at run time.
 */

vi.mock('../session/session-state', () => ({
  getSessionStatus: vi.fn(),
  writeSessionState: vi.fn(),
  clearSessionState: vi.fn(),
}));

vi.mock('../session/touchid', () => ({
  warmSession: vi.fn(),
  isMacOS: vi.fn().mockReturnValue(false),
  isTouchIDAvailable: vi.fn().mockReturnValue(false),
}));

vi.mock('../broker/daemon', () => ({
  isDaemonRunning: vi.fn().mockReturnValue(false),
  startDaemon: vi.fn().mockResolvedValue(undefined),
  spawnDaemon: vi.fn().mockResolvedValue({}),
  getDaemonStatus: vi.fn().mockReturnValue({}),
}));

// The factory's own answer to "which store does `local` build here" is kept
// (effectiveBackendName): only the store it opens is the stand-in.
vi.mock('../backends/factory', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../backends/factory')>()),
  createBackend: vi.fn(),
}));

vi.mock('../backends/config', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../backends/config')>()),
  unsupportedBackend: vi.fn().mockReturnValue(undefined),
  resolveBackendType: vi.fn().mockReturnValue('keychain'),
  readCacheTtl: vi.fn().mockReturnValue(300),
  writeCacheTtl: vi.fn(),
}));

import { runWarm } from './session';
import { warm, preloadCache } from '../session/warm';
import { getSessionStatus } from '../session/session-state';
import { warmSession } from '../session/touchid';
import { spawnDaemon } from '../broker/daemon';
import { createBackend, isKeychainLikely } from '../backends/factory';
import { resolveBackendType, writeBackendConfig } from '../backends/config';
import { CachedBackend } from '../backends/cache';
import { MacOSKeychainBackend } from '../backends/keychain-macos';
import { VaultBackend } from '../backends/vault';
import { isRemoteSignIn, keychainRefusalAdvice } from '../backends/keychain-refusal';
import type { WritableSecretBackend } from '../backends/types';
import { makeSecurityRecorder, randomValue, type Recorder } from '../backends/child-recorder.test-support';

const hex = (s: string) => Buffer.from(s, 'utf-8').toString('hex');

/**
 * Whether `text` shows any of `values`, whole or in part, as it is or as hex:
 * any eight characters in a row. Eight and not fewer: the values are random,
 * and a shorter run of one meets a date or a word of the output by chance.
 */
function showsAny(text: string, values: readonly string[]): boolean {
  return values.flatMap((v) => [v, hex(v)]).some((form) => {
    for (let i = 0; i + 8 <= form.length; i++) {
      if (text.includes(form.slice(i, i + 8))) return true;
    }
    return false;
  });
}

/** What `security` prints for a login keychain that is locked where no dialog can be shown. */
const REFUSED = { kind: 'fail', status: 36, stderr: 'security: SecKeychainSearchCopyNext: User interaction is not allowed.\n' } as const;

/** The keychain the recorder's `default-keychain` names. */
const RECORDER_KEYCHAIN = '/Users/x/Library/Keychains/login.keychain-db';

const OLD_LINE = 'no secrets to preload';

describe('warm reports the preload as it went', () => {
  let dir: string;
  let recorder: Recorder;
  let keychain: MacOSKeychainBackend;
  let out: string[];
  let err: string[];
  /** Every value stored in the stand-in, to hold against all that is printed. */
  let values: string[];
  let home: string | undefined;

  /** Put an entry in the stand-in Keychain, past the cache, as an earlier `secret set` did. */
  async function stored(key: string): Promise<string> {
    const value = randomValue(32);
    values.push(value);
    await keychain.store(key, value);
    return value;
  }

  /** The backend `warm` opens: the value cache, empty, over the stand-in Keychain. */
  function cached(inner: WritableSecretBackend = keychain): CachedBackend {
    return new CachedBackend(inner, { ttlMs: 300_000, storeDir: path.join(dir, 'cache') });
  }

  const printed = (): string => [...out, ...err].join('\n');
  const cacheLine = (): string | undefined => out.find((line) => line.startsWith('  Cache:'));
  const valueReads = (): number =>
    recorder.calls().filter((c) => c.argv[0] === 'find-generic-password' && c.argv.includes('-w')).length;

  function expectNoValuePrinted(): void {
    expect(values.length).toBeGreaterThan(0);
    expect(showsAny(printed(), values)).toBe(false);
  }

  beforeEach(() => {
    vi.clearAllMocks();
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-warm-preload-test-'));
    // The configuration read is this directory's, which holds none: no file
    // of the machine's own home is read or written.
    home = process.env.HOME;
    process.env.HOME = dir;
    recorder = makeSecurityRecorder();
    keychain = new MacOSKeychainBackend({ storeDir: path.join(dir, 'store') }, { securityProgram: recorder.program });
    values = [];
    out = [];
    err = [];
    vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => { out.push(...args.join(' ').split('\n')); });
    vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => { err.push(...args.join(' ').split('\n')); });

    const notWarm = { warm: false, tampered: false, remainingSeconds: 0, expiresAt: '', authenticatedAt: '', ttlSeconds: 300 };
    vi.mocked(getSessionStatus).mockReturnValue(notWarm);
    vi.mocked(warmSession).mockResolvedValue({
      ...notWarm,
      warm: true,
      remainingSeconds: 300,
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      authenticatedAt: new Date().toISOString(),
    });
    vi.mocked(resolveBackendType).mockReturnValue('keychain');
    vi.mocked(createBackend).mockImplementation(() => cached());
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    if (home === undefined) delete process.env.HOME; else process.env.HOME = home;
    recorder.cleanup();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('a Keychain that refuses every call: NOT preloaded with its reason and the unlock command, exit 1', async () => {
    await stored('secret/WARM_FIRST');
    await stored('mcp/client/server/WARM_SECOND');
    recorder.setMode(REFUSED);

    const code = await runWarm([]);

    expect(code).toBe(1);
    expect(cacheLine()).toBe('  Cache:        NOT preloaded: The macOS Keychain would not return "secret/WARM_FIRST".');
    expect(printed()).not.toContain(OLD_LINE);
    // The cause and the command are the ones every other command prints: the
    // refusal's own text, and `default-keychain` refused too, so the login
    // keychain is named.
    const advice = keychainRefusalAdvice({ remote: isRemoteSignIn(), defaultKeychain: null });
    expect(err.join('\n')).toContain(advice);
    expect(err).toContain('    security unlock-keychain ~/Library/Keychains/login.keychain-db');
    // Everything else it did is kept and reported as it is.
    expect(out).toContain('  Session is warm.');
    expect(out).toContain('  Broker:       started (was not running)');
    expect(spawnDaemon).toHaveBeenCalledTimes(1);
    expect(printed()).not.toContain('You can now use AI tools');
    // Reachability witness: the stand-in was asked for a value and refused.
    expect(valueReads()).toBeGreaterThan(0);
    expectNoValuePrinted();
  });

  it('a Keychain that refuses values alone: NOT preloaded, and the unlock command names the keychain it gave', async () => {
    await stored('secret/WARM_FIRST');
    recorder.setMode({ kind: 'values-refused' });

    const code = await runWarm(['--no-broker']);

    expect(code).toBe(1);
    expect(cacheLine()).toBe('  Cache:        NOT preloaded: The macOS Keychain would not return "secret/WARM_FIRST".');
    expect(printed()).not.toContain(OLD_LINE);
    expect(err.join('\n')).toContain(keychainRefusalAdvice({ remote: isRemoteSignIn(), defaultKeychain: RECORDER_KEYCHAIN }));
    expect(err).toContain(`    security unlock-keychain ${RECORDER_KEYCHAIN}`);
    expect(out).toContain('  Session is warm.');
    expect(out).toContain('  Broker:       not running (start with: secretless-ai broker start)');
    expect(spawnDaemon).not.toHaveBeenCalled();
    expectNoValuePrinted();
  });

  it('a Keychain that answers for one prefix and refuses the other: both counts, the names not read, exit 1', async () => {
    await stored('secret/WARM_FIRST');
    await stored('secret/WARM_SECOND');
    await stored('mcp/client/server/WARM_THIRD');
    recorder.setMode({ kind: 'values-refused', under: 'mcp' });

    const code = await runWarm(['--no-broker']);

    expect(code).toBe(1);
    expect(cacheLine()).toBe(
      '  Cache:        2 secrets preloaded, 1 NOT preloaded: The macOS Keychain would not return "mcp/client/server/WARM_THIRD".',
    );
    expect(out).toContain('  Not read:     mcp/client/server/WARM_THIRD');
    expect(err).toContain(`    security unlock-keychain ${RECORDER_KEYCHAIN}`);
    expectNoValuePrinted();

    // What was preloaded is served from the cache: the store is not asked again.
    const before = valueReads();
    const again = await cached().resolve('secret');
    expect(Object.keys(again).sort()).toEqual(['secret/WARM_FIRST', 'secret/WARM_SECOND']);
    expect(valueReads()).toBe(before);
  });

  it('a store that refuses one prefix and cannot name its entries: "not preloaded: all", exit 1', async () => {
    const value = randomValue(32);
    values.push(value);
    const unnamed: WritableSecretBackend = {
      name: 'stand-in',
      resolve: async (prefix: string) => {
        if (prefix === 'secret') return { 'secret/WARM_FIRST': value };
        throw new Error('The stand-in store would not answer for mcp.\n\n  Fix:     start the stand-in store');
      },
      store: async () => {},
      delete: async () => false,
      healthCheck: async () => ({ healthy: true, latencyMs: 0 }),
    };
    vi.mocked(createBackend).mockImplementation(() => cached(unnamed));

    const code = await runWarm(['--no-broker']);

    expect(code).toBe(1);
    expect(cacheLine()).toBe(
      '  Cache:        1 secret preloaded, not preloaded: all under mcp/. The stand-in store would not answer for mcp.',
    );
    expect(out.some((line) => line.startsWith('  Not read:'))).toBe(false);
    expect(err).toContain('  Fix:     start the stand-in store');
    expectNoValuePrinted();
  });

  it('a store that cannot be opened: NOT preloaded with its reason, exit 1', async () => {
    vi.mocked(createBackend).mockImplementation(() => {
      throw new Error('The stand-in store is not reachable.\n\n  Verify:  stand-in status');
    });

    const code = await runWarm(['--no-broker']);

    expect(code).toBe(1);
    expect(cacheLine()).toBe('  Cache:        NOT preloaded: The stand-in store is not reachable.');
    expect(err).toContain('  Verify:  stand-in status');
    expect(out).toContain('  Session is warm.');
  });

  it('an empty store: the nothing-stored line, exit 0, and no value was asked for', async () => {
    const code = await runWarm(['--no-broker']);

    expect(code).toBe(0);
    expect(cacheLine()).toBe('  Cache:        nothing stored (the store answered and holds no entry)');
    expect(printed()).not.toContain(OLD_LINE);
    expect(printed()).not.toContain('NOT preloaded');
    expect(out).toContain('  You can now use AI tools without repeated auth prompts.');
    expect(err).toEqual([]);
    expect(createBackend).toHaveBeenCalledTimes(1);
    expect(valueReads()).toBe(0);
  });

  it('a store that answers: the count, exit 0', async () => {
    await stored('secret/WARM_FIRST');
    await stored('secret/WARM_SECOND');
    await stored('mcp/client/server/WARM_THIRD');

    const code = await runWarm(['--no-broker']);

    expect(code).toBe(0);
    expect(cacheLine()).toBe('  Cache:        3 secrets preloaded');
    expect(printed()).not.toContain('NOT preloaded');
    expect(out).toContain('  You can now use AI tools without repeated auth prompts.');
    expect(err).toEqual([]);
    expectNoValuePrinted();
  });

  it('one entry is "1 secret preloaded"', async () => {
    await stored('secret/WARM_FIRST');
    expect(await runWarm(['--no-broker'])).toBe(0);
    expect(cacheLine()).toBe('  Cache:        1 secret preloaded');
  });

  it('the local backend needs no preload: its own line, exit 0, and no store is opened', async () => {
    // `local` as a person chose it: the configuration names it, so it is the encrypted file.
    writeBackendConfig('local');
    vi.mocked(resolveBackendType).mockReturnValue('local');

    const code = await runWarm(['--no-broker']);

    expect(code).toBe(0);
    expect(cacheLine()).toBe('  Cache:        no preload needed (the local backend asks for no prompt)');
    expect(createBackend).not.toHaveBeenCalled();
    expect(err).toEqual([]);
  });

  describe('a caller that is not the command', () => {
    it('warm() over a refusing Keychain resolves as before, prints nothing and carries what the preload met', async () => {
      await stored('secret/WARM_FIRST');
      recorder.setMode(REFUSED);

      const result = await warm(300);

      expect(result.sessionWarm).toBe(true);
      expect(result.error).toBeUndefined();
      expect(result.cachePreloaded).toBe(0);
      expect(result.brokerStarted).toBe(true);
      expect(result.brokerRunning).toBe(true);
      expect(printed()).toBe('');
      expect(result.cachePreload?.refused?.reason).toBe('The macOS Keychain would not return "secret/WARM_FIRST".');
      expect(result.cachePreload?.refused?.detail).toContain('security unlock-keychain ');
      expect(showsAny(JSON.stringify(result), values)).toBe(false);
    });

    it('preloadCache() over a refusing Keychain still returns the number preloaded, throws nothing and prints nothing', async () => {
      await stored('secret/WARM_FIRST');
      await stored('mcp/client/server/WARM_SECOND');
      recorder.setMode({ kind: 'values-refused', under: 'mcp' });

      await expect(preloadCache(300)).resolves.toBe(1);
      recorder.setMode(REFUSED);
      vi.mocked(createBackend).mockImplementation(() => cached());
      fs.rmSync(path.join(dir, 'cache'), { recursive: true, force: true });
      await expect(preloadCache(300)).resolves.toBe(0);
      expect(printed()).toBe('');
    });
  });

  // With no backend configured the type resolves to `local`, and the factory
  // builds the OS keychain for it where there is one. The preload is decided
  // by the store that is built, not by the configured word.
  describe('no backend configured, so the store is the OS keychain', () => {
    const whereTheDefaultIsTheKeychain = isKeychainLikely().available ? it : it.skip;

    whereTheDefaultIsTheKeychain('a Keychain that refuses: NOT preloaded with its reason, exit 1, and never "no preload needed"', async () => {
      await stored('secret/WARM_FIRST');
      recorder.setMode(REFUSED);
      vi.mocked(resolveBackendType).mockReturnValue('local');

      const code = await runWarm(['--no-broker']);

      expect(printed()).not.toContain('no preload needed');
      expect(cacheLine()).toBe('  Cache:        NOT preloaded: The macOS Keychain would not return "secret/WARM_FIRST".');
      expect(code).toBe(1);
      expect(err).toContain('    security unlock-keychain ~/Library/Keychains/login.keychain-db');
      expect(createBackend).toHaveBeenCalledWith('local');
      expect(valueReads()).toBeGreaterThan(0);
      expectNoValuePrinted();
    });

    whereTheDefaultIsTheKeychain('a Keychain that answers: the count, exit 0', async () => {
      await stored('secret/WARM_FIRST');
      vi.mocked(resolveBackendType).mockReturnValue('local');

      expect(await runWarm(['--no-broker'])).toBe(0);
      expect(cacheLine()).toBe('  Cache:        1 secret preloaded');
      expectNoValuePrinted();
    });
  });

  // A refused run has written the session mark. The run after the store was
  // mended finds the session warm, and it is the run that must preload.
  describe('the session is warm already', () => {
    const warmAlready = () => vi.mocked(getSessionStatus).mockReturnValue({
      warm: true,
      tampered: false,
      remainingSeconds: 250,
      expiresAt: new Date(Date.now() + 250_000).toISOString(),
      authenticatedAt: new Date().toISOString(),
      ttlSeconds: 300,
    });

    it('after a refused preload and an unlocked keychain, the next run preloads and exits 0', async () => {
      await stored('secret/WARM_FIRST');
      await stored('mcp/client/server/WARM_SECOND');
      recorder.setMode(REFUSED);
      expect(await runWarm(['--no-broker'])).toBe(1);

      // The keychain is unlocked; the session mark of the first run stands.
      recorder.setMode({ kind: 'ok' });
      warmAlready();
      out.length = 0;
      err.length = 0;
      const readsBefore = valueReads();

      const code = await runWarm(['--no-broker']);

      expect(out).toContain('  Session is already warm.');
      expect(cacheLine()).toBe('  Cache:        2 secrets preloaded');
      expect(code).toBe(0);
      expect(valueReads()).toBeGreaterThan(readsBefore);
      // No second authentication, no second session mark, no broker start.
      expect(warmSession).toHaveBeenCalledTimes(1);
      expect(spawnDaemon).not.toHaveBeenCalled();
      expectNoValuePrinted();
    });

    it('a keychain that still refuses: NOT preloaded and exit 1 again, not "already warm" and exit 0', async () => {
      await stored('secret/WARM_FIRST');
      recorder.setMode(REFUSED);
      warmAlready();

      const code = await runWarm(['--no-broker']);

      expect(out).toContain('  Session is already warm.');
      expect(cacheLine()).toBe('  Cache:        NOT preloaded: The macOS Keychain would not return "secret/WARM_FIRST".');
      expect(code).toBe(1);
      expect(warmSession).not.toHaveBeenCalled();
      expectNoValuePrinted();
    });

    it('a preload that is in the cache already asks the store for nothing', async () => {
      await stored('secret/WARM_FIRST');
      expect(await runWarm(['--no-broker'])).toBe(0);
      warmAlready();
      out.length = 0;
      const readsBefore = valueReads();

      expect(await runWarm(['--no-broker'])).toBe(0);
      expect(cacheLine()).toBe('  Cache:        1 secret preloaded');
      expect(valueReads()).toBe(readsBefore);
    });

    it('warm() of the library on a warm session opens no store, as before', async () => {
      await stored('secret/WARM_FIRST');
      warmAlready();

      const result = await warm(300);

      expect(result.sessionWarm).toBe(true);
      expect(result.cachePreloaded).toBe(0);
      expect(createBackend).not.toHaveBeenCalled();
      expect(printed()).toBe('');
    });
  });

  // Vault's prefix read lists the names and reads each: a token that may list
  // and not read gets an answer with those entries left out, and no error.
  describe('a Vault token that may list and not read', () => {
    const addr = ['http://127.0.0.1', '8200'].join(':');
    let refusedNames: Set<string>;
    let vaultValues: Record<string, string>;
    let requests: string[];

    /** The backend `warm` opens: the value cache over Vault, whose server is the stand-in below. */
    function vault(): CachedBackend {
      return cached(new VaultBackend({ addr, token: randomValue(24) }));
    }

    beforeEach(() => {
      refusedNames = new Set();
      vaultValues = {};
      requests = [];
      vi.mocked(resolveBackendType).mockReturnValue('vault');
      vi.mocked(createBackend).mockImplementation(() => vault());
      // KV v2 as the backend asks it: a prefix is no entry (404), its metadata
      // LIST names the keys, and each key's read is answered or refused (403).
      vi.stubGlobal('fetch', vi.fn(async (url: string, init: { method: string }) => {
        const at = url.slice(`${addr}/v1/secret/`.length);
        requests.push(`${init.method} ${at}`);
        if (init.method === 'LIST') {
          const prefix = at.slice('metadata/'.length);
          const keys = Object.keys(vaultValues).filter((k) => k.startsWith(`${prefix}/`)).map((k) => k.slice(prefix.length + 1));
          return keys.length > 0
            ? { ok: true, status: 200, json: async () => ({ data: { keys } }) }
            : { ok: false, status: 404, json: async () => ({}) };
        }
        const key = at.slice('data/'.length);
        if (!(key in vaultValues)) return { ok: false, status: 404, json: async () => ({}) };
        if (refusedNames.has(key)) return { ok: false, status: 403, json: async () => ({ errors: ['permission denied'] }) };
        return { ok: true, status: 200, json: async () => ({ data: { data: { value: vaultValues[key] } } }) };
      }));
    });

    function inVault(key: string, refused: boolean): void {
      const value = randomValue(32);
      values.push(value);
      vaultValues[key] = value;
      if (refused) refusedNames.add(key);
    }

    it('every read refused: NOT preloaded with the reason, exit 1, and not "nothing stored"', async () => {
      inVault('secret/VAULT_FIRST', true);
      inVault('secret/VAULT_SECOND', true);

      const code = await runWarm(['--no-broker']);

      expect(printed()).not.toContain('nothing stored');
      expect(cacheLine()).toBe('  Cache:        NOT preloaded: Vault: permission denied reading "secret/VAULT_FIRST"');
      expect(code).toBe(1);
      expect(requests).toContain('GET data/secret/VAULT_FIRST');
      expectNoValuePrinted();
    });

    it('one read answered and one refused: both counts, the name not read, exit 1', async () => {
      inVault('secret/VAULT_FIRST', false);
      inVault('secret/VAULT_SECOND', true);

      const code = await runWarm(['--no-broker']);

      expect(cacheLine()).toBe('  Cache:        1 secret preloaded, 1 NOT preloaded: Vault: permission denied reading "secret/VAULT_SECOND"');
      expect(out).toContain('  Not read:     secret/VAULT_SECOND');
      expect(code).toBe(1);
      expectNoValuePrinted();
    });

    it('a part that was refused is not kept as the whole: the next run asks Vault again and says the same', async () => {
      inVault('secret/VAULT_FIRST', false);
      inVault('secret/VAULT_SECOND', true);
      expect(await runWarm(['--no-broker'])).toBe(1);

      vi.mocked(getSessionStatus).mockReturnValue({
        warm: true, tampered: false, remainingSeconds: 250, expiresAt: new Date(Date.now() + 250_000).toISOString(),
        authenticatedAt: new Date().toISOString(), ttlSeconds: 300,
      });
      out.length = 0;
      requests.length = 0;

      const code = await runWarm(['--no-broker']);

      expect(requests).toContain('GET data/secret/VAULT_SECOND');
      expect(cacheLine()).toBe('  Cache:        1 secret preloaded, 1 NOT preloaded: Vault: permission denied reading "secret/VAULT_SECOND"');
      expect(code).toBe(1);

      // The policy is mended: the run after it preloads both.
      refusedNames.clear();
      out.length = 0;
      expect(await runWarm(['--no-broker'])).toBe(0);
      expect(cacheLine()).toBe('  Cache:        2 secrets preloaded');
      expectNoValuePrinted();
    });

    it('every read answered: the count, exit 0', async () => {
      inVault('secret/VAULT_FIRST', false);
      inVault('mcp/client/server/VAULT_SECOND', false);

      expect(await runWarm(['--no-broker'])).toBe(0);
      expect(cacheLine()).toBe('  Cache:        2 secrets preloaded');
      expectNoValuePrinted();
    });
  });
});
