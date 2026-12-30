import { describe, it, expect, vi, beforeEach, afterEach, afterAll } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * `warm` on a session it does not authenticate opens the store only when the
 * session is warm by its own mark, and writes no cache TTL there.
 *
 * `--ttl` is an override of how the session mark is read: `warm --ttl 30d` on
 * a mark whose own TTL ended long ago prints `Session is already warm.`, as it
 * always did. That run authenticates nothing, so it must read no secret into
 * the cache and must not save its `--ttl` as the cache TTL.
 *
 * The session mark and the cache TTL setting are the real ones here, in a home
 * made for the test and set before either module loads: the tests of
 * session.warm-preload.test.ts put a stand-in in the place of both, so the
 * override and the write were never run. The store is the real macOS Keychain
 * backend behind the real value cache, with the recorder of
 * child-recorder.test-support.ts in the place of `/usr/bin/security`: no
 * Keychain is read, listed or written. Touch ID and the broker are stand-ins.
 * Every stored value is made at run time.
 */
const testHome = vi.hoisted(() => {
  const fs = require('fs') as typeof import('fs');
  const os = require('os') as typeof import('os');
  const path = require('path') as typeof import('path');
  const original = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-warm-ttl-home-'));
  process.env.HOME = dir;
  process.env.USERPROFILE = dir;
  return { dir, original };
});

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

vi.mock('../backends/factory', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../backends/factory')>()),
  createBackend: vi.fn(),
}));

import { runWarm } from './session';
import { warm, preloadCacheForWarmSession } from '../session/warm';
import {
  getSessionStatus, writeSessionState, getSessionFilePath, MAX_SESSION_TTL_SECONDS,
} from '../session/session-state';
import { warmSession } from '../session/touchid';
import { createBackend } from '../backends/factory';
import { readCacheTtl, writeCacheTtl, writeBackendConfig } from '../backends/config';
import { CachedBackend } from '../backends/cache';
import { MacOSKeychainBackend } from '../backends/keychain-macos';
import { makeSecurityRecorder, randomValue, type Recorder } from '../backends/child-recorder.test-support';

/** Where src/backends/config.ts keeps the setting, in the home of this test. */
const getConfigPath = (): string => path.join(testHome.dir, '.secretless-ai', 'config.json');

const DAY_MS = 86_400_000;
const THIRTY_DAYS_S = 30 * 86_400;

/** The line for a session that is warm by `--ttl` alone: nothing was read. */
const NOT_OPENED = '  Cache:        not preloaded: the session\'s own TTL has ended, so no store was opened';

describe('warm on a session it does not authenticate', () => {
  let dir: string;
  let recorder: Recorder;
  let keychain: MacOSKeychainBackend;
  let out: string[];
  let err: string[];
  let values: string[];

  async function stored(key: string): Promise<void> {
    const value = randomValue(32);
    values.push(value);
    await keychain.store(key, value);
  }

  const cacheLine = (): string | undefined => out.find((line) => line.startsWith('  Cache:'));
  const valueReads = (): number =>
    recorder.calls().filter((c) => c.argv[0] === 'find-generic-password' && c.argv.includes('-w')).length;
  /** The cache TTL as config.json holds it: undefined while none was ever written. */
  const savedCacheTtl = (): unknown =>
    (JSON.parse(fs.readFileSync(getConfigPath(), 'utf-8')) as { cacheTtl?: unknown }).cacheTtl;
  /** The session mark, byte for byte: a run that authenticates nothing leaves it. */
  const sessionMark = (): string => fs.readFileSync(getSessionFilePath(), 'utf-8');

  /** A session mark written `ago` milliseconds before now, with its own TTL. */
  function sessionMarked(ttlSeconds: number, agoMs = 0): void {
    const now = Date.now();
    vi.setSystemTime(now - agoMs);
    writeSessionState(ttlSeconds);
    vi.setSystemTime(now);
  }

  beforeEach(() => {
    vi.clearAllMocks();
    // Date alone: the recorder is a real child process, and its timeouts run.
    vi.useFakeTimers({ toFake: ['Date'] });
    fs.rmSync(path.join(testHome.dir, '.secretless-ai'), { recursive: true, force: true });
    writeBackendConfig('keychain');
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-warm-ttl-test-'));
    recorder = makeSecurityRecorder();
    keychain = new MacOSKeychainBackend({ storeDir: path.join(dir, 'store') }, { securityProgram: recorder.program });
    values = [];
    out = [];
    err = [];
    vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => { out.push(...args.join(' ').split('\n')); });
    vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => { err.push(...args.join(' ').split('\n')); });

    // The stand-in for Touch ID answers yes and writes the real session mark,
    // as warmSession does once the person has authenticated.
    vi.mocked(warmSession).mockImplementation(async (ttl?: number) => {
      writeSessionState(ttl);
      return getSessionStatus();
    });
    vi.mocked(createBackend).mockImplementation(
      () => new CachedBackend(keychain, { ttlMs: 300_000, storeDir: path.join(dir, 'cache') }),
    );
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    recorder.cleanup();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  afterAll(() => {
    for (const name of ['HOME', 'USERPROFILE'] as const) {
      if (testHome.original[name] === undefined) delete process.env[name]; else process.env[name] = testHome.original[name];
    }
    fs.rmSync(testHome.dir, { recursive: true, force: true });
  });

  it('the home of this test is the one made for it', () => {
    expect(getSessionFilePath().startsWith(testHome.dir)).toBe(true);
    expect(getConfigPath().startsWith(testHome.dir)).toBe(true);
  });

  describe('a session whose own TTL ended a day ago, run with --ttl 30d', () => {
    beforeEach(async () => {
      await stored('secret/TTL_FIRST');
      await stored('mcp/client/server/TTL_SECOND');
      sessionMarked(300, DAY_MS);
      // No reader of the session but `warm --ttl` takes this mark for warm.
      expect(getSessionStatus().warm).toBe(false);
    });

    it('opens no store and reads no value', async () => {
      const readsBefore = valueReads();
      const callsBefore = recorder.calls().length;

      const code = await runWarm(['--ttl', '30d', '--no-broker']);

      expect(createBackend).not.toHaveBeenCalled();
      expect(valueReads()).toBe(readsBefore);
      expect(recorder.calls().length).toBe(callsBefore);
      expect(fs.existsSync(path.join(dir, 'cache'))).toBe(false);
      expect(code).toBe(0);
    });

    it('does not save its --ttl as the cache TTL', async () => {
      const before = readCacheTtl();
      expect(savedCacheTtl()).toBeUndefined();

      await runWarm(['--ttl', '30d', '--no-broker']);

      expect(savedCacheTtl()).toBeUndefined();
      expect(readCacheTtl()).toBe(before);
    });

    it('says the session is warm, as it did, and that nothing was preloaded; it authenticates nothing and leaves the mark', async () => {
      const mark = sessionMark();

      const code = await runWarm(['--ttl', '30d', '--no-broker']);

      expect(out).toContain('  Session is already warm.');
      expect(cacheLine()).toBe(NOT_OPENED);
      expect(out).toContain('                (to authenticate again and preload, run warm without --ttl)');
      expect(err).toEqual([]);
      for (const value of values) expect(out.join('\n')).not.toContain(value);
      expect(warmSession).not.toHaveBeenCalled();
      expect(sessionMark()).toBe(mark);
      expect(code).toBe(0);
    });

    it('the same with a keychain that would refuse: it is not asked, so nothing is refused and the exit is 0', async () => {
      recorder.setMode({ kind: 'fail', status: 36, stderr: 'security: SecKeychainSearchCopyNext: User interaction is not allowed.\n' });
      const callsBefore = recorder.calls().length;

      expect(await runWarm(['--ttl', '30d', '--no-broker'])).toBe(0);
      expect(cacheLine()).toBe(NOT_OPENED);
      expect(recorder.calls().length).toBe(callsBefore);
    });

    it('warm() of the library with that TTL opens no store and writes no cache TTL either', async () => {
      const result = await warm(THIRTY_DAYS_S, false);

      expect(result.sessionWarm).toBe(true);
      expect(result.cachePreload).toBeUndefined();
      expect(createBackend).not.toHaveBeenCalled();
      expect(savedCacheTtl()).toBeUndefined();
    });

    it('without --ttl the same mark is not warm: the person authenticates, and then the preload runs', async () => {
      const code = await runWarm(['--no-broker']);

      expect(warmSession).toHaveBeenCalledTimes(1);
      expect(out).not.toContain('  Session is already warm.');
      expect(cacheLine()).toBe('  Cache:        2 secrets preloaded');
      expect(code).toBe(0);
    });
  });

  describe('a session that is warm by its own mark', () => {
    beforeEach(async () => {
      await stored('secret/TTL_FIRST');
      sessionMarked(300, 60_000);
      expect(getSessionStatus().warm).toBe(true);
    });

    it('run with --ttl 30d: the preload runs, and the cache TTL is not written', async () => {
      const before = readCacheTtl();
      const mark = sessionMark();

      const code = await runWarm(['--ttl', '30d', '--no-broker']);

      expect(out).toContain('  Session is already warm.');
      expect(cacheLine()).toBe('  Cache:        1 secret preloaded');
      expect(code).toBe(0);
      expect(savedCacheTtl()).toBeUndefined();
      expect(readCacheTtl()).toBe(before);
      expect(warmSession).not.toHaveBeenCalled();
      expect(sessionMark()).toBe(mark);
    });

    it('run with no flag: a cache TTL the person set below the session TTL stays', async () => {
      writeCacheTtl(60);

      const code = await runWarm(['--no-broker']);

      expect(cacheLine()).toBe('  Cache:        1 secret preloaded');
      expect(code).toBe(0);
      expect(savedCacheTtl()).toBe(60);
    });

    it('run with a --ttl shorter than the time since the mark: not warm by the flag, so the person authenticates', async () => {
      const code = await runWarm(['--ttl', '30', '--no-broker']);

      expect(warmSession).toHaveBeenCalledWith(30);
      expect(cacheLine()).toBe('  Cache:        1 secret preloaded');
      expect(code).toBe(0);
    });
  });

  describe('a session that is not warm: the TTL handling of a run that authenticates is as it was', () => {
    it('--ttl 1h: the session mark carries it, the cache TTL follows it, and the next run finds the session warm', async () => {
      await stored('secret/TTL_FIRST');

      expect(await runWarm(['--ttl', '1h', '--no-broker'])).toBe(0);

      expect(warmSession).toHaveBeenCalledWith(3600);
      expect(getSessionStatus().ttlSeconds).toBe(3600);
      expect(savedCacheTtl()).toBe(3600);
      expect(cacheLine()).toBe('  Cache:        1 secret preloaded');

      // The next run, a minute later, authenticates nothing and asks the
      // store for nothing: the cache holds the preload.
      vi.setSystemTime(Date.now() + 60_000);
      out.length = 0;
      const readsBefore = valueReads();
      expect(await runWarm(['--no-broker'])).toBe(0);
      expect(out).toContain('  Session is already warm.');
      expect(cacheLine()).toBe('  Cache:        1 secret preloaded');
      expect(valueReads()).toBe(readsBefore);
      expect(warmSession).toHaveBeenCalledTimes(1);
      expect(savedCacheTtl()).toBe(3600);
    });

    it('--ttl 30d with no session mark: the person authenticates, and the mark holds the capped TTL', async () => {
      expect(await runWarm(['--ttl', '30d', '--no-broker'])).toBe(0);

      expect(warmSession).toHaveBeenCalledWith(THIRTY_DAYS_S);
      expect(getSessionStatus().ttlSeconds).toBe(MAX_SESSION_TTL_SECONDS);
    });
  });

  describe('preloadCacheForWarmSession() takes no TTL and reads the mark itself', () => {
    it('no session mark: null, and no store is opened', async () => {
      expect(await preloadCacheForWarmSession()).toBeNull();
      expect(createBackend).not.toHaveBeenCalled();
    });

    it('a mark whose own TTL has ended: null, and no store is opened', async () => {
      sessionMarked(300, DAY_MS);

      expect(await preloadCacheForWarmSession()).toBeNull();
      expect(createBackend).not.toHaveBeenCalled();
    });

    it('a mark that was changed after it was written: null, and no store is opened', async () => {
      sessionMarked(300);
      const mark = JSON.parse(sessionMark()) as { ttlSeconds: number };
      mark.ttlSeconds = THIRTY_DAYS_S;
      fs.writeFileSync(getSessionFilePath(), JSON.stringify(mark, null, 2));

      expect(await preloadCacheForWarmSession()).toBeNull();
      expect(createBackend).not.toHaveBeenCalled();
    });

    it('a warm mark: the preload, and no cache TTL written', async () => {
      await stored('secret/TTL_FIRST');
      sessionMarked(300);

      expect(await preloadCacheForWarmSession()).toEqual({ needed: true, preloaded: 1 });
      expect(savedCacheTtl()).toBeUndefined();
    });
  });
});
