/**
 * `warm` says why the authentication failed, and starts no session then.
 *
 * Measured on 2026-12-30, 0.23.0, on a Mac with Touch ID, signed in from
 * another device: the helper could show no prompt, what it wrote on its error
 * stream was dropped, and `warm` printed "Session warming failed. Try again
 * or check system authentication settings." and nothing else.
 *
 * A stand-in helper runs here, so the real child-process path runs on a
 * machine with no Touch ID. No run of this file starts the real helper: PATH
 * holds no `bioutil` and no `swiftc` while a test runs. A helper that was not
 * built is one a stand-in cannot show, so those cases hand `warm` the failure
 * in place of `warmSession`'s own. The stand-in store
 * holds two values, joined from fragments when the test runs, so that a
 * printed value would be seen. That a helper which showed no prompt starts no
 * session is held in warm-no-session-without-prompt.test.ts.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { writeProgram } from '../backends/child-recorder.test-support';
import type { TouchIdFailure } from '../session/touchid';

// Joined when the test runs, so no file holds one as a literal.
const VALUES = ['first', 'second'].map((word) => ['stand', 'in', word, String(Date.now() % 100000), 'Kx7'].join('-'));

const store = vi.hoisted(() => ({ cacheTtlWritten: [] as number[], values: [] as string[] }));
vi.mock('../backends/config', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../backends/config')>();
  return {
    ...actual,
    unsupportedBackend: () => undefined,
    resolveBackendType: () => 'keychain',
    readCacheTtl: () => 300,
    writeCacheTtl: (seconds: number) => { store.cacheTtlWritten.push(seconds); },
  };
});
vi.mock('../backends/factory', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../backends/factory')>();
  return {
    ...actual,
    createBackend: () => ({
      name: 'stand-in',
      resolve: async (prefix: string) => (prefix === 'secret' ? { 'secret/ALPHA_NAME': store.values[0], 'secret/BETA_NAME': store.values[1] } : {}),
      store: async () => undefined,
      delete: async () => undefined,
      healthCheck: async () => ({ healthy: true }),
    }),
  };
});

const EIGHT_HOURS = 8 * 60 * 60;

/** What the stand-in helper says and how it ends. The exit codes are the compiled helper's (touchid.ts). */
const DISMISSED = { line: 'error: the prompt was dismissed: stand-in 4712 (com.apple.LocalAuthentication -2)', exit: 4 };
const FAILED = { line: 'error: not authenticated: stand-in 4713 (com.apple.LocalAuthentication -1)', exit: 1 };
const UNAVAILABLE = { line: 'error: No authentication method available: stand-in 4715 (com.apple.LocalAuthentication -5)', exit: 2 };

describe.skipIf(process.platform === 'win32')('`warm` with a Touch ID helper that fails', () => {
  let programs: string;
  let home: string;
  let emptyPath: string;
  let runWarm: typeof import('./session').runWarm;
  const saved: Record<string, string | undefined> = {};

  beforeAll(() => {
    const base = path.resolve(process.cwd(), 'node_modules', '.cache', 'secretless-child-recorders');
    fs.mkdirSync(base, { recursive: true });
    programs = fs.mkdtempSync(path.join(base, 'secretless-warm-'));
  });
  afterAll(() => {
    fs.rmSync(programs, { recursive: true, force: true });
  });

  beforeEach(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-warm-home-'));
    emptyPath = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-warm-path-'));
    for (const name of ['HOME', 'USERPROFILE', 'PATH']) saved[name] = process.env[name];
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    // No `bioutil` and no `swiftc` can be found: the real helper is never asked for.
    process.env.PATH = emptyPath;
    store.cacheTtlWritten.length = 0;
    store.values = VALUES;
    // The session file's path is read from the home when the module loads.
    vi.resetModules();
    ({ runWarm } = await import('./session.js'));
  });
  afterEach(() => {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(emptyPath, { recursive: true, force: true });
  });

  /** A helper that writes `line` on its error stream and ends with `exit`. */
  function helper(said: { line: string; exit: number }): string {
    return writeProgram(programs, `helper-${said.exit}`, `process.stderr.write(${JSON.stringify(said.line + '\n')}); process.exit(${said.exit});`);
  }
  const sessionFile = (): string => path.join(home, '.secretless-ai', 'session.json');
  const sessionWritten = (): boolean => fs.existsSync(sessionFile());

  /** `warm` as the CLI runs it, with what it printed on both streams. */
  async function warm(args: string[], options: Parameters<typeof runWarm>[1]): Promise<{ exit: number; text: string }> {
    const chunks: string[] = [];
    const take = (...parts: unknown[]) => { chunks.push(parts.map(String).join(' ') + '\n'); };
    const spies = [vi.spyOn(console, 'log').mockImplementation(take), vi.spyOn(console, 'error').mockImplementation(take)];
    try {
      const exit = await runWarm([...args, '--no-broker'], options);
      return { exit, text: chunks.join('') };
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  }
  /** `warm` where the helper was not built: `warmSession` answers with `failure`, and nothing else of it runs. */
  async function warmNotBuilt(failure: TouchIdFailure): Promise<{ exit: number; text: string }> {
    vi.doMock('../session/touchid', async (importOriginal) => ({
      ...await importOriginal<typeof import('../session/touchid')>(),
      warmSession: async () => ({ warm: false, remainingSeconds: 0, expiresAt: '', authenticatedAt: '', ttlSeconds: 300, tampered: false, failure }),
    }));
    try {
      vi.resetModules();
      ({ runWarm } = await import('./session.js'));
      return await warm([], {});
    } finally {
      vi.doUnmock('../session/touchid');
    }
  }

  it('a. prints the line the helper wrote on its error stream, says what to do, and exits 1', async () => {
    const { exit, text } = await warm([], { helper: helper(FAILED) });
    expect(text).toContain(`  Touch ID helper: ${FAILED.line} (exit 1)\n`);
    expect(text).toContain('  The helper did not authenticate; the line above holds its reason. Run it again: secretless-ai warm\n');
    expect(text).not.toContain('Try again or check system authentication settings.');
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
    expect(store.cacheTtlWritten).toEqual([]);
  });

  it('no authentication method has a line of its own, which points at the system\'s reason', async () => {
    const { exit, text } = await warm([], { helper: helper(UNAVAILABLE) });
    expect(text).toContain(`  Touch ID helper: ${UNAVAILABLE.line} (exit 2)\n`);
    expect(text).toContain("  The helper found no authentication method to ask for; the line above holds the system's reason. Mend that, then run: secretless-ai warm\n");
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
  });

  it('without the Xcode command line tools it says so, and how to install them', async () => {
    const { exit, text } = await warmNotBuilt({ reason: 'no-tools', said: 'xcode-select: stand-in 4717, no developer tools were found', exitCode: null });
    expect(text).toContain('  Touch ID helper: xcode-select: stand-in 4717, no developer tools were found\n');
    expect(text).toContain('  The Xcode command line tools are not installed, and the Touch ID helper is built with them. Install them (xcode-select --install), then run: secretless-ai warm\n');
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
    expect(store.cacheTtlWritten).toEqual([]);
  });

  it('a helper the compiler did not build is said to be that, and no tool is named to install', async () => {
    const { exit, text } = await warmNotBuilt({ reason: 'not-built', said: 'secretless-touchid.swift:1:1: error: stand-in 4718', exitCode: 1 });
    expect(text).toContain('  Touch ID helper: secretless-touchid.swift:1:1: error: stand-in 4718 (exit 1)\n');
    expect(text).toContain('  The Touch ID helper could not be built; the line above holds what the compiler said. Run it again: secretless-ai warm\n');
    expect(text).not.toContain('xcode-select');
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
    expect(store.cacheTtlWritten).toEqual([]);
  });

  it('an exit code that other failures share gets the helper\'s own words, and no cause it did not state', async () => {
    // Exit 1 is the helper's "not authenticated" and the exit of any program
    // that fails some other way: the line under it names neither.
    const other = { line: 'stand-in 4716: ended another way', exit: 1 };
    for (const said of [FAILED, other]) {
      const { exit, text } = await warm([], { helper: helper(said) });
      expect(text, said.line).toContain(`  Touch ID helper: ${said.line} (exit ${said.exit})\n`);
      const under = text.split('\n').find((line) => line.endsWith(': secretless-ai warm'))!;
      expect(under, text).toBeDefined();
      expect(under).toContain('the line above holds');
      for (const cause of ['dismissed', 'No answer came', 'no authentication method', 'No prompt can be shown', 'could not be built', 'login password', 'System Settings']) {
        expect(under, said.line).not.toContain(cause);
      }
      expect(exit, said.line).toBe(1);
      expect(sessionWritten(), said.line).toBe(false);
    }
  });

  it('a helper that writes nothing says so, with its exit code', async () => {
    const silent = writeProgram(programs, 'helper-silent', 'process.exit(7);');
    const { exit, text } = await warm([], { helper: silent });
    expect(text).toContain('  Touch ID helper: the helper wrote nothing on its error stream (exit 7)\n');
    expect(text).toContain('  The helper did not authenticate; the line above holds its reason. Run it again: secretless-ai warm\n');
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
  });

  it('`--ttl 1d` says it was cut, the session ends in 8 hours, and the last line gives the preload count', async () => {
    const authenticates = writeProgram(programs, 'helper-0', 'process.exit(0);');
    const before = Date.now();
    const { exit, text } = await warm(['--ttl', '1d'], { helper: authenticates });
    expect(text).toContain('  --ttl 1d is more than a session may last: cut to 8 hours.\n');
    expect(exit).toBe(0);
    expect(JSON.parse(fs.readFileSync(sessionFile(), 'utf-8')).ttlSeconds).toBe(EIGHT_HOURS);
    // The last line: the count and the time the session ends.
    const last = text.trimEnd().split('\n').pop()!;
    const end = /^ {2}Preloaded 2 values\. The session ends at (\S+)\.$/.exec(last);
    expect(end, last).not.toBeNull();
    const endsIn = new Date(end![1]).getTime() - before;
    expect(endsIn).toBeGreaterThan((EIGHT_HOURS - 60) * 1000);
    expect(endsIn).toBeLessThanOrEqual((EIGHT_HOURS + 60) * 1000);
    expect(text).toContain(`  TTL:          ${EIGHT_HOURS}s (8h 0m)\n`);
    // The cache TTL, shorter before, is raised to the session's and no further.
    expect(store.cacheTtlWritten).toEqual([EIGHT_HOURS]);
    // Never a value, and never a name.
    for (const value of VALUES) expect(text).not.toContain(value);
    expect(text).not.toContain('ALPHA_NAME');
    // A helper that authenticates: the prompt was the authentication.
    expect(text).toContain('  Touch ID:     used\n');
  });

  it('`--ttl 8h` and less are not cut, and nothing says so', async () => {
    const authenticates = writeProgram(programs, 'helper-0', 'process.exit(0);');
    const { exit, text } = await warm(['--ttl', '8h'], { helper: authenticates });
    expect(exit).toBe(0);
    expect(text).not.toContain('cut to');
  });

  it('a prompt that was dismissed is said to be dismissed, and nothing is written', async () => {
    const { exit, text } = await warm([], { helper: helper(DISMISSED) });
    expect(text).toContain(`  Touch ID helper: ${DISMISSED.line} (exit 4)\n`);
    expect(text).toContain('  The prompt was dismissed. Run it again and answer the prompt: secretless-ai warm\n');
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
  });

  it('a helper that gives no answer in time is reported with the seconds it was given, and nothing is written', async () => {
    const hangs = writeProgram(programs, 'helper-hangs', "process.stderr.write('error: stand-in 4714 waits\\n'); setInterval(() => {}, 1000);");
    const { exit, text } = await warm([], { helper: hangs, helperTimeoutMs: 1_500 });
    expect(text).toContain('  Touch ID helper: no answer in 1.5 seconds: error: stand-in 4714 waits\n');
    expect(text).toContain('  No answer came in that time. Run it again and answer the prompt: secretless-ai warm\n');
    // Whether a prompt was shown was not measured.
    expect(text).not.toContain('timed out');
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
  });

  it('a helper that cannot be started is reported in the system\'s words, and nothing is written', async () => {
    const { exit, text } = await warm([], { helper: path.join(programs, 'no-such-helper') });
    expect(text).toMatch(/ {2}Touch ID helper: .*ENOENT/);
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
  });
});
