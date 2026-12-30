/**
 * `warm` says why the authentication failed, and starts a session in a remote
 * shell where the person has unlocked the keychain.
 *
 * Measured on 2026-12-30, 0.23.0, on a Mac with Touch ID, signed in from
 * another device: the person ran `security unlock-keychain` in that shell and
 * then `warm --ttl 8h`. The helper could show no prompt, what it wrote on its
 * error stream was dropped, and `warm` printed "Session warming failed. Try
 * again or check system authentication settings." and nothing else. No value
 * was preloaded, although the keychain answered in that shell.
 *
 * A stand-in helper and a stand-in `security` program run here, so the real
 * child-process paths run on a machine with no Touch ID and no Keychain. No
 * run of this file starts the real helper: PATH holds no `bioutil` and no
 * `swiftc` while a test runs. The stand-in store holds two values, joined
 * from fragments when the test runs, so that a printed value would be seen.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { writeProgram } from '../backends/child-recorder.test-support';
import { AGENT_RUNTIME_ENV_VARS } from '../env';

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

const UNLOCK_LOGIN = 'security unlock-keychain ~/Library/Keychains/login.keychain-db';
const REFUSAL_TEXT = 'security: SecKeychainCopySettings <default>: User interaction is not allowed.';
const GONE_ON = '  No prompt can be shown here; the keychain answers in this shell, so its unlock is taken as the authentication.';
const EIGHT_HOURS = 8 * 60 * 60;

/** What the stand-in helper says and how it ends. The exit codes are the compiled helper's (touchid.ts). */
const NO_PROMPT = { line: 'error: this session has no screen, so no prompt can be shown in it: stand-in 4711 (com.apple.LocalAuthentication -1004)', exit: 3 };
const DISMISSED = { line: 'error: the prompt was dismissed: stand-in 4712 (com.apple.LocalAuthentication -2)', exit: 4 };
const FAILED = { line: 'error: not authenticated: stand-in 4713 (com.apple.LocalAuthentication -1)', exit: 1 };

describe.skipIf(process.platform === 'win32')('`warm` with a Touch ID helper that fails', () => {
  let programs: string;
  let home: string;
  let emptyPath: string;
  let security: string;
  let runWarm: typeof import('./session').runWarm;
  const saved: Record<string, string | undefined> = {};

  beforeAll(() => {
    const base = path.resolve(process.cwd(), 'node_modules', '.cache', 'secretless-child-recorders');
    fs.mkdirSync(base, { recursive: true });
    programs = fs.mkdtempSync(path.join(base, 'secretless-warm-'));
    // Stands in for `/usr/bin/security`: it answers `show-keychain-info`, or
    // refuses it as a locked keychain does in a remote shell (exit 36).
    security = writeProgram(programs, 'security', `
const fs = require('fs');
const path = require('path');
const DIR = ${JSON.stringify(programs)};
const argv = process.argv.slice(2);
fs.appendFileSync(path.join(DIR, 'security-calls.jsonl'), JSON.stringify(argv) + '\\n');
const answers = fs.readFileSync(path.join(DIR, 'keychain'), 'utf-8') === 'answers';
if (argv[0] === 'default-keychain') {
  // The login keychain of the home the test runs in, as macOS names it.
  process.stdout.write('    "' + path.join(process.env.HOME, 'Library', 'Keychains', 'login.keychain-db') + '"\\n');
  process.exit(0);
}
if (!answers) { process.stderr.write(${JSON.stringify(REFUSAL_TEXT + '\n')}); process.exit(36); }
process.stdout.write('Keychain "' + argv[1] + '" no-timeout\\n');
process.exit(0);
`);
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
    keychain('refuses');
    fs.rmSync(path.join(programs, 'security-calls.jsonl'), { force: true });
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

  function keychain(state: 'answers' | 'refuses'): void {
    fs.writeFileSync(path.join(programs, 'keychain'), state);
  }
  function securityCalls(): string[] {
    const file = path.join(programs, 'security-calls.jsonl');
    if (!fs.existsSync(file)) return [];
    return fs.readFileSync(file, 'utf-8').split('\n').filter((l) => l.length > 0).map((l) => (JSON.parse(l) as string[])[0]);
  }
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
  /** The remote shell of the report: a terminal, no agent variable, the stand-in keychain. */
  const remoteShell = (said: { line: string; exit: number }, env: NodeJS.ProcessEnv = {}) =>
    ({ helper: helper(said), stdinIsTTY: true, env, securityProgram: security });

  it('a. prints the line the helper wrote on its error stream, says what to do, and exits 1', async () => {
    const { exit, text } = await warm([], remoteShell(FAILED));
    expect(text).toContain(`  Touch ID helper: ${FAILED.line} (exit 1)\n`);
    expect(text).toContain('  The authentication did not succeed. Run it again: secretless-ai warm\n');
    expect(text).not.toContain('Try again or check system authentication settings.');
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
    // The keychain is asked only where no prompt can be shown.
    expect(securityCalls()).toEqual([]);
  });

  it('b. in a terminal, with no agent variable and a keychain that answers, writes the session and prints the preload count', async () => {
    keychain('answers');
    const before = Date.now();
    const { exit, text } = await warm(['--ttl', '8h'], remoteShell(NO_PROMPT));
    expect(text).toContain(`  Touch ID helper: ${NO_PROMPT.line} (exit 3)\n`);
    expect(text).toContain(`${GONE_ON}\n`);
    expect(exit).toBe(0);
    expect(sessionWritten()).toBe(true);
    expect(JSON.parse(fs.readFileSync(sessionFile(), 'utf-8')).ttlSeconds).toBe(EIGHT_HOURS);

    // The last line: the count and the time the session ends.
    const last = text.trimEnd().split('\n').pop()!;
    const end = /^ {2}Preloaded 2 values\. The session ends at (\S+)\.$/.exec(last);
    expect(end, last).not.toBeNull();
    const endsIn = new Date(end![1]).getTime() - before;
    expect(endsIn).toBeGreaterThan((EIGHT_HOURS - 60) * 1000);
    expect(endsIn).toBeLessThanOrEqual((EIGHT_HOURS + 60) * 1000);

    // Never a value, and never a name.
    for (const value of VALUES) expect(text).not.toContain(value);
    expect(text).not.toContain('ALPHA_NAME');
    // It asked whether the keychain answers, and unlocked nothing.
    expect(securityCalls()).toEqual(['default-keychain', 'show-keychain-info']);
  });

  it('c. under each AI agent variable the code knows, refuses and writes nothing', async () => {
    expect(AGENT_RUNTIME_ENV_VARS.length).toBeGreaterThan(0);
    keychain('answers');
    for (const name of AGENT_RUNTIME_ENV_VARS) {
      const { exit, text } = await warm([], remoteShell(NO_PROMPT, { [name]: '1' }));
      expect(text, name).toContain(`  Touch ID helper: ${NO_PROMPT.line} (exit 3)\n`);
      expect(text, name).toContain(`  No prompt can be shown here, and an AI agent runtime is set (${name}), so nothing else is taken as the authentication.`);
      expect(text, name).not.toContain('taken as the authentication.\n');
      expect(exit, name).toBe(1);
      expect(sessionWritten(), name).toBe(false);
    }
    // Under an agent runtime the keychain is not asked at all.
    expect(securityCalls()).toEqual([]);
    expect(store.cacheTtlWritten).toEqual([]);
  });

  it('d. with a keychain that refuses, stops with the unlock command and writes nothing', async () => {
    keychain('refuses');
    const { exit, text } = await warm([], remoteShell(NO_PROMPT));
    expect(text).toContain(`  Touch ID helper: ${NO_PROMPT.line} (exit 3)\n`);
    expect(text).toContain('  No prompt can be shown here, and the keychain does not answer in this shell.');
    // The command docs/troubleshooting.md gives, at the end of the line.
    expect(text).toContain(`Unlock it, then run secretless-ai warm: ${UNLOCK_LOGIN}\n`);
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
    expect(securityCalls()).toEqual(['default-keychain', 'show-keychain-info']);
    expect(store.cacheTtlWritten).toEqual([]);
  });

  it('e. `--ttl 1d` says it was cut, and the session ends in 8 hours', async () => {
    const authenticates = writeProgram(programs, 'helper-0', 'process.exit(0);');
    const before = Date.now();
    const { exit, text } = await warm(['--ttl', '1d'], { helper: authenticates, stdinIsTTY: true, env: {}, securityProgram: security });
    expect(text).toContain('  --ttl 1d is more than a session may last: cut to 8 hours.\n');
    expect(exit).toBe(0);
    expect(JSON.parse(fs.readFileSync(sessionFile(), 'utf-8')).ttlSeconds).toBe(EIGHT_HOURS);
    const end = / The session ends at (\S+)\.\n/.exec(text);
    expect(end, text).not.toBeNull();
    const endsIn = new Date(end![1]).getTime() - before;
    expect(endsIn).toBeGreaterThan((EIGHT_HOURS - 60) * 1000);
    expect(endsIn).toBeLessThanOrEqual((EIGHT_HOURS + 60) * 1000);
    expect(text).toContain(`  TTL:          ${EIGHT_HOURS}s (8h 0m)\n`);
    // The cached values are kept as long as the session, and no longer.
    expect(store.cacheTtlWritten).toEqual([EIGHT_HOURS]);
    // A helper that authenticates: the prompt was the authentication, and the keychain was not asked.
    expect(text).toContain('  Touch ID:     used\n');
    expect(securityCalls()).toEqual([]);
  });

  it('`--ttl 8h` and less are not cut, and nothing says so', async () => {
    const authenticates = writeProgram(programs, 'helper-0', 'process.exit(0);');
    const { exit, text } = await warm(['--ttl', '8h'], { helper: authenticates, stdinIsTTY: true, env: {} });
    expect(exit).toBe(0);
    expect(text).not.toContain('cut to');
  });

  it('a prompt that was shown and dismissed is still required: the unlocked keychain is not taken in its place', async () => {
    keychain('answers');
    const { exit, text } = await warm([], remoteShell(DISMISSED));
    expect(text).toContain(`  Touch ID helper: ${DISMISSED.line} (exit 4)\n`);
    expect(text).toContain('  The prompt was dismissed. Run it again and answer the prompt: secretless-ai warm\n');
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
    expect(securityCalls()).toEqual([]);
  });

  it('a prompt that is not answered in time is reported as timed out, and the keychain is not taken in its place', async () => {
    keychain('answers');
    const hangs = writeProgram(programs, 'helper-hangs', "process.stderr.write('error: stand-in 4714 waits\\n'); setInterval(() => {}, 1000);");
    const { exit, text } = await warm([], { helper: hangs, helperTimeoutMs: 1_500, stdinIsTTY: true, env: {}, securityProgram: security });
    expect(text).toContain('  Touch ID helper: error: stand-in 4714 waits\n');
    expect(text).toContain('  The prompt timed out after 60 seconds. Run it again and answer within that time: secretless-ai warm\n');
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
    expect(securityCalls()).toEqual([]);
  });

  it('where standard input is not a terminal, refuses and does not ask the keychain', async () => {
    keychain('answers');
    const { exit, text } = await warm([], { ...remoteShell(NO_PROMPT), stdinIsTTY: false });
    expect(text).toContain(`  Touch ID helper: ${NO_PROMPT.line} (exit 3)\n`);
    expect(text).toContain('  No prompt can be shown here, and standard input is not a terminal, so nothing else is taken as the authentication.');
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
    expect(securityCalls()).toEqual([]);
  });

  it('a helper that cannot be started is reported in the system\'s words, and nothing is written', async () => {
    const { exit, text } = await warm([], { helper: path.join(programs, 'no-such-helper'), stdinIsTTY: true, env: {}, securityProgram: security });
    expect(text).toMatch(/ {2}Touch ID helper: .*ENOENT/);
    expect(exit).toBe(1);
    expect(sessionWritten()).toBe(false);
  });
});
