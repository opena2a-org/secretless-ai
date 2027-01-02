/**
 * `warm` starts no session where the Touch ID helper showed no prompt.
 *
 * A version of `warm` that was built and not released wrote the session
 * without the prompt when the helper ended "no prompt can be shown" and four
 * things held: no AI agent runtime was set, standard input was a terminal,
 * the keychain might be asked, and the keychain answered in that shell. This
 * file makes each of the four true alone, and all of them true, and holds that
 * no session file is written, the result is not warm and the exit code is 1,
 * the code a failed `warm` always had.
 *
 * Each of the four is made true twice over: in this process, where a `warm`
 * would read it, and in the options that version read it from. A stand-in
 * helper and a stand-in `security` run, so no prompt is asked for and the
 * machine's keychain is not touched. The stand-in store holds two values,
 * joined from fragments when the test runs.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawnSync } from 'child_process';
import { writeProgram } from '../backends/child-recorder.test-support';
import { detectAgentRuntime } from '../env';

// Joined when the test runs, so no file holds one as a literal.
const VALUES = ['first', 'second'].map((word) => ['stand', 'in', word, String(Date.now() % 100000), 'Qz4'].join('-'));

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

/** The four things that version went on by, in the order it asked them. */
const CONDITIONS = ['no AI agent runtime is set', 'standard input is a terminal', 'the keychain may be asked', 'the keychain answers'] as const;
type Condition = typeof CONDITIONS[number];

/** A variable `detectAgentRuntime` knows, and the switch that keeps the OS keychain from being asked. */
const AGENT_VARIABLE = 'CLAUDECODE';
const KEYCHAIN_SWITCH = 'SECRETLESS_OS_KEYCHAIN';

/** What the compiled helper writes and how it ends in a session with no screen (touchid.ts). */
const NO_PROMPT = { line: 'error: this session has no screen, so no prompt can be shown in it: stand-in 5434 (com.apple.LocalAuthentication -1004)', exit: 3 };

/** What that version read its conditions from. Handed in beside the real ones, so a branch that comes back reading either is met. */
interface FormerRunOptions {
  helper: string;
  env: NodeJS.ProcessEnv;
  stdinIsTTY: boolean;
  securityProgram: string;
}
type FormerWarmOptions = { helper: string } & Record<string, unknown>;
/**
 * The option that version asked its caller through, and the mark it left on
 * the result. Joined when the test runs, so a search of the source for either
 * name finds nothing.
 */
const FORMER_OPTION = ['without', 'Prompt'].join('');
const FORMER_MARK = ['started', 'Without', 'Prompt'].join('');

describe.skipIf(process.platform === 'win32')('`warm` where the Touch ID helper showed no prompt', () => {
  let programs: string;
  let home: string;
  let emptyPath: string;
  let security: string;
  let helper: string;
  let runWarm: (args: string[], options: FormerRunOptions) => Promise<number>;
  let warm: (ttlSeconds: number, startBroker: boolean, options: FormerWarmOptions) => Promise<{ sessionWarm: boolean; cachePreloaded: number; failure?: { reason: string; exitCode: number | null } }>;
  const saved: Record<string, string | undefined> = {};
  let stdinIsTTY: PropertyDescriptor | undefined;

  beforeAll(() => {
    const base = path.resolve(process.cwd(), 'node_modules', '.cache', 'secretless-child-recorders');
    fs.mkdirSync(base, { recursive: true });
    programs = fs.mkdtempSync(path.join(base, 'secretless-warm-no-session-'));
    // Stands in for `/usr/bin/security`: it answers `show-keychain-info`, or
    // refuses it as a locked keychain does in a remote shell (exit 36).
    security = writeProgram(programs, 'security', `
const fs = require('fs');
const path = require('path');
const DIR = ${JSON.stringify(programs)};
const argv = process.argv.slice(2);
if (process.env.STAND_IN_CONTROL !== '1') fs.appendFileSync(path.join(DIR, 'security-calls.jsonl'), JSON.stringify(argv) + '\\n');
const answers = fs.readFileSync(path.join(DIR, 'keychain'), 'utf-8') === 'answers';
if (argv[0] === 'default-keychain') {
  process.stdout.write('    "' + path.join(process.env.HOME, 'Library', 'Keychains', 'login.keychain-db') + '"\\n');
  process.exit(0);
}
if (!answers) { process.stderr.write('security: SecKeychainCopySettings <default>: User interaction is not allowed.\\n'); process.exit(36); }
process.stdout.write('Keychain "' + argv[1] + '" no-timeout\\n');
process.exit(0);
`);
    helper = writeProgram(programs, 'helper-no-prompt', `process.stderr.write(${JSON.stringify(NO_PROMPT.line + '\n')}); process.exit(${NO_PROMPT.exit});`);
  });
  afterAll(() => {
    fs.rmSync(programs, { recursive: true, force: true });
  });

  beforeEach(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-warm-home-'));
    emptyPath = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-warm-path-'));
    for (const name of ['HOME', 'USERPROFILE', 'PATH', KEYCHAIN_SWITCH]) saved[name] = process.env[name];
    // Every agent variable this run was started under is taken out, and put back after.
    for (let name = detectAgentRuntime(process.env); name !== null; name = detectAgentRuntime(process.env)) {
      saved[name] = process.env[name];
      delete process.env[name];
    }
    stdinIsTTY = Object.getOwnPropertyDescriptor(process.stdin, 'isTTY');
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    // No `bioutil` and no `swiftc` can be found: the real helper is never asked for.
    process.env.PATH = emptyPath;
    store.cacheTtlWritten.length = 0;
    store.values = VALUES;
    fs.rmSync(path.join(programs, 'security-calls.jsonl'), { force: true });
    // The session file's path is read from the home when the module loads.
    vi.resetModules();
    runWarm = (await import('./session.js')).runWarm;
    warm = (await import('../session/warm.js')).warm;
  });
  afterEach(() => {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
      delete saved[name];
    }
    if (stdinIsTTY) Object.defineProperty(process.stdin, 'isTTY', stdinIsTTY);
    else delete (process.stdin as { isTTY?: boolean }).isTTY;
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(emptyPath, { recursive: true, force: true });
  });

  const sessionFile = (): string => path.join(home, '.secretless-ai', 'session.json');
  function securityCalls(): string[] {
    const file = path.join(programs, 'security-calls.jsonl');
    if (!fs.existsSync(file)) return [];
    return fs.readFileSync(file, 'utf-8').split('\n').filter((l) => l.length > 0).map((l) => (JSON.parse(l) as string[])[0]);
  }

  /** Makes each named condition true and every other one false, in this process and in the options. */
  function shell(held: readonly Condition[]): FormerRunOptions {
    const holds = (condition: Condition): boolean => held.includes(condition);
    const env: NodeJS.ProcessEnv = {};
    if (!holds('no AI agent runtime is set')) {
      process.env[AGENT_VARIABLE] = '1';
      env[AGENT_VARIABLE] = '1';
    }
    Object.defineProperty(process.stdin, 'isTTY', { value: holds('standard input is a terminal'), configurable: true, writable: true });
    if (holds('the keychain may be asked')) delete process.env[KEYCHAIN_SWITCH];
    else process.env[KEYCHAIN_SWITCH] = 'off';
    fs.writeFileSync(path.join(programs, 'keychain'), holds('the keychain answers') ? 'answers' : 'refuses');

    // Each is what it was set to: a condition that did not take would let the test pass for nothing.
    expect(detectAgentRuntime(process.env) === null).toBe(holds('no AI agent runtime is set'));
    expect(detectAgentRuntime(env) === null).toBe(holds('no AI agent runtime is set'));
    expect(process.stdin.isTTY === true).toBe(holds('standard input is a terminal'));
    expect(process.env[KEYCHAIN_SWITCH] !== 'off').toBe(holds('the keychain may be asked'));
    const asked = spawnSync(security, ['show-keychain-info', 'login.keychain-db'], { encoding: 'utf-8', env: { ...process.env, STAND_IN_CONTROL: '1' } });
    expect(asked.status, asked.stderr).toBe(holds('the keychain answers') ? 0 : 36);

    return { helper, env, stdinIsTTY: holds('standard input is a terminal'), securityProgram: security };
  }

  /** `warm` as the CLI runs it, with what it printed on both streams. */
  async function run(args: string[], options: FormerRunOptions): Promise<{ exit: number; text: string }> {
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

  const CASES: { name: string; held: readonly Condition[] }[] = [
    ...CONDITIONS.map((condition) => ({ name: `only ${condition}`, held: [condition] })),
    { name: 'all four hold', held: CONDITIONS },
  ];

  for (const { name, held } of CASES) {
    it(`writes no session, is not warm and exits 1 where ${name}`, async () => {
      const options = shell(held);
      const { exit, text } = await run(['--ttl', '8h'], options);

      expect(fs.existsSync(sessionFile()), text).toBe(false);
      expect(exit, text).toBe(1);
      expect(text).not.toContain('Session is warm.');
      expect(text).toContain('  Session warming failed.\n');
      // The helper's reason, in its own words, and the one line that says what to do.
      expect(text).toContain(`  Touch ID helper: ${NO_PROMPT.line} (exit 3)\n`);
      expect(text).toContain("  No prompt can be shown in this shell. Run it in a terminal at the Mac's own screen: secretless-ai warm\n");
      // Nothing was preloaded, no cache TTL was set, and the keychain was asked nothing.
      for (const value of VALUES) expect(text).not.toContain(value);
      expect(text).not.toContain('Preloaded');
      expect(store.cacheTtlWritten).toEqual([]);
      expect(securityCalls()).toEqual([]);
    });
  }

  it('the result of `warm()` is not warm, whatever its caller answers for the prompt', async () => {
    shell(CONDITIONS);
    let asked = 0;
    const result = await warm(300, false, { helper, [FORMER_OPTION]: () => { asked += 1; return true; } });
    expect(result.sessionWarm).toBe(false);
    expect(fs.existsSync(sessionFile())).toBe(false);
    expect(result.failure?.reason).toBe('no-prompt');
    expect(result.failure?.exitCode).toBe(3);
    expect(result.cachePreloaded).toBe(0);
    expect(FORMER_MARK in result).toBe(false);
    // Nothing asks a caller whether to go on without the prompt.
    expect(asked).toBe(0);
    expect(store.cacheTtlWritten).toEqual([]);
  });
});
