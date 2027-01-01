/**
 * The compiled Touch ID helper itself, run where it can show no prompt.
 *
 * `warm` goes on by the keychain only when the helper ends with exit 3, and
 * every other test runs a stand-in for it. This one builds the helper from the
 * source in touchid.ts, by the same call `warm` makes, and runs it.
 *
 * It must never put a Touch ID prompt on a person's screen, so the helper is
 * started only after a probe has said that this session has no screen, as a
 * shell that came in over SSH has none. The probe is the program below: it
 * asks for the session and nothing else, and does not know LocalAuthentication.
 * Everywhere else the test is skipped and prints why.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { spawnSync } from 'child_process';

const PROBE_SOURCE = `
import CoreGraphics
print(CGSessionCopyCurrentDictionary() == nil ? "no screen" : "screen")
`.trimStart();

const NO_SCREEN = 'error: this session has no screen, so no prompt can be shown in it';

/** Longer than the 10 seconds the helper waits for an answer where there is no screen. */
const HELPER_LIMIT_MS = 15_000;
/** A first build fills the module cache, which took 18 seconds on an idle Mac. */
const PROBE_BUILD_LIMIT_MS = 120_000;

/** Where programs may run: see child-recorder.test-support.ts. */
const CACHE = path.resolve(process.cwd(), 'node_modules', '.cache');

/** One line on the run's own error stream: vitest drops the console of a skipped test under some reporters. */
function say(line: string): void {
  fs.writeSync(2, `${line}\n`);
}

/** What a program that did not do its work said, as one line. */
function saidBy(ran: ReturnType<typeof spawnSync>): string {
  const wrote = `${String(ran.stderr ?? '')}\n${String(ran.stdout ?? '')}`.split('\n').map((l) => l.trim()).filter((l) => l !== '');
  return wrote.join(' | ') || ran.error?.message || `exit ${ran.status}, signal ${ran.signal}`;
}

/** Why the helper is not run here, or undefined where this session has no screen. */
function whyNotHere(dir: string): string | undefined {
  if (process.platform !== 'darwin') return `the helper is built on macOS only, and this is ${process.platform}`;
  // Without the command line tools /usr/bin/swiftc is a stub that opens a
  // window to install them, so it is not started before this answers.
  const tools = spawnSync('xcode-select', ['-p'], { encoding: 'utf-8', timeout: 10_000 });
  if (tools.status !== 0) return `swiftc is missing: ${saidBy(tools)}`;

  const source = path.join(dir, 'screen-probe.swift');
  const probe = path.join(dir, 'screen-probe');
  fs.writeFileSync(source, PROBE_SOURCE);
  const built = spawnSync('swiftc', ['-o', probe, source], { encoding: 'utf-8', timeout: PROBE_BUILD_LIMIT_MS });
  if (built.status !== 0) return `swiftc did not build the screen probe here: ${saidBy(built)}`;

  const ran = spawnSync(probe, [], { encoding: 'utf-8', timeout: 10_000 });
  if (ran.status === 0 && ran.stdout === 'no screen\n') return undefined;
  if (ran.status === 0 && ran.stdout === 'screen\n') return 'this session has a screen, and the helper would show a Touch ID prompt on it';
  return `the screen probe gave no answer: ${saidBy(ran)}`;
}

describe('the compiled Touch ID helper', () => {
  const saved: Record<string, string | undefined> = {};
  let dir: string;

  beforeAll(() => {
    fs.mkdirSync(CACHE, { recursive: true });
    dir = fs.mkdtempSync(path.join(CACHE, 'secretless-touchid-'));
    for (const name of ['HOME', 'CLANG_MODULE_CACHE_PATH']) saved[name] = process.env[name];
    // The helper is built under the home, and the session file would be too.
    process.env.HOME = dir;
    // Kept between runs, so that only the first build is slow.
    process.env.CLANG_MODULE_CACHE_PATH = path.join(CACHE, 'secretless-swift-modules');
  });
  afterAll(() => {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('ends with exit 3 and one line in a session with no screen, and no session is written', async (ctx) => {
    const notRun = (why: string): never => {
      say(`The real Touch ID helper was not run: ${why}`);
      return ctx.skip(why);
    };

    const why = whyNotHere(dir);
    if (why !== undefined) return notRun(why);

    // The home is read when the module loads.
    vi.resetModules();
    const { buildTouchIdBinary, warmSession } = await import('./touchid.js');
    const built = buildTouchIdBinary();
    if ('failure' in built) return notRun(`swiftc did not build the helper here: ${built.failure.said}`);
    expect(built.binary.startsWith(dir + path.sep)).toBe(true);

    const ran = spawnSync(built.binary, ['300'], { encoding: 'utf-8', timeout: HELPER_LIMIT_MS, killSignal: 'SIGKILL' });
    say(`The real Touch ID helper was run: exit ${ran.status}, ${JSON.stringify(ran.stderr)}`);
    expect(ran.error).toBeUndefined();
    expect(ran.status).toBe(3);
    expect(ran.stderr.startsWith(NO_SCREEN), ran.stderr).toBe(true);
    expect(ran.stderr.indexOf('\n'), ran.stderr).toBe(ran.stderr.length - 1);
    expect(ran.stdout).toBe('');

    // The same program through the code `warm` runs: it reads the exit as "no
    // prompt" and writes no session.
    const status = await warmSession(300, { helper: built.binary, helperTimeoutMs: HELPER_LIMIT_MS });
    expect(status.warm).toBe(false);
    expect(status.failure?.reason).toBe('no-prompt');
    expect(status.failure?.exitCode).toBe(3);
    expect(fs.existsSync(path.join(dir, '.secretless-ai', 'session.json'))).toBe(false);
  }, PROBE_BUILD_LIMIT_MS + 90_000);
});
