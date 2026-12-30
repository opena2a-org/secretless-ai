// Secrets stored, imported and removed at the same moment by separate
// processes leave the encrypted file store with exactly the names it should
// hold. `secret set`, `secret rm` and `import` rewrite the same file, and a
// person with two terminals, a script and an AI session open runs all three at
// once. A remover that works from an older copy of the file drops what another
// process stored in between; a writer that does so brings a removed secret
// back. local-store-concurrent-writes.test.ts holds the case of stores alone.
//
// Every command is the built CLI as a process of its own, against one
// temporary home, with the OS keychain off and the file store selected.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawn } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');

// Longer than the 90 seconds a writer waits for the store's lock, so a writer
// that gives up reports that itself. A child that reaches it fails the test.
const CHILD_TIMEOUT_MS = 120_000;
const TEST_TIMEOUT_MS = 300_000;

/** How often the processes are started together, each time on the store the last round left. */
const ROUNDS = 4;
/** Started together in one round: four `secret set`, three `secret rm`, one `import`. */
const SETS = 4;
const REMOVES = 3;
const IMPORTED = 3;
/** Processes that read values back at one time. */
const READERS = 4;

const SEEDED = Array.from({ length: 6 }, (_, i) => `SEEDED_${i + 1}`);

// Made-up words, joined when the test runs. None is a credential.
const valueOf = (name: string): string => ['plain', 'word', 'for', name.toLowerCase()].join('-');

const digestOf = (text: string): string => crypto.createHash('sha256').update(text).digest('hex');

/**
 * Run by `run --only NAME --`: exits 0 when the variable holds the value whose
 * digest it is given, 3 when it does not. It prints nothing, and neither the
 * value nor any part of it is on a command line.
 */
const COMPARE = [
  'const [name, digest] = process.argv.slice(1);',
  "const held = require('crypto').createHash('sha256').update(process.env[name] ?? '').digest('hex');",
  'process.exit(held === digest ? 0 : 3);',
].join(' ');

interface Finished { command: string; code: number | null; signal: NodeJS.Signals | null; output: string }

describe('the encrypted file store, with secrets stored, imported and removed by several processes at once', () => {
  let home: string;
  let env: NodeJS.ProcessEnv;

  /** Starts the CLI and resolves when it has exited and its output is closed. */
  function start(args: string[], stdin = ''): Promise<Finished> {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [CLI_PATH, ...args], {
        env,
        cwd: home,
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: CHILD_TIMEOUT_MS,
      });
      let output = '';
      child.stdout.on('data', (chunk) => { output += String(chunk); });
      child.stderr.on('data', (chunk) => { output += String(chunk); });
      child.on('error', reject);
      child.on('close', (code, signal) => resolve({ command: args.slice(0, 3).join(' '), code, signal, output }));
      // A command that exits before it has read its input closes the pipe.
      child.stdin.on('error', () => {});
      child.stdin.end(stdin);
    });
  }

  /** What a failed command said. The values here all start alike, so none is printed even if the CLI did. */
  const report = (r: Finished): string =>
    `${r.command}: exit ${r.code}${r.signal ? ` (${r.signal})` : ''}\n${r.output.replace(/plain-word-for-\S*/g, '<value>')}`;

  const set = (name: string): Promise<Finished> => start(['secret', 'set', name], valueOf(name));

  /** The names `secret list` shows, sorted. */
  async function listed(): Promise<string[]> {
    const list = await start(['secret', 'list', '--json']);
    expect(list.code, report(list)).toBe(0);
    const { secrets } = JSON.parse(list.output) as { secrets: Array<{ name: string }> };
    return secrets.map((secret) => secret.name).sort();
  }

  /** The commands, of those reading each name back, that did not find the value stored under it. */
  async function misread(names: readonly string[]): Promise<string[]> {
    const wrong: string[] = [];
    for (let i = 0; i < names.length; i += READERS) {
      const read = await Promise.all(names.slice(i, i + READERS).map((name) =>
        start(['run', '--only', name, '--', process.execPath, '-e', COMPARE, name, digestOf(valueOf(name))])));
      wrong.push(...read.filter((r) => r.code !== 0).map(report));
    }
    return wrong;
  }

  beforeEach(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-concurrent-remove-'));
    env = {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      SECRETLESS_OS_KEYCHAIN: 'off',
      OPENA2A_TELEMETRY: 'off',
    };
    // With no backend configured a Mac names its keychain. This names the
    // encrypted file on every platform.
    const chosen = await start(['backend', 'set', 'local']);
    expect(chosen.code, report(chosen)).toBe(0);
  }, CHILD_TIMEOUT_MS);

  afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

  it('`secret set`, `secret rm` and `import` started at once: each exits 0, every name stored or imported is listed with its value, and no removed name is', async () => {
    for (const name of SEEDED) {
      const seeded = await set(name);
      expect(seeded.code, report(seeded)).toBe(0);
    }

    let kept = [...SEEDED];
    const removed: string[] = [];
    for (let round = 1; round <= ROUNDS; round++) {
      const stored = Array.from({ length: SETS }, (_, i) => `ROUND_${round}_SET_${i + 1}`);
      const imported = Array.from({ length: IMPORTED }, (_, i) => `ROUND_${round}_IMPORTED_${i + 1}`);
      // The oldest names go first, so later rounds remove names that `secret
      // set` and `import` stored while other processes wrote.
      const leaving = kept.slice(0, REMOVES);
      const envFile = path.join(home, `round-${round}.env`);
      fs.writeFileSync(envFile, imported.map((name) => `${name}=${valueOf(name)}\n`).join(''), { mode: 0o600 });

      const finished = await Promise.all([
        set(stored[0]),
        start(['secret', 'rm', leaving[0]]),
        set(stored[1]),
        start(['import', envFile]),
        start(['secret', 'rm', leaving[1]]),
        set(stored[2]),
        start(['secret', 'rm', leaving[2]]),
        set(stored[3]),
      ]);
      expect(finished.filter((r) => r.code !== 0).map(report), `round ${round}: commands that failed`).toEqual([]);

      kept = [...kept.slice(REMOVES), ...imported, ...stored];
      removed.push(...leaving);
      const names = await listed();
      expect(kept.filter((name) => !names.includes(name)), `round ${round}: names lost`).toEqual([]);
      expect(removed.filter((name) => names.includes(name)), `round ${round}: removed names still listed`).toEqual([]);
      expect(names, `round ${round}: names listed`).toEqual([...kept].sort());
      expect(await misread(kept), `round ${round}: values not read back as stored`).toEqual([]);
    }
  }, TEST_TIMEOUT_MS);
});
