// Secrets stored at the same moment by separate processes are all kept in the
// encrypted file store. Where there is no terminal (CI, containers, scripts),
// two steps call `secret set` or `import` at once, and there is no OS keychain
// there, so the file is the store in use. A writer that reads the file, adds
// its entry and writes the file back drops the entry another writer added in
// between, and the user learns of it later, when `run` cannot find a name.
//
// Every case starts the built CLI as separate processes against one temporary
// home, with the OS keychain off and the file store selected.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawn, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');

// The writers start at once on a machine that runs other work, and each one
// derives its key with scrypt before it writes.
const CASE_TIMEOUT_MS = 240_000;
const CHILD_TIMEOUT_MS = 120_000;

const WRITERS = 6;
const NAMES = Array.from({ length: WRITERS }, (_, i) => `CONCURRENT_WRITE_${i + 1}`);

// Made-up words, joined when the test runs. None is a credential.
const valueOf = (name: string): string => ['plain', 'word', 'for', name.toLowerCase()].join('-');

interface Finished { code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }

describe('the encrypted file store, written by several processes at once', () => {
  let home: string;
  let storeDir: string;
  let env: NodeJS.ProcessEnv;

  /** Starts the CLI and resolves when it has exited and its output is closed. */
  function start(args: string[], stdin?: string): Promise<Finished> {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [CLI_PATH, ...args], {
        env,
        cwd: home,
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: CHILD_TIMEOUT_MS,
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (chunk) => { stdout += String(chunk); });
      child.stderr.on('data', (chunk) => { stderr += String(chunk); });
      child.on('error', reject);
      child.on('close', (code, signal) => resolve({ code, signal, stdout, stderr }));
      // A writer that exits before it has read its input closes the pipe.
      child.stdin.on('error', () => {});
      child.stdin.end(stdin ?? '');
    });
  }

  const report = (r: Finished): string =>
    `exit ${r.code}${r.signal ? ` (${r.signal})` : ''}\n${r.stdout}\n${r.stderr}`;

  /** Starts one `secret set` for each name, all at once, and waits for all. */
  function setAll(names: readonly string[]): Promise<Finished[]> {
    return Promise.all(names.map((name) => start(['secret', 'set', name], valueOf(name))));
  }

  /** The names `secret list` shows. */
  async function listed(): Promise<string[]> {
    const list = await start(['secret', 'list', '--json']);
    expect(list.code, report(list)).toBe(0);
    const found = list.stdout.match(/\bCONCURRENT_WRITE_\d+\b/g) ?? [];
    return [...new Set(found)].sort();
  }

  /** What a command started by `run --only <name>` finds in the variable. */
  async function handedTo(name: string): Promise<Finished> {
    return start([
      'run', '--only', name, '--',
      process.execPath, '-e', `process.stdout.write(process.env[${JSON.stringify(name)}] ?? '')`,
    ]);
  }

  /** The pid of a process that has ended. */
  function endedPid(): number {
    const ended = spawnSync(process.execPath, ['-e', ''], { env });
    expect(ended.status).toBe(0);
    return ended.pid;
  }

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-concurrent-writes-'));
    storeDir = path.join(home, '.secretless-ai', 'store');
    env = {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      SECRETLESS_OS_KEYCHAIN: 'off',
      OPENA2A_TELEMETRY: 'off',
    };
    // With no backend configured a Mac names its keychain. This names the
    // encrypted file on every platform, and writes nothing under the store.
    const chosen = spawnSync(process.execPath, [CLI_PATH, 'backend', 'set', 'local'], {
      env, cwd: home, encoding: 'utf-8', timeout: CHILD_TIMEOUT_MS,
    });
    expect(chosen.status, `${chosen.stdout}\n${chosen.stderr}`).toBe(0);
    expect(fs.existsSync(path.join(storeDir, '.salt'))).toBe(false);
  }, CASE_TIMEOUT_MS);

  afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

  it('six `secret set` processes started at once: each exits 0, all six names are listed, and each is handed its own value', async () => {
    const writers = await setAll(NAMES);
    writers.forEach((writer, i) => expect(writer.code, `${NAMES[i]}: ${report(writer)}`).toBe(0));

    expect(await listed()).toEqual([...NAMES].sort());

    for (const name of NAMES) {
      const got = await handedTo(name);
      expect(got.code, `${name}: ${report(got)}`).toBe(0);
      expect(got.stdout).toBe(valueOf(name));
    }
  }, CASE_TIMEOUT_MS);

  it('six more writers onto a store that already holds entries: the earlier entries and the new ones are all kept', async () => {
    const [first, ...rest] = NAMES;
    const seeded = await start(['secret', 'set', first], valueOf(first));
    expect(seeded.code, report(seeded)).toBe(0);

    const later = [...rest, ...NAMES.map((name) => `${name}0`)];
    const writers = await setAll(later);
    writers.forEach((writer, i) => expect(writer.code, `${later[i]}: ${report(writer)}`).toBe(0));

    const all = [first, ...later];
    expect(await listed()).toEqual([...all].sort());
    for (const name of all) {
      const got = await handedTo(name);
      expect(got.code, `${name}: ${report(got)}`).toBe(0);
      expect(got.stdout).toBe(valueOf(name));
    }
  }, CASE_TIMEOUT_MS);

  it('`secret list`, called again and again while writers run, never exits nonzero', async () => {
    let writing = true;
    const writers = setAll(NAMES).finally(() => { writing = false; });

    const reads: Finished[] = [];
    const reader = async (): Promise<void> => {
      // At least a few reads each, and then for as long as a writer runs.
      while (writing || reads.length < 6) reads.push(await start(['secret', 'list']));
    };
    await Promise.all([reader(), reader(), reader()]);

    const refused = reads.filter((read) => read.code !== 0);
    expect(refused.map(report)).toEqual([]);
    expect(reads.length).toBeGreaterThanOrEqual(6);

    (await writers).forEach((writer, i) => expect(writer.code, `${NAMES[i]}: ${report(writer)}`).toBe(0));
    expect(await listed()).toEqual([...NAMES].sort());
  }, CASE_TIMEOUT_MS);

  it.skipIf(process.platform === 'win32')('after the writes, the store file is readable and writable by its owner only', async () => {
    const writers = await setAll(NAMES);
    writers.forEach((writer, i) => expect(writer.code, `${NAMES[i]}: ${report(writer)}`).toBe(0));

    for (const file of ['secrets.enc', 'secrets.meta.json', '.salt']) {
      expect(fs.statSync(path.join(storeDir, file)).mode & 0o777, file).toBe(0o600);
    }
    // Nothing a writer made on the way is left beside the store.
    expect(fs.readdirSync(storeDir).sort()).toEqual(['.salt', 'secrets.enc', 'secrets.meta.json']);
  }, CASE_TIMEOUT_MS);

  it('a lock file and a temporary file left by a process that no longer exists do not stop the next `secret set`', async () => {
    const [first, second] = NAMES;
    const seeded = await start(['secret', 'set', first], valueOf(first));
    expect(seeded.code, report(seeded)).toBe(0);

    // What a writer leaves when it is ended between taking the lock and
    // replacing the file: its lock, and the file it was about to rename.
    const gone = endedPid();
    const lock = path.join(storeDir, 'secrets.lock');
    fs.writeFileSync(
      lock,
      JSON.stringify({ pid: gone, host: os.hostname(), token: ['left', 'behind'].join('-'), at: new Date().toISOString() }),
      { mode: 0o600 },
    );
    const leftover = path.join(storeDir, `secrets.enc.${gone}.${'0'.repeat(12)}.tmp`);
    fs.writeFileSync(leftover, 'half-written', { mode: 0o600 });

    const next = await start(['secret', 'set', second], valueOf(second));
    expect(next.code, report(next)).toBe(0);

    expect(await listed()).toEqual([first, second].sort());
    for (const name of [first, second]) {
      const got = await handedTo(name);
      expect(got.code, `${name}: ${report(got)}`).toBe(0);
      expect(got.stdout).toBe(valueOf(name));
    }
    expect(fs.existsSync(lock)).toBe(false);
    expect(fs.existsSync(leftover)).toBe(false);
  }, CASE_TIMEOUT_MS);

  it('a lock file that holds no readable owner does not stop the next `secret set` for good', async () => {
    const [first, second] = NAMES;
    const seeded = await start(['secret', 'set', first], valueOf(first));
    expect(seeded.code, report(seeded)).toBe(0);

    // A lock whose writer was ended before it wrote who it is, long ago.
    const lock = path.join(storeDir, 'secrets.lock');
    fs.writeFileSync(lock, '', { mode: 0o600 });
    const longAgo = new Date(Date.now() - 60 * 60 * 1000);
    fs.utimesSync(lock, longAgo, longAgo);

    const next = await start(['secret', 'set', second], valueOf(second));
    expect(next.code, report(next)).toBe(0);
    expect(await listed()).toEqual([first, second].sort());
    expect(fs.existsSync(lock)).toBe(false);
  }, CASE_TIMEOUT_MS);
});
