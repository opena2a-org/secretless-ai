// The encrypted file store, read while other processes write it, and written
// again after a writer died part-way. An MCP server or `run` starts while
// `secret set` or `import` runs in another terminal; a terminal is closed, or
// Ctrl-C is pressed, while a writer holds the store. Readers take no lock: a
// writer puts the whole file beside the store and renames it into place, so a
// reader must find the old file or the new one, never part of either. A writer
// that dies leaves its lock, and may leave the file it was about to rename.
//
// local-store-concurrent-writes.test.ts holds writers alone, `secret list`
// exiting 0 beside `secret set`, and a lock whose process is gone;
// store-concurrent-remove.test.ts holds store, import and remove together.
// Here: what readers are given while names are stored, updated and removed,
// the leftovers those files do not plant, and a writer that is really killed.
//
// Every command is the built CLI as a process of its own, against a temporary
// home, with the OS keychain off and the file store selected.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawn, type ChildProcess } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');

/**
 * The store's rule for a lock left behind is in src/backends/local.ts: a lock
 * whose process no longer exists on this host is removed at once
 * (`lockIsLeftBehind`), and any lock older than `LOCK_STALE_MS` is taken over
 * whoever holds it. The same age frees `secrets.lock.break`, the file a writer
 * holds while it removes such a lock (`removeLockLeftBehind`). The time is
 * read from the source, so a bound here follows the rule when it changes.
 */
const LOCAL_SOURCE = path.resolve(__dirname, 'backends', 'local.ts');
const STALE_RULE = /^const LOCK_STALE_MS = ([\d_]+);$/m;

/** Added to the rule's time: a CLI start, its key derivation and a write, on a machine that runs other work. */
const MARGIN_MS = 30_000;

// Longer than the 90 seconds a writer waits for the store's lock, so a writer
// that gives up reports that itself. A child that reaches it fails the test.
const CHILD_TIMEOUT_MS = 120_000;
const READ_WHILE_WRITTEN_TIMEOUT_MS = 240_000;
const AFTER_A_WRITER_DIED_TIMEOUT_MS = 300_000;

/** Reader loops beside the writers, and the most commands each one starts. */
const READER_LOOPS = 3;
const READS_AT_LEAST = 2;
const READS_AT_MOST = 4;
/** Writers started until one is caught, and killed, holding the lock. */
const KILL_ATTEMPTS = 3;

// Made-up words, joined when the test runs. None is a credential.
const valueOf = (name: string, turn = 'first'): string =>
  ['plain', 'word', 'for', name.toLowerCase(), turn].join('-');

const digestOf = (text: string): string => crypto.createHash('sha256').update(text).digest('hex');

/**
 * Run by `run --only NAMES --` with a name and a digest for each: exits 0
 * when every variable holds the value whose digest it is given, 1 when one
 * does not. It prints nothing, and no value is on a command line.
 */
const COMPARE = [
  'const given = process.argv.slice(1);',
  'let wrong = 0;',
  'for (let i = 0; i < given.length; i += 2) {',
  "  const held = require('crypto').createHash('sha256').update(process.env[given[i]] ?? '').digest('hex');",
  '  if (held !== given[i + 1]) wrong = 1;',
  '}',
  'process.exit(wrong);',
].join(' ');

/** What a command that could not read the store says. */
const READ_FAILURE = /decrypt|not valid JSON|not a secret map|could not be read|unreadable|corrupt|SyntaxError|Unexpected token/i;

interface Finished {
  command: string;
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  startedAt: number;
  endedAt: number;
}

interface Started { pid: number; child: ChildProcess; done: Promise<Finished> }

describe('the encrypted file store, read while it is written and written after a writer died', () => {
  let home: string;
  let storeDir: string;
  let env: NodeJS.ProcessEnv;
  /** The processes this test started that have not ended. */
  const running = new Set<ChildProcess>();

  /** Starts the CLI; `done` resolves when it has exited and its output is closed. */
  function start(args: string[], stdin = '', timeoutMs = CHILD_TIMEOUT_MS): Started {
    const startedAt = Date.now();
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      env,
      cwd: home,
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: timeoutMs,
    });
    running.add(child);
    const done = new Promise<Finished>((resolve, reject) => {
      let stdout = '';
      let stderr = '';
      child.stdout!.on('data', (chunk) => { stdout += String(chunk); });
      child.stderr!.on('data', (chunk) => { stderr += String(chunk); });
      child.on('error', (err) => { running.delete(child); reject(err); });
      child.on('close', (code, signal) => {
        running.delete(child);
        resolve({ command: args.slice(0, 3).join(' '), code, signal, stdout, stderr, startedAt, endedAt: Date.now() });
      });
    });
    // A command that exits before it has read its input closes the pipe.
    child.stdin!.on('error', () => {});
    child.stdin!.end(stdin);
    return { pid: child.pid ?? -1, child, done };
  }

  const finish = (args: string[], stdin = '', timeoutMs = CHILD_TIMEOUT_MS): Promise<Finished> =>
    start(args, stdin, timeoutMs).done;

  /** What a failed command said. The values here all start alike, so none is printed even if the CLI did. */
  const report = (r: Finished): string =>
    `${r.command}: exit ${r.code}${r.signal ? ` (${r.signal})` : ''}\n${`${r.stdout}\n${r.stderr}`.replace(/plain-word-for-\S*/g, '<value>')}`;

  const set = (name: string, turn = 'first', timeoutMs = CHILD_TIMEOUT_MS): Promise<Finished> =>
    finish(['secret', 'set', name], valueOf(name, turn), timeoutMs);

  /** Stores each name with its first value through one `import`. */
  function importNames(names: readonly string[], file: string): Promise<Finished> {
    const envFile = path.join(home, file);
    fs.writeFileSync(envFile, names.map((name) => `${name}=${valueOf(name)}\n`).join(''), { mode: 0o600 });
    return finish(['import', envFile]);
  }

  const list = (): Promise<Finished> => finish(['secret', 'list', '--json']);

  /** The names a listing shows, or null when it is not the JSON `secret list --json` prints. */
  function namesIn(listing: Finished): string[] | null {
    try {
      const { secrets } = JSON.parse(listing.stdout) as { secrets: Array<{ name: string }> };
      return secrets.map((secret) => secret.name).sort();
    } catch {
      return null;
    }
  }

  /** `run --only` over the names: exits 0 when its child found each one's value whole. */
  function compare(expected: Record<string, string>): Promise<Finished> {
    const names = Object.keys(expected);
    return finish([
      'run', '--only', names.join(','), '--',
      process.execPath, '-e', COMPARE, ...names.flatMap((name) => [name, digestOf(expected[name])]),
    ]);
  }

  /** The process a lock file names, or null when there is no lock or it names none. */
  function lockHolder(): number | null {
    try {
      const owner = JSON.parse(fs.readFileSync(path.join(storeDir, 'secrets.lock'), 'utf-8')) as { pid?: unknown };
      return typeof owner.pid === 'number' ? owner.pid : null;
    } catch {
      return null;
    }
  }

  beforeEach(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-read-and-kill-'));
    storeDir = path.join(home, '.secretless-ai', 'store');
    env = {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      SECRETLESS_OS_KEYCHAIN: 'off',
      OPENA2A_TELEMETRY: 'off',
    };
    // With no backend configured a Mac names its keychain. This names the
    // encrypted file on every platform.
    const chosen = await finish(['backend', 'set', 'local']);
    expect(chosen.code, report(chosen)).toBe(0);
  }, CHILD_TIMEOUT_MS);

  afterEach(() => {
    // Only what this test started and is still running, each by its own id.
    for (const child of running) child.kill('SIGKILL');
    running.clear();
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('`secret list` and `run --only`, started again and again while other processes store, update and remove: each exits 0, lists every name stored before, and hands its child each value whole', async () => {
    const kept = ['READ_1', 'READ_2', 'READ_3', 'READ_4'];
    const stored = await importNames([...kept, 'CHURN_UPDATED', 'CHURN_REMOVED'], 'before.env');
    expect(stored.code, report(stored)).toBe(0);
    const keptValues = Object.fromEntries(kept.map((name) => [name, valueOf(name)]));

    // Four writers, each two commands one after the other, on names no reader
    // compares: between them they store, update, remove and import.
    const writers: Array<() => Promise<Finished[]>> = [
      async () => [await set('NEW_A'), await set('NEW_A', 'second')],
      async () => [await set('NEW_B'), await finish(['secret', 'rm', 'NEW_B'])],
      async () => [await set('CHURN_UPDATED', 'second'), await finish(['secret', 'rm', 'CHURN_REMOVED'])],
      async () => [await importNames(['NEW_C', 'NEW_D'], 'during.env'), await set('NEW_C', 'second')],
    ];
    let writing = true;
    const written = Promise.all(writers.map((writer) => writer())).finally(() => { writing = false; });

    // Each loop reads for as long as a writer runs, a few times at least, and
    // stops at its limit so the number of processes started is bounded.
    const reads: Array<{ kind: 'list' | 'run'; result: Finished }> = [];
    const reader = async (first: number): Promise<void> => {
      for (let turn = 0; turn < READS_AT_MOST && (writing || turn < READS_AT_LEAST); turn++) {
        if ((first + turn) % 2 === 0) reads.push({ kind: 'list', result: await list() });
        else reads.push({ kind: 'run', result: await compare(keptValues) });
      }
    };
    await Promise.all(Array.from({ length: READER_LOOPS }, (_, i) => reader(i)));
    const writes = (await written).flat();

    expect(reads.filter((read) => read.result.code !== 0).map((read) => report(read.result)), 'readers that did not exit 0').toEqual([]);
    expect(
      reads.filter((read) => READ_FAILURE.test(`${read.result.stdout}\n${read.result.stderr}`)).map((read) => report(read.result)),
      'readers that printed a decrypt or parse error',
    ).toEqual([]);
    const listings = reads.filter((read) => read.kind === 'list');
    expect(listings.length).toBeGreaterThanOrEqual(READS_AT_LEAST);
    expect(reads.length - listings.length).toBeGreaterThanOrEqual(READS_AT_LEAST);
    for (const { result } of listings) {
      const names = namesIn(result);
      expect(names, report(result)).not.toBeNull();
      expect(kept.filter((name) => !names!.includes(name)), `names stored before and not listed\n${report(result)}`).toEqual([]);
    }
    // The readers were beside the writers, not before or after them.
    const beside = reads.filter(({ result }) =>
      writes.some((write) => result.startedAt < write.endedAt && write.startedAt < result.endedAt));
    expect(beside.length).toBeGreaterThan(0);

    expect(writes.filter((write) => write.code !== 0).map(report), 'writers that did not exit 0').toEqual([]);
    const after = await list();
    expect(after.code, report(after)).toBe(0);
    expect(namesIn(after)).toEqual([...kept, 'CHURN_UPDATED', 'NEW_A', 'NEW_C', 'NEW_D'].sort());
    const values = await compare({
      ...keptValues,
      CHURN_UPDATED: valueOf('CHURN_UPDATED', 'second'),
      NEW_A: valueOf('NEW_A', 'second'),
      NEW_C: valueOf('NEW_C', 'second'),
      NEW_D: valueOf('NEW_D'),
    });
    expect(values.code, report(values)).toBe(0);
  }, READ_WHILE_WRITTEN_TIMEOUT_MS);

  it('after a writer died, by what it leaves on disk and by a kill: the next `secret set` exits 0 within the stale-lock time and a margin, and every secret stored with success is listed with its whole value', async () => {
    const rule = STALE_RULE.exec(fs.readFileSync(LOCAL_SOURCE, 'utf-8'));
    expect(rule, 'LOCK_STALE_MS in src/backends/local.ts').not.toBeNull();
    const staleMs = Number(rule![1].replace(/_/g, ''));
    expect(staleMs).toBeGreaterThan(0);
    /** The next `secret set` is ended, and fails the test, when it runs longer than this. */
    const boundMs = staleMs + MARGIN_MS;

    const expected: Record<string, string> = {};
    const keep = (name: string): void => { expected[name] = valueOf(name); };
    const lock = path.join(storeDir, 'secrets.lock');
    const meta = path.join(storeDir, 'secrets.meta.json');

    const seeded = ['KEPT_1', 'KEPT_2', 'KEPT_3'];
    const stored = await importNames(seeded, 'before.env');
    expect(stored.code, report(stored)).toBe(0);
    seeded.forEach(keep);

    /** After a writer died: `secret set` within the bound, then the listing and the values. */
    const writeAgain = async (name: string, also: readonly string[] = [], died: readonly number[] = []): Promise<Finished> => {
      const next = await set(name, 'first', boundMs);
      expect(next.code, `within ${boundMs} ms: ${report(next)}`).toBe(0);
      keep(name);

      const listing = await list();
      expect(listing.code, report(listing)).toBe(0);
      const names = namesIn(listing);
      expect(names, report(listing)).not.toBeNull();
      expect(Object.keys(expected).filter((known) => !names!.includes(known)), 'stored with success and not listed').toEqual([]);

      // A name whose writer was killed is there or not; where it is, its value is whole.
      const whole = { ...expected };
      for (const maybe of also) if (names!.includes(maybe)) whole[maybe] = valueOf(maybe);
      const values = await compare(whole);
      expect(values.code, report(values)).toBe(0);
      // Nothing the dead writer made on the way is left beside the store. A
      // file a killed writer made on the way to the lock is the exception: the
      // store keeps one until it is the rule's age (`removeLeftovers`).
      const onTheWayToTheLock = (file: string): boolean =>
        died.some((pid) => file.startsWith(`secrets.lock.${pid}.`) && file.endsWith('.tmp'));
      expect(fs.readdirSync(storeDir).filter((file) => !onTheWayToTheLock(file)).sort())
        .toEqual(['.salt', 'secrets.enc', 'secrets.meta.json']);
      return next;
    };

    // Planted, as a writer ended between replacing the store and replacing
    // its metadata leaves them: the store one entry ahead of the metadata.
    const metaBefore = fs.readFileSync(meta);
    const ahead = await set('AHEAD_OF_METADATA');
    expect(ahead.code, report(ahead)).toBe(0);
    keep('AHEAD_OF_METADATA');
    fs.writeFileSync(meta, metaBefore, { mode: 0o600 });

    // Its lock, where the process id has since gone to a process that exists
    // (this one), so only the lock's age says it was left behind; the file
    // held while a left-behind lock is removed; the metadata file it was about
    // to rename; and files made on the way to a lock and a salt, long ago.
    // The lock and the first file are a few seconds short of the rule's time.
    const shortOfStale = new Date(Date.now() - Math.max(staleMs - 4_000, 0));
    const longAgo = new Date(Date.now() - 60 * 60 * 1000);
    const plant = (name: string, contents: string, at: Date): void => {
      const file = path.join(storeDir, name);
      fs.writeFileSync(file, contents, { mode: 0o600 });
      fs.utimesSync(file, at, at);
    };
    const made = `${process.pid}.${'0'.repeat(12)}.tmp`;
    plant('secrets.lock', JSON.stringify({
      pid: process.pid, host: os.hostname(), token: ['left', 'behind'].join('-'), at: shortOfStale.toISOString(),
    }), shortOfStale);
    plant('secrets.lock.break', '', shortOfStale);
    plant(`secrets.meta.json.${made}`, '{ "version": "1", "entr', longAgo);
    plant(`secrets.lock.${made}`, '', longAgo);
    plant(`.salt.${made}`, 'half', longAgo);
    const lockedAt = fs.statSync(lock).mtimeMs;

    const afterPlanted = await writeAgain('AFTER_PLANTED');
    // The planted lock was in the way: its process exists, so it was not
    // taken over before it reached the rule's age.
    expect(afterPlanted.endedAt).toBeGreaterThan(lockedAt + staleMs);

    // Killed: writers this test starts, each ended by the process id it was
    // started with, at a moment the store's folder shows. A writer that is
    // through before that moment is seen has stored its secret.
    const dying: string[] = [];
    const killedIds: number[] = [];
    const killWhen = async (name: string, seen: (pid: number) => boolean): Promise<number | null> => {
      const writer = start(['secret', 'set', name], valueOf(name));
      let over = false;
      void writer.done.finally(() => { over = true; });
      await new Promise<void>((resolve) => {
        const look = (): void => {
          if (over) return resolve();
          if (seen(writer.pid)) {
            process.kill(writer.pid, 'SIGKILL');
            return resolve();
          }
          setImmediate(look);
        };
        look();
      });
      const ended = await writer.done;
      if (ended.signal === 'SIGKILL') {
        dying.push(name);
        killedIds.push(writer.pid);
        return writer.pid;
      }
      expect(ended.code, report(ended)).toBe(0);
      keep(name);
      return null;
    };

    // Part-way through the write: the file it is about to rename over the
    // store exists. That moment is short, and a writer that is past it is not
    // an error.
    await killWhen('DYING_WRITING', (pid) =>
      fs.readdirSync(storeDir).some((file) => file.startsWith(`secrets.enc.${pid}.`)));

    // Holding the lock, before it has replaced anything: the lock file names
    // it. One writer has to be caught there.
    let heldBy: number | null = null;
    for (let attempt = 1; attempt <= KILL_ATTEMPTS && heldBy === null; attempt++) {
      heldBy = await killWhen(`DYING_LOCKED_${attempt}`, (pid) => lockHolder() === pid);
    }
    expect(heldBy, `a writer caught holding the lock in ${KILL_ATTEMPTS} attempts`).not.toBeNull();
    // It left its lock, which no process now holds.
    expect(lockHolder()).toBe(heldBy);

    await writeAgain('AFTER_KILLED', dying, killedIds);
  }, AFTER_A_WRITER_DIED_TIMEOUT_MS);
});
