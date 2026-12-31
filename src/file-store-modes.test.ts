// Who may read the files the encrypted file store leaves on disk. The store,
// the salt its key is derived with, its metadata, its lock and the files a
// writer makes on the way are each created by a call that has to name the
// mode: one that does not takes what the person's umask gives, and on a shared
// machine another account then reads the store or its salt, or replaces it.
//
// The commands run here under two umasks: 000, where a file created with no
// mode of its own comes out readable and writable by everyone, and 022, the
// usual one, where it comes out readable by everyone.
//
// Held elsewhere, and not repeated:
// - local-store-concurrent-writes.test.ts, "after the writes, the store file is
//   readable and writable by its owner only": the store, metadata and salt
//   after several `secret set` at once, under whatever umask the suite has;
// - file-store-read-and-kill.test.ts: that the next command works after a
//   writer was killed, and removes what it left. Here only the modes of what
//   it left are looked at, before the next command.
//
// Not looked at: a store file whose mode was widened by hand. The store keeps
// the mode of a file it replaces (`replaceFile` in src/backends/local.ts).
//
// Every command is the built CLI as a process of its own, against a temporary
// home and project, with the OS keychain off and the file store selected.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawn, type ChildProcess } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');

const CHILD_TIMEOUT_MS = 120_000;
const TEST_TIMEOUT_MS = 240_000;

/** Any permission of the group or of others. */
const GROUP_OR_OTHER = 0o077;
/** Write permission of the group or of others. */
const GROUP_OR_OTHER_WRITE = 0o022;

/** Each umask, and the mode a file created with no mode of its own has under it. */
const UMASKS = [
  { umask: '000', unnamedMode: 0o666 },
  { umask: '022', unnamedMode: 0o644 },
];

/** The files of the store's folder that have to be owner-only: all it makes today. */
const OWNER_ONLY: Array<{ file: RegExp; what: string }> = [
  { file: /^secrets\.enc$/, what: 'the store' },
  { file: /^\.salt$/, what: 'the salt the key is derived with' },
  { file: /^secrets\.meta\.json$/, what: 'the metadata, which holds the name of every secret' },
  { file: /^secrets\.lock$/, what: 'the lock' },
  { file: /^secrets\.lock\.break$/, what: 'the file held while a lock left behind is removed' },
  {
    file: /^(secrets\.enc|\.salt|secrets\.meta\.json|secrets\.lock)\.\d+\.[0-9a-f]{12}\.tmp$/,
    what: 'a file on its way to being one of the above',
  },
];

/**
 * The files of the store's folder that may be wider, by name, each with the
 * reason. There is none today. A change that adds a file to the folder puts it
 * here or in OWNER_ONLY; until then the file fails these tests.
 */
const NEED_NOT_BE_OWNER_ONLY = new Map<string, string>([]);

/**
 * Writers started until one is killed with the file it was writing left on
 * disk. The bulk value makes that file large, so that writing it takes long
 * enough to be seen.
 */
const KILL_ATTEMPTS = 10;
const BULK_REPEATS = 400_000;

// Made-up words, joined when the test runs. None is a credential.
const valueOf = (name: string): string => ['plain', 'word', 'for', name.toLowerCase()].join('-');

interface Finished { command: string; code: number | null; signal: NodeJS.Signals | null; output: string }
interface Started { pid: number; done: Promise<Finished> }

const octal = (mode: number): string => (mode & 0o777).toString(8).padStart(3, '0');

// Windows has no permission bits for the group and others: a file there takes
// its directory's access list, and `mode` says nothing about who may read it.
describe.skipIf(process.platform === 'win32').each(UMASKS)(
  'the files the encrypted file store leaves, under umask $umask (skipped on Windows, which has no such mode bits)',
  ({ umask, unnamedMode }) => {
    let root: string;
    let home: string;
    let project: string;
    let storeDir: string;
    let env: NodeJS.ProcessEnv;
    /** The processes this test started that have not ended. */
    const running = new Set<ChildProcess>();

    /**
     * Starts node under the umask. The shell sets it and is then replaced by
     * node, so the process id is node's own, and the id a writer is killed by.
     */
    function startNode(args: string[], stdin = ''): Started {
      const child = spawn('/bin/sh', ['-c', 'umask "$1"; shift; exec "$@"', 'sh', umask, process.execPath, ...args], {
        env,
        cwd: project,
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: CHILD_TIMEOUT_MS,
      });
      running.add(child);
      const done = new Promise<Finished>((resolve, reject) => {
        let output = '';
        child.stdout.on('data', (chunk) => { output += String(chunk); });
        child.stderr.on('data', (chunk) => { output += String(chunk); });
        child.on('error', (err) => { running.delete(child); reject(err); });
        child.on('close', (code, signal) => {
          running.delete(child);
          resolve({ command: args.slice(1, 4).join(' '), code, signal, output });
        });
      });
      // A command that exits before it has read its input closes the pipe.
      child.stdin.on('error', () => {});
      child.stdin.end(stdin);
      return { pid: child.pid ?? -1, done };
    }

    const start = (args: string[], stdin = ''): Started => startNode([CLI_PATH, ...args], stdin);

    /** What a failed command said. The values here all start alike, so none is printed even if the CLI did. */
    const report = (r: Finished): string =>
      `${r.command}: exit ${r.code}${r.signal ? ` (${r.signal})` : ''}\n${r.output.replace(/plain-word-for-\S*/g, '<value>')}`;

    async function succeed(args: string[], stdin = ''): Promise<void> {
      const finished = await start(args, stdin).done;
      expect(finished.code, report(finished)).toBe(0);
    }

    const set = (name: string): Promise<void> => succeed(['secret', 'set', name], valueOf(name));

    /** Writes a .env file in the project and imports it. */
    async function importEnv(values: Record<string, string>): Promise<void> {
      const text = Object.entries(values).map(([name, value]) => `${name}=${value}\n`).join('');
      fs.writeFileSync(path.join(project, '.env'), text, { mode: 0o600 });
      await succeed(['import', '.env']);
    }

    /**
     * Every file of the store's folder is one these tests know, and none that
     * has to be owner-only gives the group or others anything. The same goes
     * for a file a command left in the project, such as a copy of the .env.
     * `present` names files that have to be there, so an empty folder is not a
     * pass.
     */
    function expectOwnerOnly(after: string, present: readonly string[]): void {
      const files = fs.readdirSync(storeDir).sort();
      expect(files, `${after}: files in the store's folder`).toEqual(expect.arrayContaining([...present]));

      const known = (file: string): boolean => OWNER_ONLY.some((entry) => entry.file.test(file));
      expect(
        files.filter((file) => !known(file) && !NEED_NOT_BE_OWNER_ONLY.has(file)),
        `${after}: files that are in neither OWNER_ONLY nor NEED_NOT_BE_OWNER_ONLY`,
      ).toEqual([]);

      const left = [
        ...files.filter(known).map((file) => path.join(storeDir, file)),
        ...fs.readdirSync(project).map((file) => path.join(project, file)),
      ];
      const wide = left
        .map((file) => ({ file, mode: fs.lstatSync(file).mode }))
        .filter(({ mode }) => (mode & GROUP_OR_OTHER) !== 0)
        .map(({ file, mode }) => `${path.relative(root, file)} ${octal(mode)}`);
      expect(wide, `${after}: files the group or others have a permission on`).toEqual([]);
    }

    beforeEach(async () => {
      root = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-store-modes-'));
      home = path.join(root, 'home');
      project = path.join(root, 'project');
      fs.mkdirSync(home);
      fs.mkdirSync(project);
      storeDir = path.join(home, '.secretless-ai', 'store');
      env = {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        SECRETLESS_OS_KEYCHAIN: 'off',
        OPENA2A_TELEMETRY: 'off',
      };

      // The umask reaches the commands: a file created with no mode shows it.
      // Without this, every case below would pass where the umask was not set.
      const probe = path.join(root, 'no-mode-named');
      const made = await startNode(['-e', "require('fs').writeFileSync(process.argv[1], '')", probe]).done;
      expect(made.code, report(made)).toBe(0);
      expect(octal(fs.statSync(probe).mode)).toBe(octal(unnamedMode));

      // With no backend configured a Mac names its keychain. This names the
      // encrypted file on every platform. On a Mac it also makes the store's
      // folder, empty, on the way: that is removed, so that the first command
      // of each case makes the folder itself.
      await succeed(['backend', 'set', 'local']);
      if (fs.existsSync(storeDir)) fs.rmdirSync(storeDir);
    }, CHILD_TIMEOUT_MS);

    afterEach(() => {
      // Only what this test started and is still running, each by its own id.
      for (const child of running) child.kill('SIGKILL');
      running.clear();
      fs.rmSync(root, { recursive: true, force: true });
    });

    const STORE_FILES = ['.salt', 'secrets.enc', 'secrets.meta.json'];

    it('after each command that writes, `secret set`, `import` and `secret rm`: every file is owner-only, and no other account can write the folder', async () => {
      await set('SET_FIRST');
      expectOwnerOnly('the first `secret set`', STORE_FILES);
      // The store's folder, and the one that holds it: who can write either
      // one can put another store in place of this one.
      for (const dir of [storeDir, path.dirname(storeDir)]) {
        const { mode } = fs.statSync(dir);
        expect(mode & GROUP_OR_OTHER_WRITE, `${path.relative(root, dir)} ${octal(mode)}`).toBe(0);
      }

      await set('SET_SECOND');
      expectOwnerOnly('`secret set` onto a store that exists', STORE_FILES);

      await importEnv({ IMPORTED_1: valueOf('IMPORTED_1'), IMPORTED_2: valueOf('IMPORTED_2') });
      expectOwnerOnly('`import`', STORE_FILES);

      await succeed(['secret', 'rm', 'SET_FIRST']);
      expectOwnerOnly('`secret rm`', STORE_FILES);
    }, TEST_TIMEOUT_MS);

    it('after `import` as the first command that writes: every file is owner-only', async () => {
      await importEnv({ IMPORTED_1: valueOf('IMPORTED_1') });
      expectOwnerOnly('the first `import`', STORE_FILES);
    }, TEST_TIMEOUT_MS);

    it('after each command that only reads, `secret list` and `run --only`: every file is owner-only', async () => {
      // The first command to open the store makes its salt, even one that reads.
      await succeed(['secret', 'list']);
      expectOwnerOnly('`secret list` before anything is stored', ['.salt']);

      await set('READ_BACK');
      await succeed(['secret', 'list']);
      expectOwnerOnly('`secret list`', STORE_FILES);

      // The command `run` starts exits 0 only when it was handed the secret.
      await succeed(['run', '--only', 'READ_BACK', '--', process.execPath, '-e', 'process.exit(process.env.READ_BACK ? 0 : 3)']);
      expectOwnerOnly('`run --only`', STORE_FILES);
    }, TEST_TIMEOUT_MS);

    it('after a writer was killed in the middle of a write: the file it was writing, its lock and all else it left are owner-only', async () => {
      await importEnv({ BULK: valueOf('BULK').repeat(BULK_REPEATS) });

      // A writer is killed, by the id it was started with, once the file it
      // will rename over the store is there. One that has renamed it by the
      // time the signal lands leaves no such file, and another is started.
      let unfinished: string | undefined;
      for (let attempt = 1; attempt <= KILL_ATTEMPTS && unfinished === undefined; attempt++) {
        const name = `DYING_${attempt}`;
        const writer = start(['secret', 'set', name], valueOf(name));
        const writing = (): string | undefined =>
          fs.readdirSync(storeDir).find((file) => file.startsWith(`secrets.enc.${writer.pid}.`));
        let over = false;
        void writer.done.finally(() => { over = true; });
        await new Promise<void>((resolve) => {
          const look = (): void => {
            if (over) return resolve();
            if (writing() !== undefined) {
              process.kill(writer.pid, 'SIGKILL');
              return resolve();
            }
            setImmediate(look);
          };
          look();
        });
        const ended = await writer.done;
        if (ended.signal !== 'SIGKILL') expect(ended.code, report(ended)).toBe(0);
        unfinished = writing();
        expectOwnerOnly(`a killed \`secret set\`, attempt ${attempt}`, STORE_FILES);
      }
      expect(unfinished, `the file a killed writer was writing, left on disk, in ${KILL_ATTEMPTS} attempts`).toBeDefined();
      // It held the lock while it wrote, and died with it.
      expectOwnerOnly('the killed writer', [...STORE_FILES, unfinished!, 'secrets.lock']);
    }, TEST_TIMEOUT_MS);
  },
);
