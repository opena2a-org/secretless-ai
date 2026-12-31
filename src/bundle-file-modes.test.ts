// Who may read the bundle `export --out` writes. The bundle holds every
// selected secret under one passphrase, and it is made to be carried: a person
// writes it to a shared or temporary folder on the way to another machine. The
// tool creates the file itself (`exportBundle` in src/bundle-transfer.ts), so
// the call that creates it has to name the mode: one that does not takes what
// the person's umask gives, and another account then copies the bundle and
// guesses at its passphrase offline.
//
// The commands run here under umask 000, where a file created with no mode of
// its own comes out readable and writable by everyone, and the folder the
// bundle goes to is open to everyone as a shared one is.
//
// Held elsewhere, and not repeated:
// - bundle.test.ts, "every exported name resolves identically after import":
//   the mode of the bundle `exportBundle` writes, in the test's own process,
//   under whatever umask the suite has;
// - bundle.test.ts, "refuses an existing file, a missing extension and a short
//   passphrase": that `exportBundle` leaves the content of a file that exists.
//   Here it is the command, under the open umask, over a file everyone can
//   read, and the mode and the folder are looked at as well.
//
// What the source does with a file at the target, read from
// src/bundle-transfer.ts: `checkBundleOutPath` refuses it before a passphrase
// is asked for, and the write itself opens with `wx`, which creates the file
// or fails. So the tool never puts a bundle into a file it did not create.
//
// Every command is the built CLI as a process of its own, against a temporary
// home and project, with the OS keychain off and the file store selected.
import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll } from 'vitest';
import { spawn, type ChildProcess } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');

const CHILD_TIMEOUT_MS = 60_000;
const HOOK_TIMEOUT_MS = 240_000;
const TEST_TIMEOUT_MS = 240_000;

const UMASK = '000';
/** The mode a file created with no mode of its own has under that umask. */
const UNNAMED_MODE = 0o666;
/** Any permission of the group or of others. */
const GROUP_OR_OTHER = 0o077;

const BUNDLE_PREFIX = 'secretless-bundle.v1.';
const BUNDLE_NAME = 'team.secretless-bundle';

/** The variables an AI agent sets: `export` refuses to run where one is set. */
const AGENT_MARKERS = ['CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'CURSOR_TRACE_ID', 'AIDER_MODEL'];

// Made-up words, joined when the test runs, with random bytes so that no two
// runs share them. None is a credential.
const RUN_TAG = crypto.randomBytes(6).toString('hex');
const NAMES = ['BUNDLE_MODES_FIRST', 'BUNDLE_MODES_SECOND'];
const valueOf = (name: string): string => ['plain', 'word', 'for', name.toLowerCase(), RUN_TAG].join('-');
const PASSPHRASE = ['several', 'unrelated', 'words', RUN_TAG].join(' ');

interface Finished { command: string; code: number | null; signal: NodeJS.Signals | null; output: string }

const octal = (mode: number): string => (mode & 0o777).toString(8).padStart(3, '0');

/** The files of a folder, each with its mode, so that a failure names both. */
const listing = (dir: string): string[] =>
  fs.readdirSync(dir).sort().map((file) => `${file} ${octal(fs.lstatSync(path.join(dir, file)).mode)}`);

// Windows has no permission bits for the group and others: a file there takes
// its directory's access list, and `mode` says nothing about who may read it.
describe.skipIf(process.platform === 'win32')(
  `the bundle \`export --out\` writes, under umask ${UMASK} (skipped on Windows, which has no such mode bits)`,
  () => {
    let root: string;
    let home: string;
    let project: string;
    /** The folder the bundle is written to: new for each case, and open to everyone. */
    let shared: string;
    let env: NodeJS.ProcessEnv;
    let cases = 0;
    /** The processes this test started that have not ended. */
    const running = new Set<ChildProcess>();

    /** A copy of the suite's environment with its own home and no agent marker. */
    function environment(homeDir: string, extra: Record<string, string> = {}): NodeJS.ProcessEnv {
      const made: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: homeDir,
        USERPROFILE: homeDir,
        SECRETLESS_OS_KEYCHAIN: 'off',
        OPENA2A_TELEMETRY: 'off',
        NO_COLOR: '1',
        ...extra,
      };
      for (const marker of AGENT_MARKERS) delete made[marker];
      return made;
    }

    /**
     * Runs node under the umask. The shell sets it and is then replaced by
     * node, so the one process started is node itself.
     */
    function runNode(args: string[], options: { env?: NodeJS.ProcessEnv; stdin?: string } = {}): Promise<Finished> {
      const child = spawn('/bin/sh', ['-c', 'umask "$1"; shift; exec "$@"', 'sh', UMASK, process.execPath, ...args], {
        env: options.env ?? env,
        cwd: project,
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: CHILD_TIMEOUT_MS,
        killSignal: 'SIGKILL',
      });
      running.add(child);
      return new Promise<Finished>((resolve, reject) => {
        let output = '';
        child.stdout.on('data', (chunk) => { output += String(chunk); });
        child.stderr.on('data', (chunk) => { output += String(chunk); });
        child.on('error', (err) => { running.delete(child); reject(err); });
        child.on('close', (code, signal) => {
          running.delete(child);
          resolve({ command: args.slice(1, 4).join(' '), code, signal, output });
        });
        // A command that exits before it has read its input closes the pipe.
        child.stdin.on('error', () => {});
        child.stdin.end(options.stdin ?? '');
      });
    }

    const run = (args: string[], options: { env?: NodeJS.ProcessEnv; stdin?: string } = {}): Promise<Finished> =>
      runNode([CLI_PATH, ...args], options);

    /** What a command said, without the made-up values or the passphrase, even if the CLI printed one. */
    const report = (r: Finished): string =>
      `${r.command}: exit ${r.code}${r.signal ? ` (${r.signal})` : ''}\n${
        r.output.split(PASSPHRASE).join('<passphrase>').replace(/plain-word-for-[\w-]*/g, '<value>')}`;

    async function succeed(args: string[], options: { env?: NodeJS.ProcessEnv; stdin?: string } = {}): Promise<Finished> {
      const finished = await run(args, options);
      expect(finished.code, report(finished)).toBe(0);
      return finished;
    }

    /** `export --out <target>` with the passphrase in the variable the command reads it from. */
    const exportTo = (target: string): Promise<Finished> =>
      run(['export', '--out', target], { env: environment(home, { SECRETLESS_EXPORT_PASSPHRASE: PASSPHRASE }) });

    /** No file of the folder holds a bundle that the group or others can read. */
    function expectNoOpenBundle(dir: string): void {
      const open = fs.readdirSync(dir)
        .map((file) => path.join(dir, file))
        .filter((file) => fs.lstatSync(file).isFile())
        .filter((file) => (fs.lstatSync(file).mode & GROUP_OR_OTHER) !== 0)
        .filter((file) => fs.readFileSync(file, 'utf-8').includes('secretless-bundle.'))
        .map((file) => `${path.basename(file)} ${octal(fs.lstatSync(file).mode)}`);
      expect(open, 'files that hold a bundle and that the group or others have a permission on').toEqual([]);
    }

    beforeAll(async () => {
      root = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-bundle-modes-'));
      home = path.join(root, 'home');
      project = path.join(root, 'project');
      fs.mkdirSync(home);
      fs.mkdirSync(project);
      env = environment(home);

      // The umask reaches the commands: a file created with no mode shows it.
      // Without this, every case below would pass where the umask was not set.
      const probe = path.join(root, 'no-mode-named');
      const made = await runNode(['-e', "require('fs').writeFileSync(process.argv[1], '')", probe]);
      expect(made.code, report(made)).toBe(0);
      expect(octal(fs.statSync(probe).mode)).toBe(octal(UNNAMED_MODE));

      // With no backend configured a Mac names its keychain. This names the
      // encrypted file on every platform. `export` only reads the store, so
      // the cases share one.
      await succeed(['backend', 'set', 'local']);
      for (const name of NAMES) await succeed(['secret', 'set', name], { stdin: valueOf(name) });
    }, HOOK_TIMEOUT_MS);

    beforeEach(() => {
      // The mode is set after the folder is made: the suite's own umask would
      // narrow one named to mkdir.
      shared = path.join(root, `shared-${++cases}`);
      fs.mkdirSync(shared);
      fs.chmodSync(shared, 0o777);
    });

    afterEach(() => {
      // Only what this test started and is still running, each by its own id.
      for (const child of running) child.kill('SIGKILL');
      running.clear();
    });

    afterAll(() => {
      if (root) fs.rmSync(root, { recursive: true, force: true });
    });

    it('written to a new path: the bundle gives the group and others nothing, and it is the bundle of both secrets', async () => {
      const target = path.join(shared, BUNDLE_NAME);
      const exported = await exportTo(target);
      expect(exported.code, report(exported)).toBe(0);
      expect(exported.output, report(exported)).toContain(`Exported ${NAMES.length} secret(s)`);

      const stat = fs.lstatSync(target);
      expect(stat.isFile(), 'the bundle is a regular file').toBe(true);
      expect(stat.mode & GROUP_OR_OTHER, `${BUNDLE_NAME} ${octal(stat.mode)}`).toBe(0);

      // The file looked at is the bundle, not an empty file with a good mode:
      // it has the bundle's prefix, no value in the clear, and both names
      // resolve from it in the store of another home.
      const content = fs.readFileSync(target, 'utf-8');
      expect(content.startsWith(BUNDLE_PREFIX), 'the file starts with the bundle prefix').toBe(true);
      for (const name of NAMES) expect(content.includes(valueOf(name)), `${name} in the clear in the bundle`).toBe(false);

      const otherHome = path.join(root, 'other-home');
      fs.mkdirSync(otherHome);
      const other = environment(otherHome, { SECRETLESS_EXPORT_PASSPHRASE: PASSPHRASE });
      await succeed(['backend', 'set', 'local'], { env: other });
      const imported = await succeed(['import', target], { env: other });
      expect(imported.output, report(imported)).toContain(`All ${NAMES.length} resolve`);
      for (const name of NAMES) expect(imported.output, report(imported)).toContain(`+ ${name}`);

      // Reading the bundle did not widen it.
      const after = fs.lstatSync(target);
      expect(after.mode & GROUP_OR_OTHER, `${BUNDLE_NAME} ${octal(after.mode)} after the import`).toBe(0);
    }, TEST_TIMEOUT_MS);

    it('a file everyone can read is at the target: export refuses, and the file keeps its content and holds no bundle', async () => {
      const target = path.join(shared, BUNDLE_NAME);
      const left = ['left', 'here', 'before', 'the', 'export', RUN_TAG].join(' ');
      fs.writeFileSync(target, left);
      fs.chmodSync(target, 0o666);
      const before = fs.lstatSync(target);

      const refused = await exportTo(target);
      expect(refused.code, report(refused)).toBe(1);
      expect(refused.output, report(refused)).toContain('already exists');
      expect(refused.output, report(refused)).toContain('Nothing was exported');
      expect(refused.output, report(refused)).not.toContain('Exported');

      // The same file, not another put in its place: its content, its mode and
      // its inode are as they were, and nothing was made beside it.
      const after = fs.lstatSync(target);
      expect(fs.readFileSync(target, 'utf-8')).toBe(left);
      expect(octal(after.mode)).toBe('666');
      expect(after.ino).toBe(before.ino);
      expect(listing(shared)).toEqual([`${BUNDLE_NAME} 666`]);
      expectNoOpenBundle(shared);
    }, TEST_TIMEOUT_MS);

    it('a link to a file that is not there is at the target: export writes nothing through it', async () => {
      // `checkBundleOutPath` follows the link and finds no file, so this is
      // the case that reaches the write with something at the path. A write
      // that followed the link would put the bundle where the link points,
      // which whoever made the link chose.
      const elsewhere = path.join(shared, 'elsewhere');
      fs.mkdirSync(elsewhere);
      fs.chmodSync(elsewhere, 0o777);
      const pointedAt = path.join(elsewhere, `pointed-at-${BUNDLE_NAME}`);
      const target = path.join(shared, BUNDLE_NAME);
      fs.symlinkSync(pointedAt, target);

      const refused = await exportTo(target);
      expect(refused.code, report(refused)).toBe(1);
      expect(refused.output, report(refused)).not.toContain('Exported');

      expect(fs.lstatSync(target).isSymbolicLink(), 'the link is still a link').toBe(true);
      expect(fs.readlinkSync(target)).toBe(pointedAt);
      expect(fs.readdirSync(elsewhere), 'files where the link points').toEqual([]);
      expect(fs.readdirSync(shared).sort()).toEqual(['elsewhere', BUNDLE_NAME]);
    }, TEST_TIMEOUT_MS);

    it('after a successful write: the folder holds the bundle and nothing else, and the project holds nothing', async () => {
      const target = path.join(shared, BUNDLE_NAME);
      const exported = await exportTo(target);
      expect(exported.code, report(exported)).toBe(0);

      // No temporary file of the writer beside the bundle, whatever its mode,
      // and none in the folder the command ran in.
      expect(listing(shared)).toEqual([`${BUNDLE_NAME} 600`]);
      expect(listing(project)).toEqual([]);
      expectNoOpenBundle(shared);
    }, TEST_TIMEOUT_MS);
  },
);
