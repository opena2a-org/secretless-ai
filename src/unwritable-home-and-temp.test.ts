// What the built CLI does where it cannot write: in a container with a
// read-only file system, or under a user id that has no home directory.
//
// Two groups, each the same walk through the commands:
//
//   one  the home cannot be written: HOME, USERPROFILE, XDG_CONFIG_HOME,
//        CLAUDE_CONFIG_DIR and npm_config_cache point below a regular file;
//   two  the temporary folder cannot be used: the home is writable, and
//        TMPDIR, TMP and TEMP point below a regular file.
//
// A path below a regular file cannot be made by anyone, root included
// (ENOTDIR), so nothing here depends on file permissions.
//
// Each group is read against a comparison run on a machine that differs from
// it in that one thing only. Group one's comparison is a writable home with
// nothing in it, since a home that cannot be written holds nothing. Group
// two's is a writable home whose config names the `local` backend, which its
// own home holds too: with no backend named the store would be the OS
// keychain, which the tests never start, and no command could store anything.
// That second comparison is also where the success lines are checked to be
// what a working run prints.
//
// A case marked `it.fails` is a fault the product has today. The comment above
// it names the source line. Whoever mends the fault changes `it.fails` to
// `it`: until then the case fails, because it no longer fails.
//
// Every command is the built CLI as a process of its own. The child keeps the
// test runner's variables, so telemetry stays off and the keychain programs
// are refused (vitest.config.ts), and stand-ins that fail are first on PATH
// for those programs all the same. Nothing is sent outside the machine, and
// nothing is read or written under the real home.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { CLI_PATH, githubToken, leaksRun, literalValue } from './mcp-env-secret.test-support';

const CHILD_TIMEOUT_MS = 60_000;
const HOOK_TIMEOUT_MS = 240_000;

// Made when the test runs, so no file holds one whole. None is a credential.
const NAME = 'UNWRITABLE_FIRST';
const IMPORT_NAMES = ['UNWRITABLE_SECOND', 'UNWRITABLE_THIRD'];
const VALUE = githubToken(5392);
const IMPORT_VALUES = [literalValue(5392), literalValue(95392)];
/** The one value the fixture project holds in a source file, for `scan` to find. */
const IN_SOURCE = githubToken(95392);
const MADE_VALUES = [VALUE, ...IMPORT_VALUES, IN_SOURCE];

const SOURCE_FILE = 'src/config.js';
const ENV_FILE = '.env';

/** A stack-trace line: spaces, `at`, and a file position at the end. */
const STACK_LINE = /^[ \t]+at .*:\d+:\d+\)?[ \t]*$/m;

/** The line each command prints when it has done its work. The comparison run holds them to the product's text. */
const SUCCESS = {
  set: /^\s*Stored: /m,
  import: /^\s*Imported \d+ secret/m,
  init: /^\s*Configured: /m,
};

// ── The machine a walk has ─────────────────────────────────────────

type Kind = 'empty-home' | 'local-store' | 'no-home' | 'no-temp';

interface Ran {
  command: string;
  status: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  /** stdout and stderr together. */
  all: string;
}

interface Box {
  kind: Kind;
  root: string;
  project: string;
  /** The folder no one can make, in the two groups: the home, or the temporary folder. */
  blocked?: string;
  env: NodeJS.ProcessEnv;
  /** Every run of the CLI in this box, in order. */
  runs: Ran[];
}

function makeBox(kind: Kind): Box {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sl-unwritable-')));
  const regularFile = path.join(root, 'a-regular-file');
  fs.writeFileSync(regularFile, '');
  const home = kind === 'no-home' ? path.join(regularFile, 'home') : path.join(root, 'home');
  const temp = kind === 'no-temp' ? path.join(regularFile, 'tmp') : path.join(root, 'tmp');
  const project = path.join(root, 'project');
  const bin = path.join(root, 'bin');
  for (const dir of [project, bin]) fs.mkdirSync(dir);
  if (kind !== 'no-home') fs.mkdirSync(home);
  if (kind !== 'no-temp') fs.mkdirSync(temp);
  if (kind === 'local-store' || kind === 'no-temp') {
    fs.mkdirSync(path.join(home, '.secretless-ai'));
    fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), JSON.stringify({ backend: 'local' }));
  }

  // A `secret-tool` on PATH also makes the keychain the default store on
  // Linux, as it is on macOS, so a walk reads the same on both.
  for (const program of ['security', 'secret-tool']) {
    fs.writeFileSync(path.join(bin, program), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  }

  fs.mkdirSync(path.join(project, path.dirname(SOURCE_FILE)), { recursive: true });
  fs.writeFileSync(path.join(project, 'package.json'), `${JSON.stringify({ name: 'unwritable-fixture', private: true })}\n`);
  fs.writeFileSync(path.join(project, SOURCE_FILE), `const token = "${IN_SOURCE}";\nmodule.exports = { token };\n`);
  fs.writeFileSync(path.join(project, ENV_FILE), IMPORT_NAMES.map((name, i) => `${name}=${IMPORT_VALUES[i]}\n`).join(''));

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: [bin, process.env.PATH ?? ''].join(path.delimiter),
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    CLAUDE_CONFIG_DIR: path.join(home, '.claude'),
    npm_config_cache: path.join(home, '.npm'),
    TMPDIR: temp,
    TMP: temp,
    TEMP: temp,
    GIT_CONFIG_NOSYSTEM: '1',
    NO_COLOR: '1',
  };
  // Each of these, set where the suite runs, would change what a child prints
  // or where it reads: a stack trace asked for, another store, colour, a git
  // config outside the box.
  for (const name of ['SECRETLESS_DEBUG', 'SECRETLESS_PROFILE', 'FORCE_COLOR', 'GIT_CONFIG_GLOBAL']) delete env[name];

  const blocked = kind === 'no-home' ? home : kind === 'no-temp' ? temp : undefined;
  return { kind, root, project, blocked, env, runs: [] };
}

function run(box: Box, args: string[], stdin = ''): Ran {
  const ended = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: box.project,
    env: box.env,
    input: stdin,
    encoding: 'utf-8',
    timeout: CHILD_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  });
  const stdout = ended.stdout ?? '';
  const stderr = ended.stderr ?? '';
  const ran: Ran = { command: args.join(' '), status: ended.status, signal: ended.signal, stdout, stderr, all: `${stdout}${stderr}` };
  box.runs.push(ran);
  return ran;
}

/** The project's files by path from it, each with its content. */
function projectFiles(box: Box, dir = ''): Record<string, string> {
  const files: Record<string, string> = {};
  for (const entry of fs.readdirSync(path.join(box.project, dir), { withFileTypes: true })) {
    const name = path.posix.join(dir, entry.name);
    if (entry.isDirectory()) Object.assign(files, projectFiles(box, name));
    else files[name] = fs.readFileSync(path.join(box.project, name), 'utf-8');
  }
  return files;
}

// ── The walk: the same commands, in the same order, in every box ───

interface Reads {
  box: Box;
  version: Ran;
  help: Ran;
  scan: Ran;
  scanJson: Ran;
  status: Ran;
  verify: Ran;
}

interface Walk extends Reads {
  set: Ran;
  listAfterSet: Ran;
  imported: Ran;
  listAfterImport: Ran;
  init: Ran;
  verifyAfterInit: Ran;
  filesAfterInit: Record<string, string>;
}

/** The commands of a walk, as `Ran.command` has them. */
const READ_COMMANDS = ['--version', '--help', 'scan', 'scan --json', 'status', 'verify'];
const WALK_COMMANDS = [...READ_COMMANDS, `secret set ${NAME}`, 'secret list', `import ${ENV_FILE}`, 'secret list', 'init', 'verify'];

function readOnly(box: Box): Reads {
  return {
    box,
    version: run(box, ['--version']),
    help: run(box, ['--help']),
    scan: run(box, ['scan']),
    scanJson: run(box, ['scan', '--json']),
    status: run(box, ['status']),
    verify: run(box, ['verify']),
  };
}

function walk(box: Box): Walk {
  return {
    ...readOnly(box),
    set: run(box, ['secret', 'set', NAME], `${VALUE}\n`),
    listAfterSet: run(box, ['secret', 'list']),
    imported: run(box, ['import', ENV_FILE]),
    listAfterImport: run(box, ['secret', 'list']),
    init: run(box, ['init']),
    verifyAfterInit: run(box, ['verify']),
    filesAfterInit: projectFiles(box),
  };
}

// ── What a run is held to ──────────────────────────────────────────

/** `text` with the box's own folder taken out, so two boxes can be compared. */
const placed = (box: Box, text: string): string => text.split(box.root).join('<box>');

/** What a run said, without the made-up values, for a failure's message. */
function said(ran: Ran): string {
  const text = MADE_VALUES.reduce((all, value) => all.split(value).join('<value>'), ran.all);
  return `\`${ran.command}\`: exit ${ran.status} ${ran.signal ?? ''}\n${text}`;
}

/** Whether a line of the output names the folder that cannot be made, or a path below it. */
function namesBlockedPath(box: Box, ran: Ran): boolean {
  return ran.all.split('\n').some((line) => line.includes(box.blocked!));
}

/** The same exit code and the same stdout as the comparison run. */
function expectSameStdout(ran: Ran, box: Box, compared: Ran, comparison: Box): void {
  expect(ran.status, said(ran)).toBe(compared.status);
  expect(placed(box, ran.stdout)).toBe(placed(comparison, compared.stdout));
}

/** The findings of `scan --json`, and the exit code beside them. */
function findings(ran: Ran): unknown[] {
  const report = JSON.parse(ran.stdout) as { findings: unknown[] };
  expect(Array.isArray(report.findings), said(ran)).toBe(true);
  return report.findings;
}

function expectSameFindings(mine: Reads, theirs: Reads): void {
  expectSameStdout(mine.scan, mine.box, theirs.scan, theirs.box);
  expect(mine.scanJson.status, said(mine.scanJson)).toBe(theirs.scanJson.status);
  expect(findings(mine.scanJson)).toEqual(findings(theirs.scanJson));
}

/** The same as the comparison run, or a nonzero exit with a line that names the path that could not be written. */
function expectSameOrRefused(ran: Ran, box: Box, compared: Ran, comparison: Box): void {
  if (ran.status !== 0 && namesBlockedPath(box, ran)) return;
  expect(ran.status, said(ran)).toBe(compared.status);
  expect(placed(box, ran.stdout)).toBe(placed(comparison, compared.stdout));
  expect(placed(box, ran.stderr)).toBe(placed(comparison, compared.stderr));
}

/**
 * The work is fully done, as the run that followed shows, or the command
 * exits nonzero, names the path it could not write and does not print the
 * line it prints on success.
 */
function expectDoneOrRefused(ran: Ran, box: Box, done: boolean, successLine: RegExp): void {
  if (done) return;
  expect(ran.status, `the work is not done, and the command does not say so:\n${said(ran)}`).not.toBe(0);
  expect(namesBlockedPath(box, ran), `no line names ${box.blocked}:\n${said(ran)}`).toBe(true);
  expect(ran.all, said(ran)).not.toMatch(successLine);
}

/** The names `secret list` printed, one to a line. */
function listed(list: Ran): string[] {
  return list.status === 0 ? list.stdout.split('\n').map((line) => line.trim()) : [];
}

const setDone = (w: Walk): boolean => w.set.status === 0 && listed(w.listAfterSet).includes(NAME);

const importDone = (w: Walk): boolean => w.imported.status === 0 && IMPORT_NAMES.every((name) => listed(w.listAfterImport).includes(name));

/** `init` wrote every file the comparison's `init` wrote, the same, and `verify` then read the settings it made. */
function initDone(w: Walk, comparison: Walk): boolean {
  const mine = Object.entries(w.filesAfterInit).map(([name, content]) => [name, placed(w.box, content)]);
  const theirs = Object.entries(comparison.filesAfterInit).map(([name, content]) => [name, placed(comparison.box, content)]);
  return w.init.status === 0
    && JSON.stringify(mine) === JSON.stringify(theirs)
    && /files read:.*\.claude\/settings\.json/.test(w.verifyAfterInit.stdout);
}

/** No output of the walk holds a stack-trace line or one of the made-up values. */
function expectNothingLeaked(box: Box, commands: string[]): void {
  expect(box.runs.map((ran) => ran.command)).toEqual(commands);
  for (const ran of box.runs) {
    expect(ran.signal, said(ran)).toBeNull();
    expect(ran.all, said(ran)).not.toMatch(STACK_LINE);
    expect(leaksRun(ran.all, MADE_VALUES, 12), `a made-up value, or 12 characters of one, is in the output of \`${ran.command}\``).toBe(false);
  }
}

// ── The cases ──────────────────────────────────────────────────────

const describeIfBuilt = fs.existsSync(CLI_PATH) && process.platform !== 'win32' ? describe : describe.skip;

describeIfBuilt('the built CLI where the home or the temporary folder cannot be written', () => {
  let emptyHome: Reads;
  let localStore: Walk;
  let noHome: Walk;
  let noTemp: Walk;
  const boxes: Box[] = [];

  beforeAll(() => {
    const box = (kind: Kind): Box => {
      const made = makeBox(kind);
      boxes.push(made);
      return made;
    };
    emptyHome = readOnly(box('empty-home'));
    localStore = walk(box('local-store'));
    noHome = walk(box('no-home'));
    noTemp = walk(box('no-temp'));
  }, HOOK_TIMEOUT_MS);

  afterAll(() => {
    for (const box of boxes) fs.rmSync(box.root, { recursive: true, force: true });
  });

  describe('the comparison runs, with a writable home and temporary folder', () => {
    it('the folders the two groups cannot write are below a regular file, and no one can make them', () => {
      for (const box of [noHome.box, noTemp.box]) {
        expect(fs.statSync(path.dirname(box.blocked!)).isFile()).toBe(true);
        expect(() => fs.mkdirSync(box.blocked!, { recursive: true })).toThrow(/ENOTDIR|EEXIST|ENOENT/);
        expect(fs.existsSync(box.blocked!)).toBe(false);
      }
      expect(noHome.box.env.HOME).toBe(noHome.box.blocked);
      expect(noHome.box.env.XDG_CONFIG_HOME!.startsWith(noHome.box.blocked! + path.sep)).toBe(true);
      for (const name of ['TMPDIR', 'TMP', 'TEMP']) expect(noTemp.box.env[name]).toBe(noTemp.box.blocked);
      expect(fs.statSync(noTemp.box.env.HOME!).isDirectory()).toBe(true);
    });

    it('the read-only commands answer, and scan finds the one value in the fixture project', () => {
      for (const reads of [emptyHome, localStore]) {
        expect(reads.version.status, said(reads.version)).toBe(0);
        expect(reads.version.stdout).toMatch(/\d+\.\d+\.\d+/);
        expect(reads.help.status, said(reads.help)).toBe(0);
        expect(reads.help.stdout).toContain('secret set');
        expect(reads.scan.status, said(reads.scan)).toBe(1);
        expect(reads.scan.stdout).toContain(SOURCE_FILE);
        expect(findings(reads.scanJson)).toHaveLength(1);
      }
    });

    it('secret set, import and init do their work and print the lines held here as their success lines', () => {
      expect(localStore.set.stdout, said(localStore.set)).toMatch(SUCCESS.set);
      expect(setDone(localStore), said(localStore.listAfterSet)).toBe(true);
      expect(localStore.imported.stdout, said(localStore.imported)).toMatch(SUCCESS.import);
      expect(importDone(localStore), said(localStore.listAfterImport)).toBe(true);
      expect(localStore.init.stdout, said(localStore.init)).toMatch(SUCCESS.init);
      expect(Object.keys(localStore.filesAfterInit)).toContain('.claude/settings.json');
      expect(initDone(localStore, localStore), said(localStore.verifyAfterInit)).toBe(true);
    });

    it('no output holds a stack-trace line or a secret value', () => {
      expectNothingLeaked(emptyHome.box, READ_COMMANDS);
      expectNothingLeaked(localStore.box, WALK_COMMANDS);
    });
  });

  describe('group one: HOME and XDG_CONFIG_HOME are below a regular file', () => {
    it('--version: the same exit code and stdout as with a writable home', () => {
      expectSameStdout(noHome.version, noHome.box, emptyHome.version, emptyHome.box);
    });

    it('--help: the same exit code and stdout as with a writable home', () => {
      expectSameStdout(noHome.help, noHome.box, emptyHome.help, emptyHome.box);
    });

    it('scan: the same findings and exit code as with a writable home', () => {
      expectSameFindings(noHome, emptyHome);
    });

    // Fault: src/commands/core.ts:2090 adds a row that names no path, and src/backends/factory.ts:532 turns the store folder's ENOTDIR into `local`; status exits 0.
    it.fails('status: the same as with a writable home, or a nonzero exit that names the path', () => {
      expectSameOrRefused(noHome.status, noHome.box, emptyHome.status, emptyHome.box);
    });

    // Fault: src/backends/factory.ts:532 turns the store folder's ENOTDIR into `local`, so verify names another backend, no path, and exits as before.
    it.fails('verify: the same as with a writable home, or a nonzero exit that names the path', () => {
      expectSameOrRefused(noHome.verify, noHome.box, emptyHome.verify, emptyHome.box);
    });

    it('secret set: the secret is stored, or the command exits nonzero, names the path and prints no success line', () => {
      expectDoneOrRefused(noHome.set, noHome.box, setDone(noHome), SUCCESS.set);
    });

    it('import: both secrets are stored, or the command exits nonzero, names the path and prints no success line', () => {
      expectDoneOrRefused(noHome.imported, noHome.box, importDone(noHome), SUCCESS.import);
    });

    it('init: the project is set up, or the command exits nonzero, names the path and prints no success line', () => {
      expectDoneOrRefused(noHome.init, noHome.box, initDone(noHome, localStore), SUCCESS.init);
    });

    it('no output of any command holds a stack-trace line or a secret value', () => {
      expectNothingLeaked(noHome.box, WALK_COMMANDS);
    });
  });

  describe('group two: TMPDIR, TMP and TEMP are below a regular file', () => {
    it('--version: the same exit code and stdout as with a usable temporary folder', () => {
      expectSameStdout(noTemp.version, noTemp.box, localStore.version, localStore.box);
    });

    it('--help: the same exit code and stdout as with a usable temporary folder', () => {
      expectSameStdout(noTemp.help, noTemp.box, localStore.help, localStore.box);
    });

    it('scan: the same findings and exit code as with a usable temporary folder', () => {
      expectSameFindings(noTemp, localStore);
    });

    it('status: the same as with a usable temporary folder, or a nonzero exit that names the path', () => {
      expectSameOrRefused(noTemp.status, noTemp.box, localStore.status, localStore.box);
    });

    it('verify: the same as with a usable temporary folder, or a nonzero exit that names the path', () => {
      expectSameOrRefused(noTemp.verify, noTemp.box, localStore.verify, localStore.box);
    });

    it('secret set: the secret is stored, or the command exits nonzero, names the path and prints no success line', () => {
      expectDoneOrRefused(noTemp.set, noTemp.box, setDone(noTemp), SUCCESS.set);
    });

    it('import: both secrets are stored, or the command exits nonzero, names the path and prints no success line', () => {
      expectDoneOrRefused(noTemp.imported, noTemp.box, importDone(noTemp), SUCCESS.import);
    });

    it('init: the project is set up, or the command exits nonzero, names the path and prints no success line', () => {
      expectDoneOrRefused(noTemp.init, noTemp.box, initDone(noTemp, localStore), SUCCESS.init);
    });

    it('no output of any command holds a stack-trace line or a secret value', () => {
      expectNothingLeaked(noTemp.box, WALK_COMMANDS);
    });
  });
});
