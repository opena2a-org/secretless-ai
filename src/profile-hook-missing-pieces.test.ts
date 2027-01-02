// A new bash or zsh after something the profile hook needs is gone. A person
// gets there by leaving or by cleaning up: the package is uninstalled or the
// npx cache cleared, node leaves PATH, ~/.secretless-ai is deleted, the home
// turns read-only. The hook stays in ~/.zshenv or ~/.bashrc, so a line it
// prints or a failure shows in every terminal, and breaks a script that reads
// what a shell prints.
//
// Held elsewhere, and not repeated here:
// - src/profile-hook-real-shell.test.ts: one of the two files the hook names,
//   the node or the CLI script, is removed; the store refuses to be read.
// - src/shell-hook.test.ts ("installShellHook (#333)"): a bash with neither
//   `secretless-ai` nor `node` on PATH still receives a value, from a stand-in
//   for the CLI.
// Those shells are given the profile by name (`. "$PROFILE"`). Here the shell
// finds it in its home, as a new terminal does, so a bash has to be interactive.
//
// The homes are made as those files make them: a temporary home with the
// encrypted file store and the OS keychain off, and an environment built from
// nothing. The built CLI's own `secret set` stores the secret and adds the hook.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { findOnPath } from './env';

const ROOT = path.resolve(__dirname, '..');
const DIST = path.join(ROOT, 'dist');
const SYSTEM_PATH = '/usr/bin:/bin';
const CHILD_TIMEOUT_MS = 60_000;
const CASE_TIMEOUT_MS = 300_000;

const STORED = 'HOOK_STORED';

interface Shell {
  name: 'bash' | 'zsh';
  /**
   * The ways to start it that read the profile, each before the command. `-d`
   * keeps a zsh from the machine's own /etc/zshrc, which is not the hook's.
   */
  starts: string[][];
  /** The platform the hook is written for, which decides the profile's name. */
  platform: NodeJS.Platform;
  profile: string;
}
const SHELLS: Shell[] = [
  { name: 'bash', starts: [['-i', '-c']], platform: 'linux', profile: '.bashrc' },
  { name: 'zsh', starts: [['-d', '-i', '-c'], ['-c']], platform: 'darwin', profile: '.zshenv' },
];
const programOf = (shell: Shell): string | null =>
  findOnPath(shell.name, `${SYSTEM_PATH}${path.delimiter}${process.env.PATH ?? ''}`);

/**
 * Runs the built CLI as it runs on a terminal, as in
 * src/profile-hook-existing-profiles.test.ts: the streams say they are a
 * terminal, so that the `y` on stdin answers the question about the hook, and
 * the platform is the one given. The rest is the CLI's own.
 */
const CLI_ON_A_TERMINAL = `
  const [dist, platform, ...args] = process.argv.slice(1);
  const env = require(dist + '/env.js');
  const plan = env.planShellHook;
  env.planShellHook = (options) => plan({ ...options, platform });
  process.stdin.isTTY = true;
  process.stderr.isTTY = true;
  process.argv = [process.execPath, dist + '/cli.js', ...args];
  require(dist + '/cli.js');
`;

/**
 * What an interactive bash says of itself, before it reads any profile, when it
 * has no terminal. Only these two lines are taken out of what bash printed.
 */
const BASH_WITHOUT_A_TERMINAL =
  /^(?:\S*\/)?bash: (?:cannot set terminal process group \(-?\d+\): [^\n]*|no job control in this shell)\n/gm;

let dir: string;
let home: string;
/** The folder that has node on PATH. */
let nodeBin: string;
/** The stored value: made when the test runs, and not a credential. */
let value: string;

beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sl-hook-missing-')));
  home = path.join(dir, 'home');
  value = ['plain', 'word', crypto.randomBytes(8).toString('hex')].join('-');
  // `backend set local`: the encrypted file store.
  fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), '{"backend":"local"}\n');
  // Ubuntu's /etc/bash.bashrc prints a hint about sudo in a home without this file.
  fs.writeFileSync(path.join(home, '.hushlogin'), '');
  nodeBin = path.join(dir, 'bin');
  fs.mkdirSync(nodeBin);
  fs.symlinkSync(process.execPath, path.join(nodeBin, 'node'));
});

afterEach(() => {
  setWritable(home, true);
  fs.rmSync(dir, { recursive: true, force: true });
});

/** Gives the owner write permission on `entry` and all that is below it, or takes it from everyone. */
function setWritable(entry: string, writable: boolean): void {
  const stat = fs.lstatSync(entry);
  if (stat.isSymbolicLink()) return;
  fs.chmodSync(entry, writable ? stat.mode | 0o200 : stat.mode & ~0o222);
  if (stat.isDirectory()) for (const name of fs.readdirSync(entry)) setWritable(path.join(entry, name), writable);
}

/** Built from nothing: no setting, credential or agent variable of the machine reaches a child. */
const childEnv = (pathEnv: string): NodeJS.ProcessEnv => ({
  HOME: home,
  PATH: pathEnv,
  TMPDIR: dir,
  SECRETLESS_OS_KEYCHAIN: 'off',
  OPENA2A_TELEMETRY: 'off',
});
const pathWithNode = (): string => `${nodeBin}${path.delimiter}${SYSTEM_PATH}`;

/** Text a child printed, with the stored value taken out: for a failure's message. */
const withoutValue = (text: string): string => text.split(value).join('<value>');

/** Starts a new shell that reads its profile and runs `command`, with stdin closed. */
function start(shell: Shell, flags: string[], command: string, pathEnv: string) {
  const options = {
    cwd: dir,
    env: childEnv(pathEnv),
    input: '',
    encoding: 'utf-8' as const,
    timeout: CHILD_TIMEOUT_MS,
    // An interactive bash ignores SIGTERM.
    killSignal: 'SIGKILL' as const,
    // In a session of its own, so that an interactive shell does not take the
    // terminal the tests may have been started from. `spawnSync` honours this;
    // its types do not name it.
    detached: true,
  };
  const ran = spawnSync(programOf(shell)!, [...flags, command], options);
  const stderr = shell.name === 'bash' ? ran.stderr.replace(BASH_WITHOUT_A_TERMINAL, '') : ran.stderr;
  const report = withoutValue(
    `${shell.name} ${flags.join(' ')}: exit ${ran.status ?? ran.signal}\nstdout: ${ran.stdout}\nstderr: ${ran.stderr}`,
  );
  return { status: ran.status, signal: ran.signal, stdout: ran.stdout, stderr, report };
}

/**
 * Stores the secret with `secret set` of the build in `dist` and answers yes to
 * the hook. Every way to start the shell then has the value: a shell that never
 * ran the hook would be silent too, and would hold nothing.
 */
function addHook(shell: Shell, dist = DIST): void {
  const ran = spawnSync(
    process.execPath,
    ['-e', CLI_ON_A_TERMINAL, dist, shell.platform, 'secret', 'set', `${STORED}=${value}`],
    { cwd: dir, env: childEnv(pathWithNode()), input: 'y\n', encoding: 'utf-8', timeout: CHILD_TIMEOUT_MS },
  );
  const printed = withoutValue(`${ran.stdout}\n${ran.stderr}`);
  expect(printed).toContain(`Stored: ${STORED}`);
  expect(printed).toContain(`Shell hook installed in ~/${shell.profile}`);
  expect(fs.readFileSync(path.join(home, shell.profile), 'utf-8')).toContain(path.join(dist, 'cli.js'));

  for (const flags of shell.starts) {
    const started = start(shell, flags, `printf %s "$${STORED}"`, pathWithNode());
    expect(started.stdout === value, `the hook works before anything is gone\n${started.report}`).toBe(true);
  }
}

/** Every way to start the shell prints the marker of its command and nothing else, exits 0 and ends by itself. */
function expectSilentStart(shell: Shell, pathEnv = pathWithNode()): void {
  for (const flags of shell.starts) {
    const marker = `marker-${crypto.randomBytes(8).toString('hex')}`;
    const started = start(shell, flags, `printf %s ${marker}`, pathEnv);
    expect(started.signal, `the shell ends by itself\n${started.report}`).toBeNull();
    expect(started.stdout, started.report).toBe(marker);
    expect(started.stderr, started.report).toBe('');
    expect(started.status, started.report).toBe(0);
  }
}

for (const shell of SHELLS) {
  // As in src/profile-hook-real-shell.test.ts: no hook is offered on Windows,
  // zsh is not on every machine, and bash is taken to be.
  const reason = process.platform === 'win32'
    ? ' (skipped: the hook is not supported on Windows)'
    : shell.name === 'zsh' && programOf(shell) === null ? ' (skipped: zsh is not on this machine)' : '';

  describe.skipIf(reason !== '')(`a new ${shell.name} prints nothing of its own and exits 0${reason}`, { timeout: CASE_TIMEOUT_MS }, () => {
    it("when the folder of the tool's files is gone", () => {
      const installed = path.join(dir, 'installed');
      const copy = path.join(installed, 'dist');
      fs.cpSync(DIST, copy, { recursive: true });
      fs.copyFileSync(path.join(ROOT, 'package.json'), path.join(installed, 'package.json'));
      fs.symlinkSync(path.join(ROOT, 'node_modules'), path.join(installed, 'node_modules'), 'dir');
      addHook(shell, copy);

      fs.rmSync(installed, { recursive: true });

      expectSilentStart(shell);
    });

    it('when node is not on PATH', () => {
      addHook(shell);

      // A system folder may hold a node, so PATH is one empty folder.
      const empty = path.join(dir, 'empty');
      fs.mkdirSync(empty);

      expectSilentStart(shell, empty);
    });

    it("when the tool's data in the home was deleted", () => {
      addHook(shell);

      // Everything but the profile, wherever in the home the tool wrote it.
      const kept = [shell.profile, '.hushlogin'];
      const data = fs.readdirSync(home).filter((name) => !kept.includes(name));
      expect(data).toContain('.secretless-ai');
      for (const name of data) fs.rmSync(path.join(home, name), { recursive: true });

      expectSilentStart(shell);
    });

    const asRoot = process.getuid?.() === 0;
    it.skipIf(asRoot)(`when the home cannot be written${asRoot ? ' (skipped: root writes a read-only folder)' : ''}`, () => {
      addHook(shell);

      setWritable(home, false);
      expect(() => fs.writeFileSync(path.join(home, 'probe'), '')).toThrow(/EACCES/);

      expectSilentStart(shell);
    });
  });
}
