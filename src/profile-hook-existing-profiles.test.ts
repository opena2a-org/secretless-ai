// What adding the profile hook does to the profile a person already has. Every
// new shell reads ~/.zshenv or ~/.bashrc, and the file is the person's own, so
// a fault in this one write breaks every terminal or undoes a dotfiles setup.
//
// Held elsewhere, and not repeated here:
// - src/profile-hook-real-shell.test.ts: a home with no profile, where the hook
//   makes the file and a new shell sees the stored values and prints nothing;
//   and a profile whose bytes are kept with the hook after them, once. The last
//   line of that profile sets nothing a shell is asked for. Here it does.
// - src/profile-hook-after-change.test.ts: a secret replaced or removed later.
// - src/shell-hook.test.ts: the question, and what a no leaves.
//
// The homes and the shells are made as those files make them: a temporary home
// with the encrypted file store and the OS keychain off, a shell that reads no
// other profile, and an environment built from nothing. The hook is added by
// the built CLI's own `secret set`, so that what it prints, a refusal included,
// is what a person reads.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { findOnPath } from './env';

const DIST = path.resolve(__dirname, '..', 'dist');
const SYSTEM_PATH = '/usr/bin:/bin';
const CHILD_TIMEOUT_MS = 60_000;
const CASE_TIMEOUT_MS = 240_000;

/** The stored secret, and a variable the person's own lines export. */
const STORED = 'HOOK_STORED';
const OWN = 'HOOK_OWN';
const OWN_VALUE = 'kept  as is';

interface Shell {
  name: 'bash' | 'zsh';
  /** Start with no profile of its own. */
  flags: string[];
  /** The platform the hook is written for, which decides the profile's name. */
  platform: NodeJS.Platform;
  profile: string;
}
const SHELLS: Shell[] = [
  { name: 'bash', flags: ['--noprofile', '--norc'], platform: 'linux', profile: '.bashrc' },
  { name: 'zsh', flags: ['-f'], platform: 'darwin', profile: '.zshenv' },
];
const programOf = (shell: Shell): string | null =>
  findOnPath(shell.name, `${SYSTEM_PATH}${path.delimiter}${process.env.PATH ?? ''}`);

/**
 * Runs the built CLI as it runs on a terminal. Two things are stood in for:
 * the streams say they are a terminal, so that the question is asked and the
 * `y` on stdin answers it, and the platform is the one given, so that both
 * profiles are written on any machine. The rest is the CLI's own.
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
/** Prints the named variables it was given in its environment, as JSON. */
const PRINT_VARIABLES = `
  const seen = {};
  for (const name of process.argv.slice(1)) if (name in process.env) seen[name] = process.env[name];
  process.stdout.write(JSON.stringify(seen));
`;
/** Reads the profile, then has a child print the named variables to a file. */
const START = '. "$PROFILE"; code=$?; "$NODE" -e "$PRINT_VARIABLES" "$@" > "$SEEN"; exit $code';

let dir: string;
let home: string;
/** The stored value: made when the test runs, and not a credential. */
let value: string;

beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sl-hook-existing-')));
  home = path.join(dir, 'home');
  value = ['plain', 'word', crypto.randomBytes(8).toString('hex')].join('-');
  // `backend set local`: the encrypted file store.
  fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), '{"backend":"local"}\n');
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

/** Built from nothing: no setting, credential or agent variable of the machine reaches a child. */
const childEnv = (extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => ({
  HOME: home,
  PATH: SYSTEM_PATH,
  TMPDIR: dir,
  SECRETLESS_OS_KEYCHAIN: 'off',
  OPENA2A_TELEMETRY: 'off',
  ...extra,
});

const profileOf = (shell: Shell): string => path.join(home, shell.profile);
const modeOf = (file: string): string => (fs.statSync(file).mode & 0o7777).toString(8);
/** Text a child printed, with the stored value taken out: for a failure's message. */
const withoutValue = (text: string): string => text.split(value).join('<value>');

/** Stores the secret with `secret set` and answers yes to the hook. Returns all it printed. */
function addHook(shell: Shell): string {
  const ran = spawnSync(
    process.execPath,
    ['-e', CLI_ON_A_TERMINAL, DIST, shell.platform, 'secret', 'set', `${STORED}=${value}`],
    { cwd: home, env: childEnv(), input: 'y\n', encoding: 'utf-8', timeout: CHILD_TIMEOUT_MS },
  );
  const printed = withoutValue(`${ran.stdout}\n${ran.stderr}`);
  // A run that stored nothing, or took its streams for pipes, leaves every
  // profile as it was, and would pass for a refusal.
  expect(printed).toContain(`Stored: ${STORED}`);
  expect(printed).not.toContain('there is no terminal to ask on');
  return printed;
}

/**
 * Whether the tool reported the hook added. The cases of the missing newline
 * and of the mode need this report, so a change of its wording fails there and
 * is not taken for a refusal.
 */
const saysAdded = (shell: Shell, printed: string): boolean =>
  printed.includes(`Shell hook installed in ~/${shell.profile}`);

/** The earlier bytes are still there, the hook is after them, and a new shell has the value. */
function expectAdded(shell: Shell, before: Buffer, printed: string): void {
  const after = fs.readFileSync(profileOf(shell));
  expect(after.subarray(0, before.length).equals(before), 'the earlier bytes are an unchanged prefix').toBe(true);
  expect(after.length, `nothing was added to the profile\n${printed}`).toBeGreaterThan(before.length);

  const seen = path.join(dir, 'seen.json');
  const started = spawnSync(programOf(shell)!, [...shell.flags, '-c', START, shell.name, STORED, OWN], {
    cwd: home,
    env: childEnv({ PROFILE: profileOf(shell), NODE: process.execPath, PRINT_VARIABLES, SEEN: seen }),
    input: '',
    encoding: 'utf-8',
    timeout: CHILD_TIMEOUT_MS,
  });
  const report = withoutValue(`exit ${started.status ?? started.signal}\nstdout: ${started.stdout}\nstderr: ${started.stderr}`);
  expect(started.status, report).toBe(0);
  // A shell that stopped in the profile started no child, and fails here.
  const exported: Record<string, string> = JSON.parse(fs.readFileSync(seen, 'utf-8'));
  expect(exported[STORED] === value, `a new shell has the stored value\n${report}`).toBe(true);
  expect(exported[OWN], report).toBe(OWN_VALUE);
}

for (const shell of SHELLS) {
  // As in src/profile-hook-real-shell.test.ts: no hook is offered on Windows,
  // zsh is not on every machine, and bash is taken to be.
  const reason = process.platform === 'win32'
    ? ' (skipped: the hook is not supported on Windows)'
    : shell.name === 'zsh' && programOf(shell) === null ? ' (skipped: zsh is not on this machine)' : '';
  const ownLines = Buffer.from(`# my own lines\nexport ${OWN}='${OWN_VALUE}'\nalias ll='ls -l'\n`);

  describe.skipIf(reason !== '')(`adding the hook to a ~/${shell.profile} that is there, read by a real ${shell.name}${reason}`, { timeout: CASE_TIMEOUT_MS }, () => {
    it('a symbolic link stays a link to the same file, which gains the hook or is refused by name and left as it was', () => {
      // As a dotfiles repository sets it up, with a relative link.
      const target = path.join(home, 'dotfiles', shell.profile.slice(1));
      const linkText = path.relative(home, target);
      fs.mkdirSync(path.dirname(target));
      fs.writeFileSync(target, ownLines);
      fs.symlinkSync(linkText, profileOf(shell));

      const printed = addHook(shell);

      expect(fs.lstatSync(profileOf(shell)).isSymbolicLink(), 'the profile is still a link').toBe(true);
      expect(fs.readlinkSync(profileOf(shell))).toBe(linkText);
      expect(fs.lstatSync(target).isFile(), 'the target is still a file').toBe(true);
      if (saysAdded(shell, printed)) {
        expectAdded(shell, ownLines, printed);
      } else {
        expect(printed.replace(`Add a hook to ~/${shell.profile}`, ''), 'the refusal names the profile').toContain(shell.profile);
        expect(fs.readFileSync(target).equals(ownLines), `the target is as it was\n${printed}`).toBe(true);
      }
    });

    it('a last line with no final newline stays whole on its own line, and a new shell has its variable too', () => {
      const lastLine = `export ${OWN}='${OWN_VALUE}'`;
      const before = Buffer.from(`# my own lines\n${lastLine}`);
      fs.writeFileSync(profileOf(shell), before);

      const printed = addHook(shell);

      expect(saysAdded(shell, printed), printed).toBe(true);
      expect(fs.readFileSync(profileOf(shell), 'utf-8').split('\n')[1]).toBe(lastLine);
      expectAdded(shell, before, printed);
    });

    it('a profile with mode 0600 keeps that mode', () => {
      fs.writeFileSync(profileOf(shell), ownLines);
      fs.chmodSync(profileOf(shell), 0o600);

      const printed = addHook(shell);

      expect(saysAdded(shell, printed), printed).toBe(true);
      expect(modeOf(profileOf(shell))).toBe('600');
      expectAdded(shell, ownLines, printed);
    });

    const asRoot = process.getuid?.() === 0;
    it.skipIf(asRoot)(`a read-only profile is reported as it is: added and working, or not added and left as it was${asRoot ? ' (skipped: root writes a read-only file)' : ''}`, () => {
      fs.writeFileSync(profileOf(shell), ownLines);
      fs.chmodSync(profileOf(shell), 0o444);

      const printed = addHook(shell);

      if (saysAdded(shell, printed)) {
        expectAdded(shell, ownLines, printed);
      } else {
        expect(fs.readFileSync(profileOf(shell)).equals(ownLines), `the profile is as it was\n${printed}`).toBe(true);
      }
    });
  });
}
