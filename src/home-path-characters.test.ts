// The secret store, `run` and the profile hook in a home directory whose path
// holds a space, an apostrophe or a non-ASCII letter. The encrypted file store
// and the settings are kept below that path, and every new shell reads a
// profile there. A quoting fault loses a secret without a word, or breaks each
// new terminal.
//
// The hook line names a node and the CLI script. Both are below the home here,
// as nvm and an npm prefix of the person's own put them, so that the line holds
// the character too: the CLI is a copy of the build, with a link to this node.
//
// Held elsewhere, and not repeated here:
// - src/project-path-characters.test.ts and src/project-path-git-hook.test.ts:
//   the same characters in the path of the project.
// - src/profile-hook-real-shell.test.ts: values a shell could run, in a home
//   with a plain name. The homes and the shells are made here as it makes them,
//   and the hook is added as src/profile-hook-existing-profiles.test.ts adds it.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { findOnPath } from './env';

const ROOT = path.resolve(__dirname, '..');
const SYSTEM_PATH = '/usr/bin:/bin';
const CHILD_TIMEOUT_MS = 60_000;
const CASE_TIMEOUT_MS = 240_000;

/** One folder name per character, so the case that fails names it. */
const HOMES: ReadonlyArray<readonly [holds: string, name: string]> = [
  ['a space', 'Sam Smith'],
  ['an apostrophe', "Sam's-home"],
  ['a non-ASCII letter', 'Ren\u00e9'],
];

/** Stored with the value on stdin, and stored by the command that adds the hook. */
const PIPED = 'HOME_PIPED';
const WITH_HOOK = 'HOME_WITH_HOOK';

/** A stack-trace line. */
const STACK_LINE = /^[ \t]+at /m;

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
/**
 * Reads the profile by the path HOME gives, then has a child print the named
 * variables to a file, so that what the shell itself printed is the hook's
 * alone. The exit code is the one the shell had after the profile.
 */
const START = '. "$HOME/$PROFILE"; code=$?; "$NODE" -e "$PRINT_VARIABLES" "$@" > "$SEEN"; exit $code';

interface Ran {
  code: number | null;
  stdout: string;
  stderr: string;
  /** Both streams and the exit code, with every stored value taken out: for a failure's message. */
  report: string;
}

let dir: string;
let home: string;
let bin: string;
let dist: string;
/** The stored values: made when the test runs, and not credentials. */
let values: Record<string, string>;

const word = (): string => ['plain', 'word', crypto.randomBytes(8).toString('hex')].join('-');

/** Builds the home, installs the CLI below it, and sets the encrypted file store as its backend. */
function makeHome(name: string): void {
  home = path.join(dir, name);
  bin = path.join(home, '.node', 'bin');
  fs.mkdirSync(bin, { recursive: true });
  fs.symlinkSync(process.execPath, path.join(bin, 'node'));
  const installed = path.join(home, '.node', 'lib', 'secretless-ai');
  dist = path.join(installed, 'dist');
  fs.cpSync(path.join(ROOT, 'dist'), dist, { recursive: true });
  fs.copyFileSync(path.join(ROOT, 'package.json'), path.join(installed, 'package.json'));
  fs.symlinkSync(path.join(ROOT, 'node_modules'), path.join(installed, 'node_modules'), 'dir');

  const set = cli(['backend', 'set', 'local']);
  expect(set.code, set.report).toBe(0);
  const config = JSON.parse(fs.readFileSync(path.join(home, '.secretless-ai', 'config.json'), 'utf-8'));
  expect(config.backend, 'the settings are kept below this home').toBe('local');
}

/** Built from nothing: no setting, credential or agent variable of the machine reaches a child. */
const childEnv = (extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => ({
  HOME: home,
  PATH: SYSTEM_PATH,
  TMPDIR: dir,
  SECRETLESS_OS_KEYCHAIN: 'off',
  OPENA2A_TELEMETRY: 'off',
  ...extra,
});

/** Runs a program in the home. Whatever it did, it printed no stack trace. */
function run(program: string, args: string[], env: NodeJS.ProcessEnv, input: string, step: string): Ran {
  const ran = spawnSync(program, args, { cwd: home, env, input, encoding: 'utf-8', timeout: CHILD_TIMEOUT_MS });
  const report = Object.values(values).reduce(
    (text, value) => text.split(value).join('<value>'),
    `${step}: exit ${ran.status ?? ran.signal ?? ran.error}\nstdout: ${ran.stdout}\nstderr: ${ran.stderr}`,
  );
  expect(STACK_LINE.test(`${ran.stdout}\n${ran.stderr}`), `a stack trace was printed\n${report}`).toBe(false);
  return { code: ran.status, stdout: ran.stdout, stderr: ran.stderr, report };
}

/** PATH finds the node below the home first, as it does where a person installed it there. */
const cliEnv = (): NodeJS.ProcessEnv => childEnv({ PATH: `${bin}${path.delimiter}${SYSTEM_PATH}` });
const cli = (args: string[], input = ''): Ran =>
  run(path.join(bin, 'node'), [path.join(dist, 'cli.js'), ...args], cliEnv(), input, args.slice(0, 2).join(' '));

/** `secret set NAME` with the value on stdin, which reports the secret stored. */
function storePiped(): void {
  const set = cli(['secret', 'set', PIPED], values[PIPED]);
  expect(set.code, set.report).toBe(0);
  expect(set.stdout + set.stderr, set.report).toContain(`Stored: ${PIPED}`);
}

/** Stores a second secret as on a terminal, and answers yes to the hook. */
function addHook(shell: Shell): void {
  const args = ['secret', 'set', `${WITH_HOOK}=${values[WITH_HOOK]}`];
  const set = run(path.join(bin, 'node'), ['-e', CLI_ON_A_TERMINAL, dist, shell.platform, ...args], cliEnv(), 'y\n', 'adding the hook');
  expect(set.code, set.report).toBe(0);
  expect(set.stdout + set.stderr, set.report).toContain(`Stored: ${WITH_HOOK}`);
  expect(set.stdout + set.stderr, set.report).toContain(`Shell hook installed in ~/${shell.profile}`);
}

beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sl-home-path-')));
  values = { [PIPED]: `it's "${word()}" # \\ $HOME`, [WITH_HOOK]: word() };
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const onWindows = process.platform === 'win32';

describe.skipIf(onWindows)('in a home directory whose path holds', { timeout: CASE_TIMEOUT_MS }, () => {
  it.each(HOMES)('%s (%s): a secret set is listed, and `run --only` hands it over as it was stored', (_holds, name) => {
    makeHome(name);

    storePiped();

    expect(fs.existsSync(path.join(home, '.secretless-ai', 'store', 'secrets.enc')), 'the store is below this home').toBe(true);
    expect(fs.readdirSync(dir), 'nothing was written beside the home').toEqual([name]);

    const list = cli(['secret', 'list']);
    expect(list.code, list.report).toBe(0);
    expect(list.stdout, list.report).toContain(PIPED);

    const ran = cli(['run', '--only', PIPED, '--', 'node', '-e', PRINT_VARIABLES, PIPED]);
    expect(ran.code, ran.report).toBe(0);
    // Compared to a boolean, so that a failure prints no value.
    expect(JSON.parse(ran.stdout)[PIPED] === values[PIPED], `the command has the stored value\n${ran.report}`).toBe(true);
  });

  for (const shell of SHELLS) {
    // As in src/profile-hook-real-shell.test.ts: zsh is not on every machine,
    // and bash is taken to be, so its absence is a failure.
    const reason = shell.name === 'zsh' && programOf(shell) === null ? ' (skipped: zsh is not on this machine)' : '';

    it.skipIf(reason !== '').each(HOMES)(`%s (%s): a new ${shell.name} that reads the profile hook has the stored values and prints nothing${reason}`, (_holds, name) => {
      makeHome(name);
      storePiped();
      addHook(shell);
      // The line names both files below this home, so the shell reads the
      // character. Only the part after the name is looked for: how the name is
      // quoted is the hook's own, and the shell below judges it.
      const profile = fs.readFileSync(path.join(home, shell.profile), 'utf-8');
      for (const file of [path.join(bin, 'node'), path.join(dist, 'cli.js')]) expect(profile).toContain(path.relative(home, file));

      const seen = path.join(dir, 'seen.json');
      const started = run(
        programOf(shell)!,
        [...shell.flags, '-c', START, shell.name, PIPED, WITH_HOOK],
        childEnv({ PROFILE: shell.profile, NODE: process.execPath, PRINT_VARIABLES, SEEN: seen }),
        '',
        `a new ${shell.name}`,
      );

      expect(started.code, started.report).toBe(0);
      expect(started.stdout === '', started.report).toBe(true);
      expect(started.stderr === '', started.report).toBe(true);
      // A shell that stopped in the profile started no child, and fails here.
      const exported: Record<string, string> = JSON.parse(fs.readFileSync(seen, 'utf-8'));
      // Names only, so that a failure prints no value.
      expect(Object.keys(values).filter((key) => exported[key] !== values[key]), started.report).toEqual([]);
    });
  }
});
