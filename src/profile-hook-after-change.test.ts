// The profile hook after a stored secret changed, read by a real bash and a
// real zsh. A person who replaces or removes a key expects the next terminal to
// follow: a hook that kept an older value would hand a withdrawn key to every
// new shell.
//
// src/profile-hook-real-shell.test.ts holds the hook for secrets that stay as
// they were stored, and this file writes the hook and starts the shells the way
// it does: a temporary home with the encrypted file store and the OS keychain
// off, a shell that reads no other profile, and an environment built from
// nothing. The secrets are stored, replaced and removed here by the built CLI,
// with the commands a person runs. The hook is written once, after the first
// value, and no later step touches the profile.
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

/** The name that is replaced and then removed, and one that stays as it is. */
const CHANGED = 'HOOK_CHANGED';
const KEPT = 'HOOK_KEPT';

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

/** Writes the hook into the profile of its HOME, and prints what it did. */
const WRITE_HOOK = `
  const { installShellHook } = require(process.argv[1] + '/env.js');
  const change = installShellHook({ platform: process.argv[2] });
  console.log(change === null ? 'unchanged' : change.action + ' ' + change.profilePath);
`;
/**
 * Reads the profile, then writes to files what the shell holds, so that what
 * the shell itself printed is the hook's alone: whether CHANGED is set in the
 * shell, exported or not, and the whole environment a command of it receives.
 * The exit code is the one the shell had after the profile.
 */
const START = [
  '. "$PROFILE"; code=$?',
  `printf %s "\${${CHANGED}+set}" > "$IS_SET"`,
  '"$NODE" -e "process.stdout.write(JSON.stringify(process.env))" > "$SEEN"',
  'exit $code',
].join('; ');

// Made when the test runs. None is a credential.
const word = (): string => ['plain', 'word', crypto.randomBytes(8).toString('hex')].join('-');

interface Started {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  /** Whether the shell has CHANGED set at all. */
  isSet: boolean;
  /** Every variable a command of the shell receives. */
  environment: Record<string, string>;
}

let dir: string;
let home: string;

beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sl-hook-change-')));
  home = path.join(dir, 'home');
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

/** Runs node over the build, and returns what it printed. A failure's message holds no output. */
function node(args: string[], what: string, input = ''): string {
  const ran = spawnSync(process.execPath, args, {
    cwd: home,
    env: childEnv(),
    input,
    encoding: 'utf-8',
    timeout: CHILD_TIMEOUT_MS,
  });
  expect(ran.status, `${what} did not exit 0`).toBe(0);
  return ran.stdout.trim();
}

/** `secret set`, with the value on stdin. */
const store = (name: string, value: string): void => {
  node([path.join(DIST, 'cli.js'), 'secret', 'set', name], `secret set ${name}`, value);
};
const remove = (name: string): void => {
  node([path.join(DIST, 'cli.js'), 'secret', 'rm', name], `secret rm ${name}`);
};

/** Starts the shell over its profile, and reads back what it holds. */
function start(shell: Shell): Started {
  const seen = path.join(dir, 'seen.json');
  const isSet = path.join(dir, 'is-set');
  for (const file of [seen, isSet]) fs.rmSync(file, { force: true });
  const ran = spawnSync(programOf(shell)!, [...shell.flags, '-c', START], {
    cwd: home,
    env: childEnv({ PROFILE: path.join(home, shell.profile), NODE: process.execPath, SEEN: seen, IS_SET: isSet }),
    input: '',
    encoding: 'utf-8',
    timeout: CHILD_TIMEOUT_MS,
  });
  return {
    code: ran.status,
    signal: ran.signal,
    stdout: ran.stdout,
    stderr: ran.stderr,
    // A shell that stopped in the profile wrote neither file, and fails here.
    isSet: fs.readFileSync(isSet, 'utf-8') === 'set',
    environment: JSON.parse(fs.readFileSync(seen, 'utf-8')),
  };
}

for (const shell of SHELLS) {
  // As in src/profile-hook-real-shell.test.ts: no hook is offered on Windows,
  // zsh is not on every machine, and bash is taken to be.
  const reason = process.platform === 'win32'
    ? ' (skipped: the hook is not supported on Windows)'
    : shell.name === 'zsh' && programOf(shell) === null ? ' (skipped: zsh is not on this machine)' : '';

  describe.skipIf(reason !== '')(`the profile hook after a change, in a real ${shell.name}${reason}`, { timeout: CASE_TIMEOUT_MS }, () => {
    it('a new shell has the value stored last, and has no name that was removed', () => {
      // The word alone is looked for in an environment, so that a value that
      // arrived altered or within another is found too.
      const words = { first: word(), second: word(), kept: word() };
      const first = `it's "${words.first}" # $HOME`;
      const second = `it's "${words.second}" # $HOME`;

      /** What a shell printed, with every word taken out: for a failure's message. */
      const report = (step: string, started: Started): string =>
        Object.values(words).reduce(
          (text, value) => text.split(value).join('<value>'),
          `${step}: exit ${started.code ?? started.signal}\nstdout: ${started.stdout}\nstderr: ${started.stderr}`,
        );
      /** The names of the variables that hold `value`. Names only, so that a failure prints no value. */
      const holding = (value: string, started: Started): string[] =>
        Object.keys(started.environment).filter((name) => started.environment[name].includes(value));
      /** Starts a new shell, which exits 0, prints nothing and has the secret that never changed. */
      const startSilently = (step: string): Started => {
        const started = start(shell);
        expect(started.code, report(step, started)).toBe(0);
        expect(started.stdout === '', report(step, started)).toBe(true);
        expect(started.stderr === '', report(step, started)).toBe(true);
        // The hook did run: a name missing from a shell it gave nothing would hold nothing.
        expect(started.environment[KEPT] === words.kept, report(step, started)).toBe(true);
        return started;
      };

      store(KEPT, words.kept);
      store(CHANGED, first);
      expect(node(['-e', WRITE_HOOK, DIST, shell.platform], 'writing the hook'))
        .toBe(`installed ${path.join(home, shell.profile)}`);
      const stored = startSilently('stored');
      expect(stored.environment[CHANGED] === first, report('stored', stored)).toBe(true);

      store(CHANGED, second);
      const replaced = startSilently('replaced');
      expect(replaced.environment[CHANGED] === second, report('replaced', replaced)).toBe(true);
      expect(holding(words.first, replaced)).toEqual([]);

      remove(CHANGED);
      const removed = startSilently('removed');
      expect(removed.isSet, report('removed', removed)).toBe(false);
      expect(Object.keys(removed.environment)).not.toContain(CHANGED);
      expect([...holding(words.first, removed), ...holding(words.second, removed)]).toEqual([]);
    });
  });
}
