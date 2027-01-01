// The profile hook, read by a real bash and a real zsh. The hook is the line
// `secret set` offers to add to ~/.zshenv or ~/.bashrc, and it runs in every
// new terminal and in the shells that scp, rsync and ssh commands start. So a
// stored value must arrive as it was stored and never be run, and a shell must
// start, and print nothing, when the tool is gone or the store refuses.
//
// Held elsewhere, and not repeated here:
// - src/env.test.ts: the text of the export lines and of the hook line, and
//   stored names that are not shell variable names. No shell reads them there.
// - src/shell-hook.test.ts ("installShellHook (#333)"): a bash whose PATH has
//   neither `secretless-ai` nor `node` receives a plain value, from a stand-in
//   for the CLI; the hook line of older versions, which finds the tool on
//   PATH, exports nothing when it is not there, and is replaced.
// - src/run-only-inherited-env.test.ts: what `run --only` gives its command in
//   a bash that read the hook.
//
// The build writes the secrets and the hook, each time into a new temporary
// home with the encrypted file store and the OS keychain off. The hook's text
// is never written here. Each shell reads no other profile (bash `--noprofile
// --norc`, zsh `-f`) and an environment built from nothing, so neither a
// setting nor an agent marker of this machine reaches the hook.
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
const CASE_TIMEOUT_MS = 240_000;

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

/** Stores the secrets it reads on stdin, through the build's own store. */
const STORE_SECRETS = `
  const { SecretStore } = require(process.argv[1] + '/secret-store.js');
  const secrets = JSON.parse(require('fs').readFileSync(0, 'utf-8'));
  (async () => {
    const store = new SecretStore();
    for (const [name, value] of Object.entries(secrets)) await store.setSecret(name, value);
  })().catch(() => { process.exitCode = 1; });
`;
/** Writes the hook into the profile of its HOME, and prints what it did. */
const WRITE_HOOK = `
  const { installShellHook } = require(process.argv[1] + '/env.js');
  const change = installShellHook({ platform: process.argv[2] });
  console.log(change === null ? 'unchanged' : change.action + ' ' + change.profilePath);
`;
/** Prints the named variables it was given in its environment, as JSON. */
const PRINT_VARIABLES = `
  const seen = {};
  for (const name of process.argv.slice(1)) if (name in process.env) seen[name] = process.env[name];
  process.stdout.write(JSON.stringify(seen));
`;
/**
 * Reads the profile, then has a child print the named variables to a file, so
 * that what the shell itself printed is the hook's alone. The exit code is the
 * one the shell had after the profile.
 */
const START = '. "$PROFILE"; code=$?; "$NODE" -e "$PRINT_VARIABLES" "$@" > "$SEEN"; exit $code';

// Made when the test runs. None is a credential.
const word = (): string => ['plain', 'word', crypto.randomBytes(8).toString('hex')].join('-');

interface Started {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  /** The stored names the shell exported, with their values. */
  exported: Record<string, string>;
}

/** What a shell printed, with every stored value taken out: for a failure's message. */
function report(started: Started, secrets: Record<string, string>): string {
  const text = `exit ${started.code ?? started.signal}\nstdout: ${started.stdout}\nstderr: ${started.stderr}`;
  return Object.values(secrets).reduce((kept, value) => kept.split(value).join('<value>'), text);
}

/** The names whose exported bytes are not the stored ones. Names only, so that a failure prints no value. */
const notAsStored = (secrets: Record<string, string>, exported: Record<string, string>): string[] =>
  Object.keys(secrets).filter((name) =>
    !(name in exported) || !Buffer.from(exported[name]).equals(Buffer.from(secrets[name])));

let dir: string;
let home: string;
let project: string;

beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sl-real-shell-')));
  home = path.join(dir, 'home');
  project = path.join(dir, 'project');
  // `backend set local`: the encrypted file store.
  fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), '{"backend":"local"}\n');
  // What an unquoted `*` would become.
  fs.mkdirSync(project);
  for (const name of ['one', 'two']) fs.writeFileSync(path.join(project, name), '');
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

/** Runs one of the scripts above over the build in `dist`. Returns what it printed. */
function build(script: string, args: string[], options: { dist?: string; input?: string; pathEnv?: string } = {}): string {
  const ran = spawnSync(process.execPath, ['-e', script, options.dist ?? DIST, ...args], {
    cwd: project,
    env: childEnv({ PATH: options.pathEnv ?? SYSTEM_PATH }),
    input: options.input ?? '',
    encoding: 'utf-8',
    timeout: CHILD_TIMEOUT_MS,
  });
  expect(ran.status, 'the build could not store the secrets or write the hook').toBe(0);
  return ran.stdout.trim();
}

const storeSecrets = (secrets: Record<string, string>): void => {
  build(STORE_SECRETS, [], { input: JSON.stringify(secrets) });
};

const profileOf = (shell: Shell): string => path.join(home, shell.profile);
const readProfile = (shell: Shell): string => fs.readFileSync(profileOf(shell), 'utf-8');

/** Has the build write the hook into the shell's profile. Returns `installed`, or `unchanged`. */
function writeHook(shell: Shell, options: { dist?: string; pathEnv?: string } = {}): string {
  const [action, file] = build(WRITE_HOOK, [shell.platform], options).split(' ');
  if (file !== undefined) expect(file).toBe(profileOf(shell));
  return action;
}

/** Starts the shell over `profile`, and reads back the named variables. */
function start(shell: Shell, names: string[], profile = profileOf(shell)): Started {
  const seen = path.join(dir, 'seen.json');
  fs.rmSync(seen, { force: true });
  const ran = spawnSync(programOf(shell)!, [...shell.flags, '-c', START, shell.name, ...names], {
    cwd: project,
    env: childEnv({ PROFILE: profile, NODE: process.execPath, PRINT_VARIABLES, SEEN: seen }),
    input: '',
    encoding: 'utf-8',
    timeout: CHILD_TIMEOUT_MS,
  });
  return {
    code: ran.status,
    signal: ran.signal,
    stdout: ran.stdout,
    stderr: ran.stderr,
    // A shell that stopped in the profile started no child, and fails here.
    exported: JSON.parse(fs.readFileSync(seen, 'utf-8')),
  };
}

const plainSecrets = (): Record<string, string> => ({ HOOK_FIRST: word(), HOOK_SECOND: `it's "${word()}" # \\ $(echo ${word()})` });

/** The shell started as it does for a person whose tool and store are in order. */
function expectWorking(shell: Shell, secrets: Record<string, string>): void {
  const started = start(shell, Object.keys(secrets));
  expect(started.code, report(started, secrets)).toBe(0);
  expect(notAsStored(secrets, started.exported), report(started, secrets)).toEqual([]);
}

for (const shell of SHELLS) {
  // Windows: docs/install.md offers no hook for its shells. zsh is not on
  // every machine; bash is taken to be, so its absence elsewhere is a failure.
  const reason = process.platform === 'win32'
    ? ' (skipped: the hook is not supported on Windows)'
    : shell.name === 'zsh' && programOf(shell) === null ? ' (skipped: zsh is not on this machine)' : '';

  describe.skipIf(reason !== '')(`the profile hook in a real ${shell.name}${reason}`, { timeout: CASE_TIMEOUT_MS }, () => {
    it('exports each value with the bytes it was stored with, and runs nothing a value holds', () => {
      const marker = (name: string): string => path.join(dir, `marker-${name}`);
      /** Values a shell that evaluated them would run, each creating its own marker file. */
      const runnable: Record<string, string> = {
        HOOK_SEMICOLON: `${word()}; : > ${marker('semicolon')}`,
        HOOK_SUBSTITUTION: `${word()}$(: > ${marker('substitution')})`,
        HOOK_BACKTICKS: `${word()}\`: > ${marker('backticks')}\``,
      };
      const secrets: Record<string, string> = {
        ...runnable,
        // Ends the quotes the export line puts around it, if its own are not escaped.
        HOOK_CLOSES_QUOTES: `${word()}'; : > ${marker('closed')}; : '$(: > ${marker('closed-substitution')})'`,
        HOOK_SINGLE_QUOTE: `it's ${word()}''`,
        HOOK_DOUBLE_QUOTE: `"${word()}" and "$HOME"`,
        HOOK_BACKSLASH: `\\${word()}\\n\\\\'\\`,
        HOOK_SPACES: `  two  ${word()}  `,
        HOOK_HASH: `#${word()} # not a comment`,
        HOOK_STAR: '*',
        HOOK_STAR_IN_TEXT: `${word()} * o*`,
        HOOK_NEWLINE: `${word()}\n# ${word()}\n\n  ${word()}\n`,
      };
      const markers = (): string[] => fs.readdirSync(dir).filter((name) => name.startsWith('marker-')).sort();
      storeSecrets(secrets);
      expect(writeHook(shell)).toBe('installed');

      const started = start(shell, Object.keys(secrets));

      expect(started.code, report(started, secrets)).toBe(0);
      expect(notAsStored(secrets, started.exported), report(started, secrets)).toEqual([]);
      expect(markers()).toEqual([]);

      // CONTROL: this shell does create the marker files when it evaluates the
      // values, so their absence above means that it did not.
      const evaluates = path.join(dir, 'evaluates');
      fs.writeFileSync(evaluates, Object.values(runnable).map((value) => `: ${value}\n`).join(''));
      start(shell, [], evaluates);
      expect(markers()).toEqual(['marker-backticks', 'marker-semicolon', 'marker-substitution']);
    });

    it('prints nothing and exits 0 when the secrets are stored and the store can be read', () => {
      const secrets = plainSecrets();
      storeSecrets(secrets);
      expect(writeHook(shell)).toBe('installed');

      const started = start(shell, Object.keys(secrets));

      expect(started.code, report(started, secrets)).toBe(0);
      expect(started.stdout === '', report(started, secrets)).toBe(true);
      expect(started.stderr === '', report(started, secrets)).toBe(true);
      // The hook did run: silence over nothing exported would hold nothing.
      expect(notAsStored(secrets, started.exported)).toEqual([]);
    });

    // The hook holds two paths, a node and the CLI script, and an uninstall or
    // an upgrade can take either away.
    it.each(['the CLI script', 'the node'])('starts, exits 0 and prints nothing when %s the hook runs was removed', (gone) => {
      const installed = path.join(dir, 'installed');
      const copy = path.join(installed, 'dist');
      fs.cpSync(DIST, copy, { recursive: true });
      fs.copyFileSync(path.join(ROOT, 'package.json'), path.join(installed, 'package.json'));
      fs.symlinkSync(path.join(ROOT, 'node_modules'), path.join(installed, 'node_modules'), 'dir');
      const bin = path.join(dir, 'bin');
      fs.mkdirSync(bin);
      fs.symlinkSync(process.execPath, path.join(bin, 'node'));
      const removed = gone === 'the node' ? path.join(bin, 'node') : path.join(copy, 'cli.js');

      const secrets = plainSecrets();
      storeSecrets(secrets);
      expect(writeHook(shell, { dist: copy, pathEnv: bin })).toBe('installed');
      expect(readProfile(shell)).toContain(removed);
      expectWorking(shell, secrets);

      fs.rmSync(removed);
      const started = start(shell, Object.keys(secrets));

      expect(started.code, report(started, secrets)).toBe(0);
      expect(started.stdout === '', report(started, secrets)).toBe(true);
      // Nor an error in each new terminal.
      expect(started.stderr === '', report(started, secrets)).toBe(true);
      expect(Object.keys(started.exported)).toEqual([]);
    });

    it('starts, exits 0, exports nothing and prints no value when the store refuses', () => {
      const secrets = plainSecrets();
      storeSecrets(secrets);
      expect(writeHook(shell)).toBe('installed');
      expectWorking(shell, secrets);

      // As in src/store-refusal-writes.test.ts: the file is authenticated
      // (AES-256-GCM), so with its last byte changed every read is refused.
      const file = path.join(home, '.secretless-ai', 'store', 'secrets.enc');
      const bytes = fs.readFileSync(file);
      bytes[bytes.length - 1] ^= 0xff;
      fs.writeFileSync(file, bytes);
      const started = start(shell, Object.keys(secrets));

      expect(started.code, report(started, secrets)).toBe(0);
      expect(started.stdout === '', report(started, secrets)).toBe(true);
      expect(Object.keys(started.exported)).toEqual([]);
      expect(Object.values(secrets).some((value) => started.stderr.includes(value))).toBe(false);
    });

    it("keeps the person's own lines byte for byte, and written twice is there once", () => {
      const secrets = plainSecrets();
      storeSecrets(secrets);
      // What the build adds to a profile, read from one that was empty.
      expect(writeHook(shell)).toBe('installed');
      const hook = readProfile(shell);
      expect(hook.trim()).not.toBe('');

      // UTF-8 text with a tab, trailing spaces, a letter outside ASCII, a
      // carriage return, and no line feed at the end. NOT HELD: a profile in
      // another encoding. `planShellHook` in src/env.ts reads the profile as
      // UTF-8, so a byte that is not UTF-8 is written back as U+FFFD.
      const own = Buffer.from("# my own lines\n\nexport HOOK_OWN='kept  as is'\t \n: 'caf\u00e9' \r\n\n\nalias ll='ls -l'");
      fs.writeFileSync(profileOf(shell), own);
      expect(writeHook(shell)).toBe('installed');
      const once = fs.readFileSync(profileOf(shell));
      expect(writeHook(shell)).toBe('unchanged');
      const twice = fs.readFileSync(profileOf(shell));

      expect(twice.subarray(0, own.length).equals(own)).toBe(true);
      expect(twice.equals(once)).toBe(true);
      expect(twice.toString('utf-8').split(hook.trim())).toHaveLength(2);
      for (const line of hook.trim().split('\n')) {
        expect(twice.toString('utf-8').split('\n').filter((l) => l === line), line).toHaveLength(1);
      }

      // Both the person's lines and the hook still work in the shell.
      const started = start(shell, ['HOOK_OWN', ...Object.keys(secrets)]);
      expect(started.code, report(started, secrets)).toBe(0);
      expect(started.exported.HOOK_OWN).toBe('kept  as is');
      expect(notAsStored(secrets, started.exported), report(started, secrets)).toEqual([]);
    });
  });
}
