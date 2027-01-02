/**
 * docs/use-cases/switch-storage-backend.md against the built CLI: what
 * `backend set` changes and what stays behind.
 *
 * A reader who switched backend and no longer sees a secret in `secret list`
 * goes by that page. Each case below takes one statement of the page, finds
 * it in the page, and asserts it on `dist/cli.js` in a temporary home and a
 * temporary project. A sentence here is the page's own, with runs of white
 * space read as one space, and an output block is read from the page's own
 * fence: change the two together.
 *
 * Two backends are used, and neither needs a credential:
 *
 * - `local`, the encrypted file under the temporary home;
 * - `keychain`, over the stand-in for `/usr/bin/security` the other tests
 *   use (child-recorder.test-support.ts). A file loaded before the CLI sends
 *   every start of `/usr/bin/security` to it and names the platform as a Mac,
 *   as keychain-remote-sign-in.test.ts does, so the same route runs on any
 *   machine and no real Keychain is asked.
 *
 * The page was run with `SECRETLESS_OS_KEYCHAIN=off`, where `backend set
 * keychain` is refused. `off` below is that run: the stand-in is loaded there
 * too, and a case says when it must not have been started. `on` is a
 * keychain that answers, for what the page says of a switch that passes.
 *
 * Every case starts from the state after the page's step 1: `local`
 * selected and one secret stored, both by the built CLI, in a home of its
 * own. The stored values are joined from fragments when the test runs.
 *
 * Left out, because they need an account or an outside program: what the page
 * says of a passed check for `1password`, `vault` and `gcp-sm`, of the `op`
 * program, and of a copy into or out of those three. The section on
 * protected MCP servers is held by docs-switch-backend-mcp.test.ts.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { makeSecurityRecorder, type Recorder } from './backends/child-recorder.test-support';

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/use-cases/switch-storage-backend.md';
const CLI = path.join(REPO_ROOT, 'dist', 'cli.js');

/** The name the page stores, and the description it gives it. */
const NAME = 'DEMO_SWITCH_NAME';
const DESCRIPTION = 'Demo entry for the switch page';
/** A second name, for the statements that need two. */
const SECOND = 'DEMO_SECOND_NAME';

// Joined when the test runs, so no file holds a value as one literal. The
// first is as long as the page's `placeholder`: the page prints that length.
const VALUE = ['plc', crypto.randomBytes(4).toString('hex')].join('');
const OTHER_VALUE = ['oth', crypto.randomBytes(5).toString('hex')].join('');
const SECOND_VALUE = ['snd', crypto.randomBytes(6).toString('hex')].join('');

const SET_LOCAL = 'npx secretless-ai backend set local';
const SECRET_LIST = 'npx secretless-ai secret list';
const SCOPE_LOCAL = '  Scope: global (local backend) — shared across all projects on this machine';
const SCOPE_KEYCHAIN = '  Scope: global (keychain-macos backend) — shared across all projects on this machine';
const FIVE_NAMES = ['local', 'keychain', '1password', 'vault', 'gcp-sm'];

/** Variables that would change which store a command reaches, or what it says of this sign-in. */
const NOT_INHERITED = [
  'VAULT_ADDR', 'VAULT_TOKEN', 'VAULT_NAMESPACE', 'GOOGLE_APPLICATION_CREDENTIALS',
  'SSH_CONNECTION', 'SSH_TTY', 'SSH_CLIENT',
];

type Keychain = 'off' | 'on';
interface Ran {
  /** The exit code. */
  exit: number | null;
  /** Both streams, in the order they were written, as a terminal shows them. */
  out: string;
}

const raw = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
const oneSpaced = raw.replace(/\s+/g, ' ');

/** The page holds `sentence`. Every case asks this of the sentence it is named for. */
function says(sentence: string): void {
  expect(oneSpaced, `${PAGE} no longer says: ${sentence}`).toContain(sentence.replace(/\s+/g, ' '));
}

/** Output as the page writes it: no white space at a line's end, no blank line around it, a time as `<time>`. */
function tidy(text: string): string {
  return text
    .split('\n').map((line) => line.trimEnd()).join('\n')
    .replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, '<time>')
    .replace(/^\n+|\n+$/g, '');
}

/** What the page shows under `$ command` in its fence, the `nth` time the command is shown. */
function shown(command: string, nth = 0): string {
  const lines = raw.split('\n');
  let seen = 0;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i] !== `$ ${command}`) continue;
    if (seen++ !== nth) continue;
    return tidy(lines.slice(i + 1, lines.indexOf('```', i)).join('\n'));
  }
  throw new Error(`${PAGE} shows no output ${nth + 1} for: ${command}`);
}

/** The cells of the row of the copy table whose first cell is `label`: `migrate`, then `secret sync`. */
function copyRow(label: string): string[] {
  for (const line of raw.split('\n')) {
    const cells = line.trim().split('|').map((cell) => cell.trim());
    if (cells.length === 5 && cells[1] === label) return [cells[2], cells[3]];
  }
  return [];
}

const sha = (text: string) => crypto.createHash('sha256').update(text).digest('hex');

describe.skipIf(process.platform === 'win32')(`${PAGE} against the built CLI`, () => {
  let standIn: Recorder;
  let preload: string;
  let base: string;
  let home: string;
  let project: string;
  let serial = 0;

  function environment(keychain: Keychain): NodeJS.ProcessEnv {
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      OPENA2A_TELEMETRY: 'off',
      SECRETLESS_OS_KEYCHAIN: 'off',
    };
    for (const name of NOT_INHERITED) delete env[name];
    // The switch refuses `/usr/bin/security` by name before it is started.
    // Without the file loaded first, node ends before the command starts.
    if (keychain === 'on') delete env.SECRETLESS_OS_KEYCHAIN;
    return env;
  }

  function cliIn(keychain: Keychain, extra: Record<string, string>, args: string[], input = ''): Ran {
    const log = path.join(base, `out-${serial++}.txt`);
    const fd = fs.openSync(log, 'w');
    try {
      const res = spawnSync(process.execPath, [`--require=${preload}`, CLI, ...args], {
        cwd: project,
        env: { ...environment(keychain), ...extra },
        input,
        stdio: ['pipe', fd, fd],
        timeout: 50_000,
      });
      return { exit: res.status, out: fs.readFileSync(log, 'utf-8') };
    } finally {
      fs.closeSync(fd);
      fs.rmSync(log, { force: true });
    }
  }

  /** The built CLI as the page ran it: the OS keychain switched off. */
  const off = (...args: string[]) => cliIn('off', {}, args);
  /** The built CLI with a keychain that answers: the stand-in. */
  const on = (...args: string[]) => cliIn('on', {}, args);
  /** `echo value | secretless-ai secret set name ...`, as the page stores one. */
  const store = (keychain: Keychain, name: string, value: string, ...more: string[]) =>
    cliIn(keychain, {}, ['secret', 'set', name, ...more], `${value}\n`);

  /**
   * A new home and project for the case: empty, or after the page's step 1,
   * which the built CLI runs there. The key of the encrypted file is derived
   * from the home directory, so a home copied from another is not readable.
   */
  function freshHome(from: 'step 1' | 'empty'): void {
    if (home) fs.rmSync(path.dirname(home), { recursive: true, force: true });
    const root = fs.mkdtempSync(path.join(base, 'case-'));
    home = path.join(root, 'home');
    project = path.join(root, 'project');
    fs.mkdirSync(home);
    fs.mkdirSync(project);
    if (from === 'step 1') {
      expect(off('backend', 'set', 'local').exit).toBe(0);
      expect(store('off', NAME, VALUE, '--description', DESCRIPTION).exit).toBe(0);
    }
    // An empty keychain: the stand-in keeps what it holds beside its program.
    fs.rmSync(path.join(standIn.dir, 'state.json'), { force: true });
    fs.rmSync(path.join(standIn.dir, 'calls.jsonl'), { force: true });
  }

  const configFile = () => path.join(home, '.secretless-ai', 'config.json');
  const configText = () => fs.readFileSync(configFile(), 'utf-8');
  /** The setting `backend set` writes. */
  const configured = () => (JSON.parse(configText()) as { backend?: string }).backend;

  /** What the page's run did with the keychain off: `"backend"` changed by hand in the config file. */
  function selectByHand(backend: string): void {
    const before = configText();
    const after = before.replace('"backend": "local"', `"backend": "${backend}"`);
    expect(after).not.toBe(before);
    fs.writeFileSync(configFile(), after);
  }

  /** Every file of the encrypted file store, by name, as a digest of its bytes. */
  function localStore(): Record<string, string> {
    const dir = path.join(home, '.secretless-ai', 'store');
    const files: Record<string, string> = {};
    // The keychain backend keeps its list of names in the same folder.
    for (const name of fs.readdirSync(dir).sort()) {
      if (name === 'keychain-index.json') continue;
      files[name] = crypto.createHash('sha256').update(fs.readFileSync(path.join(dir, name))).digest('hex');
    }
    return files;
  }

  /** The accounts the stand-in keychain holds. */
  function keychainHolds(): string[] {
    const file = path.join(standIn.dir, 'state.json');
    if (!fs.existsSync(file)) return [];
    return Object.keys(JSON.parse(fs.readFileSync(file, 'utf-8')) as Record<string, unknown>)
      .map((key) => key.split('\u0000')[1])
      .sort();
  }

  /**
   * A digest of the value `run` gives a command for `name` from the backend in
   * use, or the output of a `run` that did not start the command. The value
   * itself is not printed.
   */
  function given(keychain: Keychain, name: string): string {
    const script = `process.stdout.write('digest ' + require('crypto').createHash('sha256').update(process.env.${name} || '').digest('hex'))`;
    const ran = cliIn(keychain, {}, ['run', '--only', name, '--', process.execPath, '-e', script]);
    return ran.exit === 0 ? ran.out.trim() : `exit ${ran.exit}: ${ran.out}`;
  }
  const digestOf = (value: string) => `digest ${sha(value)}`;

  /** The secret of step 1 is in `local`, name and value: what the page says stays. */
  function expectStillInLocal(keychain: Keychain): void {
    expect(configured()).toBe('local');
    const list = cliIn(keychain, {}, ['secret', 'list']);
    expect(list.out).toContain(`    ${NAME}\n`);
    expect(list.out).toContain(SCOPE_LOCAL);
    expect(list.exit).toBe(0);
    expect(given(keychain, NAME)).toBe(digestOf(VALUE));
  }

  beforeAll(() => {
    base = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-switch-page-'));
    standIn = makeSecurityRecorder();
    preload = path.join(standIn.dir, 'stand-in-security.cjs');
    fs.writeFileSync(preload, `
const childProcess = require('child_process');
Object.defineProperty(process, 'platform', { value: 'darwin' });
for (const name of ['spawn', 'spawnSync', 'execFile', 'execFileSync']) {
  const original = childProcess[name];
  childProcess[name] = (file, ...rest) => original(file === '/usr/bin/security' ? ${JSON.stringify(standIn.program)} : file, ...rest);
}
`);
  });

  afterAll(() => {
    standIn?.cleanup();
    if (base) fs.rmSync(base, { recursive: true, force: true });
  });

  beforeEach(() => {
    freshHome('step 1');
  });

  it('the home each case starts from holds the secret of step 1 in `local`', () => {
    expectStillInLocal('off');
    expect(standIn.calls()).toEqual([]);
  });

  describe('what the page says of a switch, before its steps', () => {
    it('"`backend set` changes one setting: which store later commands read and write. It moves nothing."', () => {
      says('`backend set` changes one setting: which store later commands read and write. It moves nothing.');
      const settings = JSON.parse(configText()) as Record<string, unknown>;
      const stored = localStore();
      const beside = fs.readdirSync(path.join(home, '.secretless-ai')).sort();

      expect(on('backend', 'set', 'keychain').exit).toBe(0);

      // One setting.
      expect(JSON.parse(configText())).toEqual({ ...settings, backend: 'keychain' });
      // Nothing moved: the file store is byte for byte what it was, and the keychain was given nothing.
      expect(localStore()).toEqual(stored);
      expect(keychainHolds()).toEqual([]);
      expect(fs.readdirSync(path.join(home, '.secretless-ai')).sort()).toEqual(beside);
      // Later commands read and write the other store.
      expect(store('on', SECOND, SECOND_VALUE).exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${SECOND}`]);
      expect(localStore()).toEqual(stored);
    });

    it('"If you switched and `secret list` now prints `No secrets stored.`, your secrets are most likely still in the backend you left."', () => {
      says('If you switched and `secret list` now prints `No secrets stored.`, your secrets are most likely still in the backend you left.');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const list = on('secret', 'list');
      expect(list.out).toContain('  No secrets stored.\n');
      expect(list.exit).toBe(0);

      expect(on('backend', 'set', 'local').exit).toBe(0);
      expectStillInLocal('on');
    });

    it('"`SECRETLESS_OS_KEYCHAIN=off` was set for the whole run, so the keychain of the machine was never read or written."', () => {
      says('`SECRETLESS_OS_KEYCHAIN=off` was set for the whole run, so the keychain of the machine was never read or written.');
      // The commands of the page's run that name the keychain or run with it selected.
      off('backend');
      off('backend', 'set', 'keychain');
      selectByHand('keychain');
      off('secret', 'list');
      off('secret', 'show', NAME);
      off('run', '--only', NAME, '--', process.execPath, '--version');
      off('secret', 'sync', '--from', 'local', '--only', NAME);
      off('migrate', '--from', 'local', '--to', 'keychain');
      // `/usr/bin/security` is the stand-in here, and it records every start.
      expect(standIn.calls()).toEqual([]);
      expect(keychainHolds()).toEqual([]);
    });

    it('"That is the setting `backend set keychain` writes when the keychain answers."', () => {
      says('the run then changed `"backend"` from `"local"` to `"keychain"` by hand in the temporary `~/.secretless-ai/config.json`. That is the setting `backend set keychain` writes when the keychain answers.');
      selectByHand('keychain');
      const byHand = configText();
      fs.writeFileSync(configFile(), byHand.replace('"backend": "keychain"', '"backend": "local"'));

      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      expect(configText()).toBe(byHand);
    });
  });

  describe('1. Store a secret in the starting backend', () => {
    it('"The run started from the encrypted file on this machine, `local`": `backend set local` prints what the page shows and exits 0', () => {
      says('The run started from the encrypted file on this machine, `local`.');
      says('Both commands exited 0.');
      freshHome('empty');
      const set = off('backend', 'set', 'local');
      expect(tidy(set.out)).toBe(shown(SET_LOCAL));
      expect(set.exit).toBe(0);
      expect(configured()).toBe('local');
    });

    it('"Then it stored one sample secret": `secret set` prints the two lines the page shows and exits 0', () => {
      says('Then it stored one sample secret. The value is the word `placeholder`.');
      says('Both commands exited 0.');
      freshHome('empty');
      expect(off('backend', 'set', 'local').exit).toBe(0);
      // The page's value is 11 characters of letters, and so is this one.
      expect(VALUE).toHaveLength('placeholder'.length);
      const set = store('off', NAME, VALUE, '--description', DESCRIPTION);
      expect(tidy(set.out)).toContain(shown(`echo placeholder | npx secretless-ai secret set ${NAME} --description "${DESCRIPTION}"`));
      expect(set.out).not.toContain(VALUE);
      expect(set.exit).toBe(0);
      expectStillInLocal('off');
    });
  });

  describe('2. See which backend is in use', () => {
    it('"It exited 0. `Current:` is the backend in use."', () => {
      says('It exited 0. `Current:` is the backend in use.');
      const local = off('backend');
      expect(tidy(local.out)).toContain(shown('npx secretless-ai backend'));
      expect(local.exit).toBe(0);

      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const keychain = on('backend');
      expect(keychain.out).toContain('  Current:      keychain\n  Config file:  keychain\n');
      expect(keychain.exit).toBe(0);
      // In use: a secret stored now goes to the keychain.
      expect(store('on', SECOND, SECOND_VALUE).exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${SECOND}`]);
    });

    it('"If it reads `keychain-macos` or `keychain-linux`, the name the other commands take is `keychain`."', () => {
      says('If it reads `keychain-macos` or `keychain-linux`, the name the other commands take is `keychain`.');
      // It reads so where no backend was ever selected and the machine has a keychain.
      freshHome('empty');
      expect(on('backend').out).toContain('  Current:      keychain-macos  (default');
      expect(store('on', NAME, VALUE).exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${NAME}`]);

      for (const printed of ['keychain-macos', 'keychain-linux']) {
        const set = on('backend', 'set', printed);
        expect(set.out).toContain(`Unknown backend type: ${printed}.`);
        expect(set.exit).toBe(2);
        expect(on('migrate', '--from', printed, '--to', 'local').exit).toBe(2);
        expect(on('secret', 'sync', '--from', printed, '--only', NAME).exit).toBe(2);
        expect(fs.existsSync(configFile())).toBe(false);
      }

      // `keychain` is the name they take: the copy command reads that store under it.
      const migrate = on('migrate', '--from', 'keychain', '--to', 'local');
      expect(migrate.out).toContain('  Migrated: 1 secret(s)\n');
      expect(migrate.exit).toBe(0);
      expectStillInLocal('on');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      expect(configured()).toBe('keychain');
    });
  });

  describe('3. Switch to another backend', () => {
    it('"`backend set` checks that it can use the new backend before it changes the setting. With the OS keychain switched off, the check failed:" and "It exited 1."', () => {
      says('`backend set` checks that it can use the new backend before it changes the setting. With the OS keychain switched off, the check failed:');
      says('It exited 1. A refused switch changes nothing');
      const before = configText();
      const set = off('backend', 'set', 'keychain');
      expect(tidy(set.out)).toBe(shown('npx secretless-ai backend set keychain'));
      expect(set.exit).toBe(1);
      expect(configText()).toBe(before);
      expect(standIn.calls()).toEqual([]);
    });

    it('"A refused switch changes nothing, so the secret was still listed:"', () => {
      says('A refused switch changes nothing, so the secret was still listed:');
      const before = configText();
      const stored = localStore();
      const beside = fs.readdirSync(path.join(home, '.secretless-ai')).sort();

      expect(off('backend', 'set', 'keychain').exit).toBe(1);

      expect(configText()).toBe(before);
      expect(localStore()).toEqual(stored);
      expect(fs.readdirSync(path.join(home, '.secretless-ai')).sort()).toEqual(beside);
      const list = off('secret', 'list');
      expect(tidy(list.out)).toBe(shown(SECRET_LIST));
      expect(list.exit).toBe(0);
      expectStillInLocal('off');
    });

    it('"When the check passes, `backend set` exits 0 and prints `Backend set to:` with the new name, as it did for `local` in step 1."', () => {
      says('When the check passes, `backend set` exits 0 and prints `Backend set to:` with the new name, as it did for `local` in step 1.');
      const set = on('backend', 'set', 'keychain');
      expect(set.out).toContain('\n  Backend set to: keychain\n');
      expect(set.exit).toBe(0);
      expect(configured()).toBe('keychain');
    });

    it('"Under that it prints a `migrate` line with both backends filled in. Keep that line: it is the copy command of step 6."', () => {
      says('Under that it prints a `migrate` line with both backends filled in. Keep that line: it is the copy command of step 6.');
      const set = on('backend', 'set', 'keychain');
      const line = /`npx secretless-ai (migrate --from (\S+) --to (\S+))`/.exec(set.out.slice(set.out.indexOf('Backend set to:')));
      expect(line?.slice(2)).toEqual(['local', 'keychain']);

      // The line is a command that copies: run as printed, it brings the secret across.
      const copy = on(...(line?.[1] ?? '').split(' '));
      expect(copy.out).toContain('  Migrated: 1 secret(s)\n');
      expect(copy.exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${NAME}`]);
      expect(given('on', NAME)).toBe(digestOf(VALUE));
    });

    it('"It prints nothing about the secrets already stored staying where they are."', () => {
      says('It prints nothing about the secrets already stored staying where they are.');
      const set = on('backend', 'set', 'keychain');
      // All it prints is what it printed for `local` in the page's step 5, with the two names changed round.
      const forLocal = shown(SET_LOCAL, 1);
      expect(forLocal).toContain('--from keychain --to local');
      expect(tidy(set.out)).toBe(
        forLocal.replace('Backend set to: local', 'Backend set to: keychain').replace('--from keychain --to local', '--from local --to keychain'),
      );
      expect(set.out).not.toContain(NAME);
      expect(set.exit).toBe(0);
    });
  });

  describe('4. What you see straight after the switch', () => {
    it('"With `keychain` as the configured backend, the same command listed nothing:" and "It exited 0."', () => {
      says('With `keychain` as the configured backend, the same command listed nothing:');
      says('It exited 0. Read the `Scope:` line');
      selectByHand('keychain');
      const list = off('secret', 'list');
      expect(tidy(list.out)).toBe(shown(SECRET_LIST, 1));
      expect(list.exit).toBe(0);

      // The same after a switch that passed.
      freshHome('step 1');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const switched = on('secret', 'list');
      expect(tidy(switched.out)).toBe(shown(SECRET_LIST, 1));
      expect(switched.exit).toBe(0);
    });

    it('"Read the `Scope:` line: `No secrets stored.` is said of the backend named there, and of no other."', () => {
      says('Read the `Scope:` line: `No secrets stored.` is said of the backend named there, and of no other.');
      const stored = localStore();
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const list = on('secret', 'list');
      expect(list.out).toContain(`  No secrets stored.\n${SCOPE_KEYCHAIN}\n`);
      expect(list.out).not.toContain('local backend');
      // Of no other: `local` holds what it held, and says so when it is the one named.
      expect(localStore()).toEqual(stored);
      expect(on('backend', 'set', 'local').exit).toBe(0);
      expectStillInLocal('on');
    });

    it('"If the new backend already held secrets of its own, you would see those names instead."', () => {
      says('If the new backend already held secrets of its own, you would see those names instead.');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      expect(store('on', SECOND, SECOND_VALUE).exit).toBe(0);
      expect(on('backend', 'set', 'local').exit).toBe(0);

      // The switch of the page, into a backend that holds a secret of its own.
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const list = on('secret', 'list');
      expect(list.out).toContain(`  1 secret(s):\n\n    ${SECOND}\n`);
      expect(list.out).toContain(SCOPE_KEYCHAIN);
      expect(list.out).not.toContain(NAME);
      expect(list.exit).toBe(0);

      expect(on('backend', 'set', 'local').exit).toBe(0);
      expect(on('secret', 'list').out).not.toContain(SECOND);
      expectStillInLocal('on');
    });

    it('"The description was still there, because descriptions are kept beside the store on this machine and not in the backend. `secret show` prints it and says that the value is missing:" and "It exited 1."', () => {
      says('The description was still there, because descriptions are kept beside the store on this machine and not in the backend. `secret show` prints it and says that the value is missing:');
      says('It exited 1. A command that needs the secret stops too:');
      selectByHand('keychain');
      const show = off('secret', 'show', NAME);
      expect(tidy(show.out)).toContain(shown(`npx secretless-ai secret show ${NAME}`));
      expect(show.exit).toBe(1);

      // The same after a switch that passed, and the keychain was given no description.
      freshHome('step 1');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const switched = on('secret', 'show', NAME);
      expect(tidy(switched.out)).toContain(shown(`npx secretless-ai secret show ${NAME}`));
      expect(switched.exit).toBe(1);
      expect(keychainHolds()).toEqual([]);
    });

    it('"A command that needs the secret stops too:" and "It exited 1."', () => {
      says('A command that needs the secret stops too:');
      says('It exited 1. The `Fix:` line asks you to store the value again.');
      selectByHand('keychain');
      const marker = path.join(project, 'the-command-ran');
      const shownRun = shown(`npx secretless-ai run --only ${NAME} -- node --version`);
      expect(shownRun).toContain('Nothing was injected and the command was not run.');

      const run = off('run', '--only', NAME, '--', process.execPath, '--version');
      expect(tidy(run.out)).toBe(shownRun);
      expect(run.exit).toBe(1);
      // The command was not run: one that leaves a file behind leaves none.
      const touch = off('run', '--only', NAME, '--', process.execPath, '-e', `require('fs').writeFileSync(${JSON.stringify(marker)}, '')`);
      expect(touch.exit).toBe(1);
      expect(fs.existsSync(marker)).toBe(false);

      // The same after a switch that passed.
      freshHome('step 1');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const switched = on('run', '--only', NAME, '--', process.execPath, '--version');
      expect(tidy(switched.out)).toBe(shownRun);
      expect(switched.exit).toBe(1);
    });

    it('"The `Fix:` line asks you to store the value again. After a switch you do not have to: the old backend still holds it."', () => {
      says('The `Fix:` line asks you to store the value again. After a switch you do not have to: the old backend still holds it.');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const run = on('run', '--only', NAME, '--', process.execPath, '--version');
      expect(run.out).toContain(`  Fix:     secretless-ai secret set ${NAME}\n`);
      expect(run.exit).toBe(1);

      // No `secret set`: the old backend gives the value when it is selected again.
      expect(on('backend', 'set', 'local').exit).toBe(0);
      expectStillInLocal('on');
    });
  });

  describe('5. Switch back: the secret is still there', () => {
    it('"Switch back: the secret is still there": `backend set local` and `secret list` print what the page shows', () => {
      says('## 5. Switch back: the secret is still there');
      says('All three exited 0.');
      selectByHand('keychain');
      const set = off('backend', 'set', 'local');
      expect(tidy(set.out)).toBe(shown(SET_LOCAL, 1));
      expect(set.exit).toBe(0);
      const list = off('secret', 'list');
      expect(tidy(list.out)).toBe(shown(SECRET_LIST, 2));
      expect(list.exit).toBe(0);

      // The same from a switch that passed.
      freshHome('step 1');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      expect(on('secret', 'list').out).toContain('  No secrets stored.\n');
      const back = on('backend', 'set', 'local');
      expect(tidy(back.out)).toBe(shown(SET_LOCAL, 1));
      expect(back.exit).toBe(0);
      const listed = on('secret', 'list');
      expect(tidy(listed.out)).toBe(shown(SECRET_LIST, 2));
      expect(listed.exit).toBe(0);
    });

    it('"The value was there too, not only the name. This prints its length and not the value:"', () => {
      says('The value was there too, not only the name. This prints its length and not the value:');
      says('All three exited 0.');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      expect(on('backend', 'set', 'local').exit).toBe(0);

      const command = `echo "${NAME} has \${#${NAME}} characters"`;
      const run = on('run', '--only', NAME, '--', 'sh', '-c', command);
      expect(tidy(run.out)).toBe(shown(`npx secretless-ai run --only ${NAME} -- sh -c '${command}'`));
      expect(run.out).not.toContain(VALUE);
      expect(run.exit).toBe(0);
      // The value, and not only one of its length.
      expect(given('on', NAME)).toBe(digestOf(VALUE));
    });

    it('"The `migrate` line that `backend set` printed this time copies the other way, from the backend you just left. Do not run it to get back secrets that never left `local`."', () => {
      says('The `migrate` line that `backend set` printed this time copies the other way, from the backend you just left. Do not run it to get back secrets that never left `local`.');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const back = on('backend', 'set', 'local');
      expect(back.out).toContain('`npx secretless-ai migrate --from keychain --to local`');
      expect(back.out).not.toContain('--from local');
      // They never left `local`: they are there with that line not run.
      expectStillInLocal('on');
    });
  });

  describe('6. Bring the secrets across', () => {
    it('"Both leave the old copy where it is."', () => {
      says('The tool has two commands that copy from one backend to another. Both leave the old copy where it is.');
      expect(store('on', SECOND, SECOND_VALUE).exit).toBe(0);
      const stored = localStore();

      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      expect(on('secret', 'sync', '--from', 'local', '--only', SECOND).exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${SECOND}`]);
      expect(localStore()).toEqual(stored);

      expect(on('migrate', '--from', 'local', '--to', 'keychain').exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${SECOND}`, `secret/${NAME}`]);
      expect(localStore()).toEqual(stored);

      expect(on('backend', 'set', 'local').exit).toBe(0);
      expect(given('on', SECOND)).toBe(digestOf(SECOND_VALUE));
      expectStillInLocal('on');
    });

    it('the table, "Copies": `migrate` copies "every stored secret: the names `secret list` prints"', () => {
      expect(copyRow('Copies')[0]).toContain('every stored secret: the names `secret list` prints.');
      expect(store('on', SECOND, SECOND_VALUE).exit).toBe(0);
      const names = `  2 secret(s):\n\n    ${SECOND}\n    ${NAME}\n`;
      expect(on('secret', 'list').out).toContain(names);

      expect(on('migrate', '--from', 'local', '--to', 'keychain').exit).toBe(0);

      const list = on('secret', 'list');
      expect(list.out).toContain(names);
      expect(list.out).toContain(SCOPE_KEYCHAIN);
      expect(given('on', NAME)).toBe(digestOf(VALUE));
      expect(given('on', SECOND)).toBe(digestOf(SECOND_VALUE));
    });

    it('the table, "Copies": `secret sync` copies "the names given with `--only`, or the names the project\'s `.secretless` file requires"', () => {
      expect(copyRow('Copies')[1]).toBe('the names given with `--only`, or the names the project\'s `.secretless` file requires');
      expect(store('on', SECOND, SECOND_VALUE).exit).toBe(0);
      expect(on('backend', 'set', 'keychain').exit).toBe(0);

      expect(on('secret', 'sync', '--from', 'local', '--only', SECOND).exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${SECOND}`]);

      // With no `--only`, the names the project's file requires: the other one.
      fs.rmSync(path.join(standIn.dir, 'state.json'), { force: true });
      fs.rmSync(path.join(home, '.secretless-ai', 'store', 'keychain-index.json'), { force: true });
      fs.writeFileSync(path.join(project, '.secretless'), `${NAME}\n`);
      expect(on('secret', 'sync', '--from', 'local').exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${NAME}`]);
    });

    it('the table, "Copies into": `migrate` "the backend given with `--to`", `secret sync` "the backend in use"', () => {
      expect(copyRow('Copies into')).toEqual(['the backend given with `--to`', 'the backend in use']);
      // `migrate` with `local` in use: into the one `--to` names.
      expect(configured()).toBe('local');
      expect(on('migrate', '--from', 'local', '--to', 'keychain').exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${NAME}`]);

      // `secret sync` names no destination: it is the one in use.
      freshHome('step 1');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const sync = on('secret', 'sync', '--from', 'local', '--only', NAME);
      expect(sync.out).toContain('  To:     keychain-macos (this machine)\n');
      expect(sync.exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${NAME}`]);
      expect(given('on', NAME)).toBe(digestOf(VALUE));
    });

    it('the table, "Changes the backend in use": `migrate` "yes, to the one given with `--to`, unless it found nothing to copy: then it prints `No secrets found to migrate.`, exits 0 and leaves the setting as it was", `secret sync` "no"', () => {
      expect(copyRow('Changes the backend in use')).toEqual([
        'yes, to the one given with `--to`, unless it found nothing to copy: then it prints `No secrets found to migrate.`, exits 0 and leaves the setting as it was',
        'no',
      ]);
      expect(on('migrate', '--from', 'local', '--to', 'keychain').exit).toBe(0);
      expect(configured()).toBe('keychain');

      // Nothing to copy: the keychain holds nothing in a home that has `local` in use.
      freshHome('step 1');
      const before = configText();
      const nothing = on('migrate', '--from', 'keychain', '--to', 'local');
      expect(nothing.out).toContain('  No secrets found to migrate.\n');
      expect(nothing.exit).toBe(0);
      expect(configText()).toBe(before);
      freshHome('empty');
      expect(on('backend', 'set', 'local').exit).toBe(0);
      const empty = on('migrate', '--from', 'local', '--to', 'keychain');
      expect(empty.out).toContain('  No secrets found to migrate.\n');
      expect(empty.exit).toBe(0);
      expect(configured()).toBe('local');

      // `secret sync` copies and leaves the setting.
      freshHome('step 1');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const selected = configText();
      expect(on('secret', 'sync', '--from', 'local', '--only', NAME).exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${NAME}`]);
      expect(configText()).toBe(selected);
    });

    it('the table, "A name the new backend already holds": `migrate` "is written without a comparison", `secret sync` "is left as it is when the value differs, unless you add `--force`"', () => {
      expect(copyRow('A name the new backend already holds')).toEqual([
        'is written without a comparison',
        'is left as it is when the value differs, unless you add `--force`',
      ]);
      const stored = localStore();
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      expect(store('on', NAME, OTHER_VALUE).exit).toBe(0);
      expect(given('on', NAME)).toBe(digestOf(OTHER_VALUE));

      const differs = on('secret', 'sync', '--from', 'local', '--only', NAME);
      expect(differs.out).toContain(`  The local value of ${NAME} differs from local's and was left as is.\n`);
      expect(differs.exit).toBe(1);
      expect(given('on', NAME)).toBe(digestOf(OTHER_VALUE));
      expect(on('secret', 'sync', '--from', 'local', '--only', NAME, '--force').exit).toBe(0);
      expect(given('on', NAME)).toBe(digestOf(VALUE));

      expect(store('on', NAME, OTHER_VALUE).exit).toBe(0);
      expect(given('on', NAME)).toBe(digestOf(OTHER_VALUE));
      expect(on('migrate', '--from', 'local', '--to', 'keychain').exit).toBe(0);
      expect(given('on', NAME)).toBe(digestOf(VALUE));

      // The copy the page says stays is the one that was stored in step 1.
      expect(localStore()).toEqual(stored);
    });

    it('"`migrate` sets the new backend itself once it has found something to copy, so you can run it in place of `backend set` or after it:"', () => {
      says('`migrate` sets the new backend itself once it has found something to copy, so you can run it in place of `backend set` or after it:');
      // In place of it.
      expect(configured()).toBe('local');
      expect(on('migrate', '--from', 'local', '--to', 'keychain').exit).toBe(0);
      expect(configured()).toBe('keychain');
      expect(on('secret', 'list').out).toContain(`    ${NAME}\n`);

      // After it.
      freshHome('step 1');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      expect(on('migrate', '--from', 'local', '--to', 'keychain').exit).toBe(0);
      expect(configured()).toBe('keychain');
      expect(on('secret', 'list').out).toContain(`    ${NAME}\n`);
      expect(given('on', NAME)).toBe(digestOf(VALUE));
    });

    it('"It exited 1. Read the `Migrated:` and `Failed:` counts and not only the last lines: **the configured backend was changed although no secret was copied**, and `secret list` was empty again afterwards."', () => {
      says('It exited 1. Read the `Migrated:` and `Failed:` counts and not only the last lines: **the configured backend was changed although no secret was copied**, and `secret list` was empty again afterwards.');
      says('**No copy into the keychain was completed** (step 6). The output there is what the tool prints when the new backend refuses the write.');
      const stored = localStore();
      const migrate = off('migrate', '--from', 'local', '--to', 'keychain');
      expect(tidy(migrate.out)).toBe(shown('npx secretless-ai migrate --from local --to keychain'));
      expect(migrate.exit).toBe(1);

      expect(configured()).toBe('keychain');
      expect(keychainHolds()).toEqual([]);
      const list = off('secret', 'list');
      expect(tidy(list.out)).toBe(shown(SECRET_LIST, 1));
      expect(list.exit).toBe(0);
      // Not copied, and not gone either.
      expect(localStore()).toEqual(stored);
    });

    it('"When every write succeeds there is no `Failed:` line and `migrate` exits 0; that was not run here."', () => {
      says('When every write succeeds there is no `Failed:` line and `migrate` exits 0; that was not run here.');
      const migrate = on('migrate', '--from', 'local', '--to', 'keychain');
      expect(migrate.out).toContain('  Migrated: 1 secret(s)\n');
      expect(migrate.out).not.toContain('Failed:');
      expect(migrate.exit).toBe(0);
      expect(given('on', NAME)).toBe(digestOf(VALUE));
    });

    it('"`secret sync` copies into the backend in use, so switch first."', () => {
      says('`secret sync` copies into the backend in use, so switch first.');
      // Not switched: the backend in use is the one it is asked to copy from, and nothing reaches the keychain.
      const stored = localStore();
      const same = on('secret', 'sync', '--from', 'local', '--only', NAME);
      expect(same.out).toContain("  --from local is this machine's own store (local), so there is nothing to copy.\n  Nothing was read or written.\n");
      expect(same.exit).toBe(2);
      expect(keychainHolds()).toEqual([]);
      expect(localStore()).toEqual(stored);

      // Switched first: the copy is in the keychain.
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      expect(on('secret', 'sync', '--from', 'local', '--only', NAME).exit).toBe(0);
      expect(keychainHolds()).toEqual([`secret/${NAME}`]);
      expect(given('on', NAME)).toBe(digestOf(VALUE));
    });

    it('"`--dry-run` says what it would do and writes nothing." and "The dry run exited 0. It found the name in `local` while `secret list` showed nothing."', () => {
      says('`--dry-run` says what it would do and writes nothing. The run had `keychain` configured at this point:');
      says('The dry run exited 0. It found the name in `local` while `secret list` showed nothing.');
      const dryRun = `npx secretless-ai secret sync --from local --only ${NAME} --dry-run`;
      selectByHand('keychain');
      const byHand = off('secret', 'sync', '--from', 'local', '--only', NAME, '--dry-run');
      expect(tidy(byHand.out)).toBe(shown(dryRun));
      expect(byHand.exit).toBe(0);
      expect(off('secret', 'list').out).toContain('  No secrets stored.\n');

      // Writes nothing, where the keychain would have taken the write.
      freshHome('step 1');
      expect(on('backend', 'set', 'keychain').exit).toBe(0);
      const stored = localStore();
      const would = on('secret', 'sync', '--from', 'local', '--only', NAME, '--dry-run');
      expect(tidy(would.out)).toBe(shown(dryRun));
      expect(would.exit).toBe(0);
      expect(keychainHolds()).toEqual([]);
      expect(localStore()).toEqual(stored);
      expect(on('secret', 'list').out).toContain('  No secrets stored.\n');
    });

    it('"The `Apply:` line then met the same refusal as `migrate` (output trimmed):" and "It exited 1."', () => {
      says('The `Apply:` line then met the same refusal as `migrate` (output trimmed):');
      selectByHand('keychain');
      const stored = localStore();
      const dry = off('secret', 'sync', '--from', 'local', '--only', NAME, '--dry-run');
      const apply = /^ {2}Apply: {3}npx secretless-ai (.+)$/m.exec(dry.out);
      expect(apply?.[1]).toBe(`secret sync --from local --only ${NAME}`);

      const sync = off(...(apply?.[1] ?? '').split(' '));
      expect(tidy(sync.out)).toContain(shown(`npx secretless-ai secret sync --from local --only ${NAME}`));
      expect(sync.exit).toBe(1);
      expect(keychainHolds()).toEqual([]);
      expect(localStore()).toEqual(stored);
    });

    it('"The copy in the old backend is not touched. Select that backend again, and everything is as it was before the switch:" and "Both exited 0."', () => {
      says('The copy in the old backend is not touched. Select that backend again, and everything is as it was before the switch:');
      says('Both exited 0. Fix what the `Failed:` lines name, then run the copy again.');
      const before = configText();
      const stored = localStore();
      expect(off('migrate', '--from', 'local', '--to', 'keychain').exit).toBe(1);
      expect(off('secret', 'sync', '--from', 'local', '--only', NAME).exit).toBe(1);
      expect(localStore()).toEqual(stored);

      const set = off('backend', 'set', 'local');
      expect(tidy(set.out)).toBe(shown(SET_LOCAL, 2));
      expect(set.exit).toBe(0);
      const list = off('secret', 'list');
      expect(tidy(list.out)).toBe(shown(SECRET_LIST, 3));
      expect(list.exit).toBe(0);

      expect(configText()).toBe(before);
      expect(localStore()).toEqual(stored);
      expectStillInLocal('off');
    });

    it('"Run `secret list` with the new backend selected and check that every name is there." and "The old backend still holds its copy."', () => {
      says('Run `secret list` with the new backend selected and check that every name is there.');
      says('The old backend still holds its copy.');
      expect(store('on', SECOND, SECOND_VALUE).exit).toBe(0);
      const stored = localStore();
      expect(on('migrate', '--from', 'local', '--to', 'keychain').exit).toBe(0);

      const list = on('secret', 'list');
      expect(list.out).toContain(`  2 secret(s):\n\n    ${SECOND}\n    ${NAME}\n`);
      expect(list.out).toContain(SCOPE_KEYCHAIN);

      expect(localStore()).toEqual(stored);
      expect(on('backend', 'set', 'local').exit).toBe(0);
      expect(on('secret', 'list').out).toContain(`  2 secret(s):\n\n    ${SECOND}\n    ${NAME}\n`);
      expect(given('on', SECOND)).toBe(digestOf(SECOND_VALUE));
      expectStillInLocal('on');
    });
  });

  describe('Switching to 1Password, Vault or GCP Secret Manager: the checks that need no account', () => {
    interface Check {
      type: string;
      /** The page's cell for the type: what `backend set` checks. */
      row: string;
      refusal: string;
      /** Environments in which the check fails. No account is reached in any of them. */
      failing: Array<Record<string, string>>;
    }
    const CHECKS: Check[] = [
      {
        type: 'vault',
        row: '`VAULT_ADDR` and `VAULT_TOKEN` are both set. It does not contact the server',
        refusal: 'Cannot use Vault backend: VAULT_ADDR and VAULT_TOKEN must be set.',
        // Neither set, then the address alone: a port of this machine that nothing answers on.
        failing: [{}, { VAULT_ADDR: 'http://127.0.0.1:9' }],
      },
      {
        type: 'gcp-sm',
        row: '`GOOGLE_APPLICATION_CREDENTIALS` names a file that exists, or gcloud\'s application default credentials file exists. It does not contact Google',
        refusal: 'Cannot use GCP Secret Manager backend:',
        // Not set, then naming a file that does not exist. The temporary home holds no gcloud file.
        failing: [{}, { GOOGLE_APPLICATION_CREDENTIALS: path.join(os.tmpdir(), 'secretless-switch-page-no-such-file.json') }],
      },
    ];

    it.each(CHECKS)('"When a check fails, `backend set` exits 1 and the setting stays as it was.": `backend set $type`', ({ type, row, refusal, failing }) => {
      says('When a check fails, `backend set` exits 1 and the setting stays as it was.');
      says(`| \`${type}\` | ${row} |`);
      const before = configText();
      const stored = localStore();

      for (const extra of failing) {
        const set = cliIn('off', extra, ['backend', 'set', type]);
        expect(set.out).toContain(refusal);
        expect(set.out).not.toContain('Backend set to:');
        expect(set.exit).toBe(1);
        expect(configText()).toBe(before);
        expect(localStore()).toEqual(stored);
      }
      expectStillInLocal('off');
    });

    it('"`migrate` and `secret sync` take the same five names."', () => {
      says('`migrate` and `secret sync` take the same five names.');
      const before = configText();
      const set = off('backend', 'set', 'no-such-backend');
      const migrate = off('migrate', '--from', 'no-such-backend', '--to', 'local');
      const sync = off('secret', 'sync', '--from', 'no-such-backend', '--only', NAME);
      // Each names the ones it takes when it is given another.
      expect(set.out).toContain(`Use ${FIVE_NAMES.slice(0, 4).map((n) => `'${n}'`).join(', ')}, or '${FIVE_NAMES[4]}'.`);
      expect(migrate.out).toContain(`Valid: ${FIVE_NAMES.join(', ')}\n`);
      expect(sync.out).toContain(`Valid: ${FIVE_NAMES.join(', ')}.\n`);
      expect([set.exit, migrate.exit, sync.exit]).toEqual([2, 2, 2]);
      expect(configText()).toBe(before);
    });
  });

  /**
   * The page has no sentence on a name that is not a backend. A reader who
   * mistypes one must not lose the backend they had, so it is held here
   * beside the refusals the page does describe.
   */
  describe('a name the tool does not know (the page says nothing of it)', () => {
    const UNKNOWN: Array<{ typed: string[]; named: string }> = [
      { typed: ['no-such-backend'], named: 'no-such-backend' },
      { typed: ['Local'], named: 'Local' },
      { typed: ['keychain-macos'], named: 'keychain-macos' },
      { typed: [], named: '(none)' },
    ];

    it('`backend set` with such a name, or none, names the five it takes, exits 2 and leaves the configured backend as it was', () => {
      const before = configText();
      const stored = localStore();

      for (const { typed, named } of UNKNOWN) {
        const set = off('backend', 'set', ...typed);
        expect(set.out).toBe(`\n  Unknown backend type: ${named}. Use 'local', 'keychain', '1password', 'vault', or 'gcp-sm'.\n\n`);
        expect(set.exit).toBe(2);
        expect(configText()).toBe(before);
        expect(localStore()).toEqual(stored);
      }
      expectStillInLocal('off');
    });

    it('a refused name leaves `keychain` configured too, and what it holds', () => {
      expect(on('migrate', '--from', 'local', '--to', 'keychain').exit).toBe(0);
      const before = configText();

      expect(on('backend', 'set', 'no-such-backend').exit).toBe(2);

      expect(configText()).toBe(before);
      expect(configured()).toBe('keychain');
      expect(on('secret', 'list').out).toContain(`    ${NAME}\n`);
      expect(given('on', NAME)).toBe(digestOf(VALUE));
    });
  });
});
