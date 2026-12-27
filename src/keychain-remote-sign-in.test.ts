/**
 * The macOS Keychain answers "User interaction is not allowed" (exit status
 * 36 of `security`) when it is locked and no dialog can be shown, which is
 * what a shell signed in over SSH meets. Measured on 2026-12-25, 0.23.0:
 * `secret set` and `secret list` ended with that text, and nothing named the
 * remote sign-in or the command that unlocks the keychain from that shell.
 *
 * A stand-in `security` program gives that answer here, so the backend's real
 * child-process path runs on a machine with no Keychain. It records each
 * argv it was started with, and it never holds a real credential: the one
 * value in this file is joined from fragments when the test runs.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { OsKeychainRefusedError } from './backends/bounded-child';
import { makeSecretToolRecorder, writeProgram } from './backends/child-recorder.test-support';
import { LinuxKeychainBackend } from './backends/keychain-linux';
import { MacOSKeychainBackend } from './backends/keychain-macos';
import {
  DOCTOR_REMOTE_KEYCHAIN_TITLE,
  KeychainInteractionRefusedError,
  LOCAL_CAUSE,
  REMOTE_SIGN_IN_CAUSE,
  isInteractionNotAllowed,
  isRemoteSignIn,
  keychainRefusalAdvice,
  parseDefaultKeychain,
  unlockKeychainCommand,
} from './backends/keychain-refusal';
import { runBackend } from './commands/backend';
import { runSecret } from './commands/secrets';
import { runVerify } from './commands/core';
import { remoteKeychainFinding } from './doctor';
import { generateEnvExports } from './env';
import { runWithSecrets } from './run';
import { SecretStore } from './secret-store';
import { runSetup } from './setup';
import { AUTOMATED_RUN_VARIABLES } from './telemetry-gate';
import type { VerifyResult } from './verify';

// `verify` reads the AI-context files and transcripts of the home directory.
// Its result is stood in for where a test sets one, so the `verify` command
// itself runs here (what it prints, what it asks the Keychain, what it
// returns) without reading this machine's files.
const fakeVerify = vi.hoisted(() => ({ result: null as VerifyResult | null }));
vi.mock('./verify', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./verify')>();
  return { ...actual, verify: (dir: string) => fakeVerify.result ?? actual.verify(dir) };
});

const REFUSAL_TEXT = 'security: SecKeychainItemCreateFromContent (<default>): User interaction is not allowed.';
const UNLOCK_LOGIN = 'security unlock-keychain ~/Library/Keychains/login.keychain-db';
const REMOTE_VARIABLES = ['SSH_CONNECTION', 'SSH_TTY', 'SSH_CLIENT'] as const;

// Joined when the test runs, so no file holds it as one literal.
const VALUE = ['stand', 'in', 'value', String(Date.now() % 100000), 'Zq8'].join('-');
const NAME = 'REMOTE_KEY';

interface StandInControl {
  /** Accounts the stand-in refuses with exit 36. '*' refuses every call that names no account too. */
  refuse: string[];
  /** What `default-keychain` prints as the path, or null to refuse it as well. */
  defaultKeychain: string | null;
  /** Accounts whose attributes are answered and whose value (`-w` or `-g`) is refused with exit 36. */
  refuseValue?: string[];
  /** Accounts whose `-w` prints hex and whose `-g`, which says how to read it, is refused with exit 36. */
  refuseEncoding?: string[];
}

interface StandIn {
  dir: string;
  program: string;
  set(control: StandInControl): void;
  calls(): string[][];
  cleanup(): void;
}

/**
 * Stands in for `/usr/bin/security`. A call for a refused account, and with
 * '*' every call but `default-keychain`, prints the measured text and exits
 * 36. Any other `find-generic-password` exits 0 with attribute lines and no
 * value: this program holds none. A test can have it refuse the value alone
 * (`refuseValue`), or print hex and refuse to say how to read it
 * (`refuseEncoding`); the attributes are answered in both.
 */
function makeStandIn(): StandIn {
  const base = path.resolve(process.cwd(), 'node_modules', '.cache', 'secretless-child-recorders');
  fs.mkdirSync(base, { recursive: true });
  const dir = fs.mkdtempSync(path.join(base, 'secretless-security-ssh-'));
  const program = writeProgram(dir, 'security', `
const fs = require('fs');
const path = require('path');
const DIR = ${JSON.stringify(dir)};
const argv = process.argv.slice(2);
try { fs.readFileSync(0, 'utf-8'); } catch {}
fs.appendFileSync(path.join(DIR, 'calls.jsonl'), JSON.stringify(argv) + '\\n');
const control = JSON.parse(fs.readFileSync(path.join(DIR, 'control.json'), 'utf-8'));
const refuse = () => { process.stderr.write(${JSON.stringify(REFUSAL_TEXT + '\n')}); process.exit(36); };
if (argv[0] === 'default-keychain') {
  if (control.defaultKeychain === null) refuse();
  process.stdout.write('    "' + control.defaultKeychain + '"\\n');
  process.exit(0);
}
const account = argv.indexOf('-a') >= 0 ? argv[argv.indexOf('-a') + 1] : undefined;
if (control.refuse.includes('*') || (account !== undefined && control.refuse.includes(account))) refuse();
const asksValue = argv.includes('-w') || argv.includes('-g');
if (asksValue && (control.refuseValue || []).includes(account)) refuse();
if (asksValue && (control.refuseEncoding || []).includes(account)) {
  if (argv.includes('-g')) refuse();
  process.stdout.write(Buffer.from('stand' + '\\n' + 'in').toString('hex') + '\\n');
  process.exit(0);
}
if (argv[0] === 'find-generic-password') {
  process.stdout.write('keychain: "login.keychain-db"\\n    "acct"<blob>="' + account + '"\\n');
  process.exit(0);
}
process.exit(0);
`);
  const callsPath = path.join(dir, 'calls.jsonl');
  return {
    dir,
    program,
    set(control) {
      fs.writeFileSync(path.join(dir, 'control.json'), JSON.stringify(control));
      fs.rmSync(callsPath, { force: true });
    },
    calls() {
      if (!fs.existsSync(callsPath)) return [];
      return fs.readFileSync(callsPath, 'utf-8').split('\n').filter((l) => l.length > 0).map((l) => JSON.parse(l) as string[]);
    },
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** Everything a command printed, on both streams, and what it returned or threw. */
interface Printed {
  text: string;
  exit: number | undefined;
}

async function printed(action: () => Promise<number | unknown>): Promise<Printed> {
  const chunks: string[] = [];
  const take = (...args: unknown[]) => { chunks.push(args.map(String).join(' ') + '\n'); };
  const write = (chunk: unknown) => { chunks.push(String(chunk)); return true; };
  const spies = [
    vi.spyOn(console, 'log').mockImplementation(take),
    vi.spyOn(console, 'error').mockImplementation(take),
    vi.spyOn(process.stdout, 'write').mockImplementation(write as typeof process.stdout.write),
    vi.spyOn(process.stderr, 'write').mockImplementation(write as typeof process.stderr.write),
  ];
  let exit: number | undefined;
  try {
    const result = await action();
    if (typeof result === 'number') exit = result;
    else chunks.push(String(result));
  } catch (err) {
    // `run`, `env` and `setup` hand the store's error to the CLI, which
    // prints its message: the message is what the person reads.
    chunks.push(err instanceof Error ? err.message : String(err));
  } finally {
    for (const spy of spies) spy.mockRestore();
  }
  return { text: chunks.join(''), exit };
}

describe('the Keychain refusal "User interaction is not allowed" names the remote sign-in and the command that unlocks it', () => {
  let standIn: StandIn;
  let storeDir: string;
  let workDir: string;
  let homeDir: string;
  const saved: Record<string, string | undefined> = {};

  beforeAll(() => {
    standIn = makeStandIn();
  });
  afterAll(() => {
    standIn.cleanup();
  });

  beforeEach(() => {
    storeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-ssh-store-'));
    workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-ssh-work-'));
    homeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-ssh-home-'));
    // The suite may itself run in a remote sign-in: each test sets what it means.
    for (const name of REMOTE_VARIABLES) {
      saved[name] = process.env[name];
      delete process.env[name];
    }
    standIn.set({ refuse: ['*'], defaultKeychain: null });
  });
  afterEach(() => {
    for (const name of REMOTE_VARIABLES) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name];
    }
    fakeVerify.result = null;
    fs.rmSync(storeDir, { recursive: true, force: true });
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(homeDir, { recursive: true, force: true });
  });

  function index(keys: string[]): void {
    fs.writeFileSync(path.join(storeDir, 'keychain-index.json'), JSON.stringify(keys));
  }
  function backend(): MacOSKeychainBackend {
    return new MacOSKeychainBackend({ storeDir }, { securityProgram: standIn.program, childTimeoutMs: 20_000 });
  }
  const createStore = () => new SecretStore({ backend: backend() });

  /**
   * The `verify` command itself, `runVerify`, as `secretless-ai verify` runs
   * it: a project with nothing exposed and one key in the environment, in a
   * home of its own. It builds no store and reads no stored secret. What it
   * asks the Keychain is the one question `doctor` asks, and here that
   * question goes to the stand-in.
   */
  async function verifyCommand(): Promise<number> {
    fakeVerify.result = {
      envVars: { STAND_IN_KEY: true },
      exposedInContext: [],
      exposedInTranscripts: [],
      placeholdersSuppressed: 0,
      filesRead: [],
      transcriptsRead: 0,
      passed: true,
    };
    const savedHome = process.env.HOME;
    process.env.HOME = homeDir;
    try {
      return runVerify(workDir, false, {
        remoteKeychain: { platform: 'darwin', usesKeychain: () => true, securityProgram: standIn.program },
      });
    } finally {
      if (savedHome === undefined) delete process.env.HOME;
      else process.env.HOME = savedHome;
    }
  }

  /**
   * Every command that reads or writes the Keychain, as the person runs it.
   * `exit`: what the command returns over a refusing Keychain, 1 unless said.
   * `asksOnlyInRemoteSignIn`: the command reads no stored secret and asks the
   * Keychain only in a remote sign-in, so outside one it prints no refusal.
   */
  const COMMANDS: ReadonlyArray<{
    command: string;
    run: () => Promise<number | unknown>;
    exit?: number;
    asksOnlyInRemoteSignIn?: true;
  }> = [
    { command: 'secret set', run: () => runSecret(['set', `${NAME}=${VALUE}`], { createStore, afterSet: () => undefined }) },
    { command: 'secret get', run: () => runSecret(['get', NAME, '--force'], { createStore, env: {} }) },
    { command: 'secret list', run: () => runSecret(['list'], { createStore }) },
    { command: 'secret rm', run: () => runSecret(['rm', NAME], { createStore }) },
    { command: 'run', run: () => runWithSecrets(process.execPath, ['-e', ''], { backend: backend() }) },
    { command: 'env', run: () => generateEnvExports({ backend: backend() }) },
    // `verify` reads no stored secret, so nothing it does is refused and its
    // verdict stands: it exits as it does where the Keychain answers (0 here,
    // PASS), and prints the one text above the verdict in a remote sign-in.
    { command: 'verify', run: verifyCommand, exit: 0, asksOnlyInRemoteSignIn: true },
    // `setup --check` is the command that checks the names of `.secretless`
    // against the store.
    {
      command: 'setup --check',
      run: () => {
        fs.writeFileSync(path.join(workDir, '.secretless'), `${NAME}\n`);
        return runSetup(workDir, { check: true, backend: backend() });
      },
    },
    { command: 'backend list', run: () => runBackend(['list'], { createBackend: () => backend() }) },
  ];

  describe.each([
    { signIn: 'a remote sign-in (SSH_CONNECTION set)', remote: true },
    { signIn: 'no remote sign-in', remote: false },
  ])('in $signIn', ({ remote }) => {
    it.each(COMMANDS)('`$command` prints the one text, with the unlock command on a line of its own and no value', async ({ run, exit: expectedExit = 1, asksOnlyInRemoteSignIn }) => {
      if (remote) process.env.SSH_CONNECTION = '192.0.2.10 50000 192.0.2.20 22';
      index([`secret/${NAME}`]);
      const expected = keychainRefusalAdvice({ remote });

      const { text, exit } = await printed(run);

      if (asksOnlyInRemoteSignIn && !remote) {
        // Outside a remote sign-in the command asked the Keychain nothing,
        // so it was refused nothing and prints no refusal.
        expect(standIn.calls()).toEqual([]);
        expect(text).not.toContain('security unlock-keychain');
        expect(text).not.toContain(REMOTE_SIGN_IN_CAUSE);
        expect(text).not.toContain(LOCAL_CAUSE);
        expect(exit).toBe(expectedExit);
        return;
      }

      // The same text, whichever command met the refusal.
      expect(text).toContain(expected);
      // The remote sign-in is named only when it is one.
      expect(text.includes(REMOTE_SIGN_IN_CAUSE)).toBe(remote);
      expect(text.includes(LOCAL_CAUSE)).toBe(!remote);
      // The command stands alone on its line, ready to copy.
      expect(text.split('\n').map((line) => line.trim())).toContain(UNLOCK_LOGIN);
      // What `backend set local` changes is said with it.
      expect(text).toMatch(/backend set local/);
      expect(text).toMatch(/Entries already in the\s+Keychain stay there until\s+secretless-ai migrate/);
      // No value, and not its hex either.
      expect(text).not.toContain(VALUE);
      expect(text).not.toContain(Buffer.from(VALUE, 'utf-8').toString('hex'));
      // A command that returns a code returns a failing one; `verify`, which
      // read no stored secret, returns what its verdict gives.
      if (exit !== undefined) expect(exit).toBe(expectedExit);
    });
  });

  describe('`verify`', () => {
    it('in a remote sign-in asks whether the keychain answers, reads no entry and no value, and unlocks nothing', async () => {
      process.env.SSH_CONNECTION = '192.0.2.10 50000 192.0.2.20 22';
      index([`secret/${NAME}`]);
      const { text, exit } = await printed(verifyCommand);
      expect(text).toContain(`You are ${DOCTOR_REMOTE_KEYCHAIN_TITLE}, so a stored secret cannot be read or written from this shell.`);
      expect(text).toContain(keychainRefusalAdvice({ remote: true }));
      // The text stands above the verdict, and the verdict is what it was.
      expect(text.indexOf(REMOTE_SIGN_IN_CAUSE)).toBeLessThan(text.indexOf('PASS'));
      expect(exit).toBe(0);
      expect(standIn.calls().map((argv) => argv[0])).toEqual(['default-keychain', 'show-keychain-info']);
    });

    it('CONTROL: where the keychain answers a remote sign-in, prints nothing of it and exits the same', async () => {
      process.env.SSH_CONNECTION = '192.0.2.10 50000 192.0.2.20 22';
      standIn.set({ refuse: [], defaultKeychain: null });
      const { text, exit } = await printed(verifyCommand);
      expect(text).toContain('PASS');
      expect(text).not.toContain('security unlock-keychain');
      expect(text).not.toContain(DOCTOR_REMOTE_KEYCHAIN_TITLE);
      expect(exit).toBe(0);
    });

    it('names the keychain `security default-keychain` returns when it is not the login keychain', async () => {
      process.env.SSH_TTY = '/dev/ttys004';
      standIn.set({ refuse: ['*'], defaultKeychain: '/Volumes/work/team.keychain-db' });
      const { text } = await printed(verifyCommand);
      expect(text.split('\n').map((line) => line.trim())).toContain('security unlock-keychain /Volumes/work/team.keychain-db');
      expect(text).not.toContain(UNLOCK_LOGIN);
    });
  });

  it('the cause is the first line of the advice, and the advice is one block built by one function', () => {
    const remote = keychainRefusalAdvice({ remote: true }).split('\n');
    const local = keychainRefusalAdvice({ remote: false }).split('\n');
    expect(remote[0].trim()).toBe(REMOTE_SIGN_IN_CAUSE);
    expect(local[0].trim()).toBe(LOCAL_CAUSE);
    expect(remote.slice(1)).toEqual(local.slice(1));
    expect(remote.join('\n')).toMatch(/asks for this Mac's login password/);
    expect(remote.join('\n')).toMatch(/does not read it or store it/);
    expect(remote.join('\n')).toMatch(/run the same secretless-ai command again/);
  });

  it('reads a remote sign-in from SSH_CONNECTION, SSH_TTY or SSH_CLIENT, and from nothing else', () => {
    expect(isRemoteSignIn({})).toBe(false);
    expect(isRemoteSignIn({ SSH_CONNECTION: '' })).toBe(false);
    expect(isRemoteSignIn({ TERM: 'xterm', TMUX: '/tmp/tmux' })).toBe(false);
    for (const name of REMOTE_VARIABLES) expect(isRemoteSignIn({ [name]: 'set' })).toBe(true);
  });

  it('reads the refusal from exit status 36 or from the text, and from no other answer', () => {
    expect(isInteractionNotAllowed(36, '')).toBe(true);
    expect(isInteractionNotAllowed(51, 'security: User interaction is not allowed.')).toBe(true);
    expect(isInteractionNotAllowed(44, 'The specified item could not be found in the keychain.')).toBe(false);
    expect(isInteractionNotAllowed(null, '')).toBe(false);
  });

  it('the unlock command names the keychain `security default-keychain` returns when it is not the login keychain', async () => {
    const home = os.homedir();
    expect(parseDefaultKeychain(`    "${home}/Library/Keychains/login.keychain-db"\n`)).toBe(`${home}/Library/Keychains/login.keychain-db`);
    expect(unlockKeychainCommand(`${home}/Library/Keychains/login.keychain-db`)).toBe(UNLOCK_LOGIN);
    expect(unlockKeychainCommand(null)).toBe(UNLOCK_LOGIN);
    expect(unlockKeychainCommand('/Volumes/Work Disk/team.keychain-db')).toBe("security unlock-keychain '/Volumes/Work Disk/team.keychain-db'");

    // Through the backend: the path the stand-in gives for `default-keychain`.
    index([`secret/${NAME}`]);
    standIn.set({ refuse: ['*'], defaultKeychain: '/Volumes/work/team.keychain-db' });
    const other = await backend().resolve('secret').catch((e: Error) => e) as Error;
    expect(other).toBeInstanceOf(KeychainInteractionRefusedError);
    expect(other.message.split('\n').map((l) => l.trim())).toContain('security unlock-keychain /Volumes/work/team.keychain-db');
    expect(other.message).not.toContain(UNLOCK_LOGIN);

    standIn.set({ refuse: ['*'], defaultKeychain: `${home}/Library/Keychains/login.keychain-db` });
    const login = await backend().resolve('secret').catch((e: Error) => e) as Error;
    expect(login.message.split('\n').map((l) => l.trim())).toContain(UNLOCK_LOGIN);
  });

  it('the error says whether the sign-in was remote, so the two can be counted apart', async () => {
    index([`secret/${NAME}`]);
    const local = await backend().store(`secret/${NAME}`, VALUE).catch((e: Error) => e);
    expect(local).toBeInstanceOf(KeychainInteractionRefusedError);
    expect((local as KeychainInteractionRefusedError).remote).toBe(false);
    process.env.SSH_TTY = '/dev/ttys004';
    const remote = await backend().store(`secret/${NAME}`, VALUE).catch((e: Error) => e);
    expect((remote as KeychainInteractionRefusedError).remote).toBe(true);
    expect((remote as Error).message).toMatch(/^Could not store "secret\/REMOTE_KEY" in the macOS Keychain\./);
    expect((remote as Error).message).toContain(REFUSAL_TEXT);
    expect((remote as Error).message).not.toContain(VALUE);
  });

  it('`secret rm` does not call a refused entry "not found"', async () => {
    index([`secret/${NAME}`]);
    const { text, exit } = await printed(() => runSecret(['rm', NAME], { createStore }));
    expect(exit).toBe(1);
    expect(text).not.toContain('Secret not found');
    expect(text).toContain(`would not remove "secret/${NAME}"`);
    // The index still names it: nothing was removed.
    expect(JSON.parse(fs.readFileSync(path.join(storeDir, 'keychain-index.json'), 'utf-8'))).toEqual([`secret/${NAME}`]);
  });

  describe('`secret list`', () => {
    it('asks the Keychain for no value: every call names an entry without -w or -g', async () => {
      index(['secret/ALPHA', 'secret/BRAVO', 'mcp/client/server/TOKEN']);
      standIn.set({ refuse: [], defaultKeychain: null });
      const { text, exit } = await printed(() => runSecret(['list'], { createStore }));
      expect(exit).toBe(0);
      expect(text).toContain('2 secret(s):');
      expect(text).toContain('    ALPHA\n');
      expect(text).toContain('    BRAVO\n');
      const calls = standIn.calls();
      expect(calls.length).toBe(2);
      for (const argv of calls) {
        expect(argv[0]).toBe('find-generic-password');
        expect(argv).not.toContain('-w');
        expect(argv).not.toContain('-g');
        expect(argv).not.toContain('-i');
      }
    });

    it('goes on past an entry that cannot be read, names it, and exits 1 with the count', async () => {
      process.env.SSH_CONNECTION = '192.0.2.10 50000 192.0.2.20 22';
      index(['secret/ALPHA', 'secret/BRAVO', 'secret/CHARLIE']);
      standIn.set({ refuse: ['secret/BRAVO'], defaultKeychain: null });
      const { text, exit } = await printed(() => runSecret(['list'], { createStore }));
      expect(exit).toBe(1);
      // The entries on either side of the refused one are listed.
      expect(text).toContain('2 secret(s) read:');
      expect(text).toContain('    ALPHA\n');
      expect(text).toContain('    CHARLIE\n');
      // The one that was not read is counted and named.
      expect(text).toContain('Error: Could not read 1 entry from the keychain-macos store:');
      expect(text).toMatch(/store:\n\n {4}BRAVO\n/);
      expect(text).toContain(keychainRefusalAdvice({ remote: true }));
      // All three were asked: the listing did not stop at the second.
      expect(standIn.calls().filter((argv) => argv[0] === 'find-generic-password').map((argv) => argv[argv.indexOf('-a') + 1]))
        .toEqual(['secret/ALPHA', 'secret/BRAVO', 'secret/CHARLIE']);
    });

    it('counts every entry that was not read, and --json names them', async () => {
      index(['secret/ALPHA', 'secret/BRAVO', 'secret/CHARLIE']);
      standIn.set({ refuse: ['secret/ALPHA', 'secret/CHARLIE'], defaultKeychain: null });
      const plain = await printed(() => runSecret(['list'], { createStore }));
      expect(plain.exit).toBe(1);
      expect(plain.text).toContain('Error: Could not read 2 entries from the keychain-macos store:');
      expect(plain.text).toContain('1 secret(s) read:');

      const logged: string[] = [];
      const log = vi.spyOn(console, 'log').mockImplementation((line: unknown) => { logged.push(String(line)); });
      const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      let exit: number;
      try {
        exit = await runSecret(['list', '--json'], { createStore });
      } finally {
        log.mockRestore();
        error.mockRestore();
      }
      expect(exit).toBe(1);
      const parsed = JSON.parse(logged.join('\n')) as { count: number; secrets: Array<{ name: string }>; notRead: string[] };
      expect(parsed.secrets.map((s) => s.name)).toEqual(['BRAVO']);
      expect(parsed.notRead).toEqual(['ALPHA', 'CHARLIE']);
    });

    it('CONTROL: a listing that read every entry has no notRead field, gives the number of values not checked, and exits 0', async () => {
      index(['secret/ALPHA']);
      standIn.set({ refuse: [], defaultKeychain: null });
      const logged: string[] = [];
      const log = vi.spyOn(console, 'log').mockImplementation((line: unknown) => { logged.push(String(line)); });
      let exit: number;
      try {
        exit = await runSecret(['list', '--json'], { createStore });
      } finally {
        log.mockRestore();
      }
      expect(exit).toBe(0);
      expect(Object.keys(JSON.parse(logged.join('\n')) as object)).toEqual(['scope', 'backend', 'filter', 'count', 'secrets', 'valuesNotChecked']);
    });
  });

  describe('`secret list --all-profiles`', () => {
    const savedHome = process.env.HOME;
    // Two profiles on the Keychain and one that cannot be opened at all.
    const openProfile = (profile: string) => {
      if (profile === 'shut') throw new Error('store of shut is locked');
      return createStore();
    };

    beforeEach(() => {
      process.env.HOME = homeDir;
      fs.mkdirSync(path.join(homeDir, '.secretless-ai'), { recursive: true });
      fs.writeFileSync(path.join(homeDir, '.secretless-ai', 'config.json'), JSON.stringify({
        backend: 'keychain',
        profiles: { home: { backend: 'keychain' }, shut: { backend: 'local' }, work: { backend: 'keychain' } },
      }));
    });
    afterEach(() => {
      if (savedHome === undefined) delete process.env.HOME;
      else process.env.HOME = savedHome;
    });

    it('asks the Keychain for no value: every call names an entry without -w or -g', async () => {
      index(['secret/ALPHA', 'secret/BRAVO']);
      standIn.set({ refuse: [], defaultKeychain: null });
      const { text, exit } = await printed(() => runSecret(['list', '--all-profiles'], { openProfile }));
      expect(exit).toBe(1); // profile `shut` cannot be opened
      expect(text).toContain('Profile home (keychain backend): 2 secret(s)\n    ALPHA\n    BRAVO\n');
      expect(text).toContain('Profile work (keychain backend): 2 secret(s)\n    ALPHA\n    BRAVO\n');
      expect(text).not.toContain('entry NOT READ');
      const calls = standIn.calls();
      expect(calls.length).toBe(4);
      for (const argv of calls) {
        expect(argv[0]).toBe('find-generic-password');
        expect(argv).not.toContain('-w');
        expect(argv).not.toContain('-g');
        expect(argv).not.toContain('-i');
      }
    });

    it.each([
      { signIn: 'a remote sign-in', remote: true },
      { signIn: 'no remote sign-in', remote: false },
    ])('in $signIn goes on past a refused entry, names it, gives the one text once, and exits 1 with the count', async ({ remote }) => {
      if (remote) process.env.SSH_CONNECTION = '192.0.2.10 50000 192.0.2.20 22';
      index(['secret/ALPHA', 'secret/BRAVO', 'secret/CHARLIE']);
      standIn.set({ refuse: ['secret/BRAVO'], defaultKeychain: null });
      const { text, exit } = await printed(() => runSecret(['list', '--all-profiles'], { openProfile }));
      expect(exit).toBe(1);
      // The entries on either side of the refused one are listed, in both profiles.
      for (const profile of ['home', 'work']) {
        expect(text).toContain(`Profile ${profile} (keychain backend): 2 secret(s), 1 entry NOT READ\n    ALPHA\n    CHARLIE\n    NOT READ: BRAVO\n`);
      }
      // The profile that could not be opened is still named, as before.
      expect(text).toContain('Profile shut (local backend): NOT READ: store of shut is locked');
      // The count, and the cause with the unlock command, once for the one store.
      expect(text).toContain('2 entries marked NOT READ could not be read, so this list is incomplete.');
      expect(text).toContain('Error: Could not read 1 entry from the keychain-macos store:');
      const advice = keychainRefusalAdvice({ remote });
      expect(text.split(advice).length - 1).toBe(1);
      expect(text.includes(REMOTE_SIGN_IN_CAUSE)).toBe(remote);
      expect(text.includes(LOCAL_CAUSE)).toBe(!remote);
      expect(text.split('\n').map((line) => line.trim())).toContain(UNLOCK_LOGIN);
      // Every entry was asked in each profile: the listing did not stop at the second.
      expect(standIn.calls().filter((argv) => argv[0] === 'find-generic-password').map((argv) => argv[argv.indexOf('-a') + 1]))
        .toEqual(['secret/ALPHA', 'secret/BRAVO', 'secret/CHARLIE', 'secret/ALPHA', 'secret/BRAVO', 'secret/CHARLIE']);
      for (const argv of standIn.calls()) expect(argv).not.toContain('-w');
    });

    it('--json names the entries not read in their profile, and has no notRead field where all were read', async () => {
      index(['secret/ALPHA', 'secret/BRAVO']);
      standIn.set({ refuse: ['secret/ALPHA'], defaultKeychain: null });
      const logged: string[] = [];
      const errors: string[] = [];
      const log = vi.spyOn(console, 'log').mockImplementation((line: unknown) => { logged.push(String(line)); });
      const error = vi.spyOn(console, 'error').mockImplementation((line: unknown) => { errors.push(String(line)); });
      let exit: number;
      try {
        exit = await runSecret(['list', '--all-profiles', '--json'], { openProfile });
      } finally {
        log.mockRestore();
        error.mockRestore();
      }
      expect(exit).toBe(1);
      const parsed = JSON.parse(logged.join('\n')) as { profiles: Array<{ name: string; secrets: string[] | null; notRead?: string[]; error: string | null }> };
      expect(parsed.profiles.map((p) => [p.name, p.secrets, p.notRead])).toEqual([
        ['home', ['BRAVO'], ['ALPHA']],
        ['shut', null, undefined],
        ['work', ['BRAVO'], ['ALPHA']],
      ]);
      expect(Object.keys(parsed.profiles[1])).toEqual(['name', 'backend', 'selected', 'count', 'secrets', 'error']);
      // The reason goes to stderr, so stdout stays one JSON document.
      expect(errors.join('\n')).toContain(keychainRefusalAdvice({ remote: false }));
    });
  });

  /**
   * `secret list` asks the macOS Keychain for each entry's attributes and not
   * for its value, so it cannot say that a value would be refused. It says
   * that the values were not checked, and how many. The built command runs
   * here, in a home of its own. A file loaded before it sends every start of
   * `/usr/bin/security` to the stand-in and names the platform as a Mac, so
   * the same route runs on any machine and no real Keychain is asked.
   */
  describe('an entry whose attributes are answered and whose value is not', () => {
    const CLI_FILE = path.resolve(process.cwd(), 'dist', 'cli.js');
    let preload: string;

    beforeAll(() => {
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

    beforeEach(() => {
      const configDir = path.join(homeDir, '.secretless-ai');
      fs.mkdirSync(path.join(configDir, 'store'), { recursive: true });
      fs.writeFileSync(path.join(configDir, 'store', 'keychain-index.json'), JSON.stringify(['secret/ALPHA', 'secret/BRAVO', 'secret/CHARLIE']));
      fs.writeFileSync(path.join(configDir, 'config.json'), JSON.stringify({
        backend: 'keychain',
        profiles: { home: { backend: 'keychain' }, spare: { backend: 'local' }, work: { backend: 'keychain' } },
      }));
    });

    function cli(...args: string[]): { exit: number | null; stdout: string; stderr: string } {
      return cliIn({}, ...args);
    }

    /** The same command with `extra` in its environment; a name given as undefined is taken out. */
    function cliIn(extra: Record<string, string | undefined>, ...args: string[]): { exit: number | null; stdout: string; stderr: string } {
      const env: NodeJS.ProcessEnv = { ...process.env, HOME: homeDir, USERPROFILE: homeDir, OPENA2A_TELEMETRY: 'off' };
      // The switch refuses `/usr/bin/security` by name before it is started.
      // Without the file loaded first, node ends before the command starts.
      delete env.SECRETLESS_OS_KEYCHAIN;
      for (const [name, value] of Object.entries(extra)) {
        if (value === undefined) delete env[name];
        else env[name] = value;
      }
      const res = spawnSync(process.execPath, [`--require=${preload}`, CLI_FILE, ...args], { cwd: workDir, env, encoding: 'utf-8', input: '' });
      return { exit: res.status, stdout: res.stdout, stderr: res.stderr };
    }

    const note = (count: number) => `  Values not checked: ${count}. The store was asked for names only, so an entry whose value cannot be read is listed too.\n`;
    const CHECK_ONE = "  Check one:  secretless-ai secret show '<name>'";

    describe.each([
      { route: 'the value is refused', control: { refuseValue: ['secret/BRAVO'] }, shown: 'The macOS Keychain would not return "secret/BRAVO".' },
      { route: 'the value cannot be decoded', control: { refuseEncoding: ['secret/BRAVO'] }, shown: 'Could not determine how the macOS Keychain stored "secret/BRAVO".' },
    ])('$route', ({ control, shown }) => {
      beforeEach(() => {
        standIn.set({ refuse: [], defaultKeychain: null, ...control });
      });

      it('`secret list` lists the name, says how many values were not checked, and exits 0', () => {
        const { exit, stdout, stderr } = cli('secret', 'list');
        expect(stderr).toBe('');
        expect(stdout).toContain('  3 secret(s):\n\n    ALPHA\n    BRAVO\n    CHARLIE\n');
        expect(stdout).toContain(`${note(3)}${CHECK_ONE}\n`);
        expect(exit).toBe(0);
        // The Keychain was asked for no value, so it refused nothing.
        for (const argv of standIn.calls()) expect(argv.includes('-w') || argv.includes('-g')).toBe(false);
      });

      it('`secret list --json` gives the number in the document', () => {
        const { exit, stdout } = cli('secret', 'list', '--json');
        const parsed = JSON.parse(stdout) as { count: number; valuesNotChecked?: number };
        expect(parsed.count).toBe(3);
        expect(parsed.valuesNotChecked).toBe(3);
        expect(exit).toBe(0);
      });

      it('`secret list --app` says it of every entry asked for, also when none is shown', () => {
        const { exit, stdout } = cli('secret', 'list', '--app', 'nosuch');
        expect(stdout).toContain('No stored secret has app=nosuch (3 secret(s) stored).');
        expect(stdout).toContain(note(3));
        expect(exit).toBe(0);
      });

      it('`secret list --all-profiles` says how many, and in which profiles', () => {
        const { exit, stdout, stderr } = cli('secret', 'list', '--all-profiles');
        expect(stderr).toBe('');
        expect(stdout).toContain('Profile home (keychain backend): 3 secret(s)\n    ALPHA\n    BRAVO\n    CHARLIE\n');
        expect(stdout).toContain('Profile spare (local backend): no secrets stored\n');
        expect(stdout).toContain(note(6).replace(': 6.', ': 6 (home 3, work 3).'));
        expect(stdout).toContain(`${CHECK_ONE} --profile home\n`);
        expect(exit).toBe(0);
      });

      it('`secret list --all-profiles --json` gives the number in each profile it is true of', () => {
        const { exit, stdout } = cli('secret', 'list', '--all-profiles', '--json');
        const parsed = JSON.parse(stdout) as { profiles: Array<{ name: string; valuesNotChecked?: number }> };
        expect(parsed.profiles.map((p) => [p.name, p.valuesNotChecked])).toEqual([['home', 3], ['spare', undefined], ['work', 3]]);
        expect(exit).toBe(0);
      });

      it('the command the note gives reports the entry and exits 1', () => {
        for (const args of [['BRAVO'], ['BRAVO', '--profile', 'home']]) {
          const { exit, stdout, stderr } = cli('secret', 'show', ...args);
          expect(`${stdout}${stderr}`).toContain(shown);
          expect(exit).toBe(1);
        }
      });
    });

    it('beside an entry whose attributes are refused, both numbers are given and the exit is 1', () => {
      standIn.set({ refuse: ['secret/ALPHA'], defaultKeychain: null, refuseValue: ['secret/BRAVO'] });
      const one = cli('secret', 'list');
      expect(one.stdout).toContain('  2 secret(s) read:\n\n    BRAVO\n    CHARLIE\n');
      expect(one.stdout).toContain(note(2));
      expect(one.stderr).toContain('Error: Could not read 1 entry from the keychain-macos store:');
      expect(one.exit).toBe(1);
      const all = cli('secret', 'list', '--all-profiles');
      expect(all.stdout).toContain('2 entries marked NOT READ could not be read');
      expect(all.stdout).toContain('Values not checked: 4 (home 2, work 2).');
      expect(all.exit).toBe(1);
    });

    /**
     * `-w` printed a value shaped like hex, and the `-g` call that says how
     * to read it was refused with exit 36. That refusal is the Keychain's
     * "User interaction is not allowed" like any other, so the command gives
     * the same cause and the same unlock command.
     */
    describe.each([
      { signIn: 'a remote sign-in (SSH_TTY set)', remote: true },
      { signIn: 'no remote sign-in', remote: false },
    ])('the call that says how a value is stored is refused, in $signIn', ({ remote }) => {
      const signIn = remote ? { SSH_TTY: '/dev/ttys004' } : {};
      // What the stand-in prints for `-w`, and what it would decode to.
      const HEX = Buffer.from(['stand', 'in'].join('\n')).toString('hex');

      beforeEach(() => {
        standIn.set({ refuse: [], defaultKeychain: null, refuseEncoding: ['secret/BRAVO'] });
      });

      it.each([
        { command: 'secret show', args: ['secret', 'show', 'BRAVO'] },
        { command: 'run', args: ['run', '--', process.execPath, '-e', ''] },
      ])('`$command` names the entry, gives the cause and the unlock command, and exits 1', ({ args }) => {
        const { exit, stdout, stderr } = cliIn(signIn, ...args);
        const text = `${stdout}${stderr}`;
        expect(text).toContain('Could not determine how the macOS Keychain stored "secret/BRAVO".');
        expect(text).toContain('security exit status: 36');
        expect(text).toContain(keychainRefusalAdvice({ remote }));
        expect(text.includes(REMOTE_SIGN_IN_CAUSE)).toBe(remote);
        expect(text.includes(LOCAL_CAUSE)).toBe(!remote);
        expect(text.split('\n').map((line) => line.trim())).toContain(UNLOCK_LOGIN);
        // The old advice for this entry is not printed beside the new one.
        expect(text).not.toContain('unlock the login keychain and retry');
        // Nothing of what `-w` printed, as hex or decoded.
        expect(text).not.toContain(HEX);
        expect(text).not.toContain(['stand', 'in'].join('\n'));
        expect(exit).toBe(1);
        // The `-g` call was made and refused, and nothing was unlocked.
        const calls = standIn.calls();
        expect(calls.some((argv) => argv.includes('-g') && argv.includes('secret/BRAVO'))).toBe(true);
        expect(calls.map((argv) => argv[0])).not.toContain('unlock-keychain');
      });

      // `secret get --force` and `env` print values, and the built command
      // refuses both where an agent runtime is set, as it may be where this
      // suite runs. Their own functions are run here over the same stand-in.
      it.each([
        { command: 'secret get', run: () => runSecret(['get', 'BRAVO', '--force'], { createStore, env: {} }) },
        { command: 'env', run: () => generateEnvExports({ backend: backend() }) },
      ])('`$command` gives the same cause and unlock command', async ({ run }) => {
        if (remote) process.env.SSH_TTY = '/dev/ttys004';
        index(['secret/BRAVO']);
        const { text, exit } = await printed(run);
        expect(text).toContain('Could not determine how the macOS Keychain stored "secret/BRAVO".');
        expect(text).toContain(keychainRefusalAdvice({ remote }));
        expect(text.split('\n').map((line) => line.trim())).toContain(UNLOCK_LOGIN);
        expect(text).not.toContain('unlock the login keychain and retry');
        expect(text).not.toContain(HEX);
        if (exit !== undefined) expect(exit).toBe(1);
      });
    });

    /**
     * A run with telemetry on sends an `error` event beside its `command`
     * event when the Keychain refused, and the event's name ends in a class
     * that says whether the sign-in was remote. Each event is printed with
     * OPENA2A_TELEMETRY_DEBUG=print and sent to a closed port on this
     * machine, with no proxy, so nothing leaves it.
     */
    describe('the usage events of a run the Keychain refused', () => {
      const PREFIX = '[opena2a:telemetry] ';
      const REMOTE = { SSH_CONNECTION: '192.0.2.10 50000 192.0.2.20 22' };

      function events(signIn: Record<string, string>, ...args: string[]): { exit: number | null; sent: Array<Record<string, unknown>>; text: string } {
        const extra: Record<string, string | undefined> = {
          OPENA2A_TELEMETRY_DEBUG: 'print',
          OPENA2A_TELEMETRY_URL: 'http://127.0.0.1:9/',
          ...signIn,
        };
        // Telemetry has to be on for an event to be built at all, and nothing
        // is sent while a CI or test-runner variable is set.
        for (const name of ['OPENA2A_TELEMETRY', 'DO_NOT_TRACK', ...AUTOMATED_RUN_VARIABLES, 'XDG_CONFIG_HOME', 'NODE_USE_ENV_PROXY', 'HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy']) {
          extra[name] = undefined;
        }
        const { exit, stdout, stderr } = cliIn(extra, ...args);
        const sent = stderr.split('\n').filter((l) => l.startsWith(PREFIX)).map((l) => JSON.parse(l.slice(PREFIX.length)) as Record<string, unknown>);
        return { exit, sent, text: `${stdout}${stderr}` };
      }

      const REFUSED: ReadonlyArray<{ command: string; args: string[]; name: string }> = [
        { command: 'secret set', args: ['secret', 'set', `${NAME}=${VALUE}`], name: 'secret' },
        { command: 'secret show', args: ['secret', 'show', 'BRAVO'], name: 'secret' },
        { command: 'secret list', args: ['secret', 'list'], name: 'secret' },
        { command: 'secret rm', args: ['secret', 'rm', 'BRAVO'], name: 'secret' },
        { command: 'run', args: ['run', '--', process.execPath, '-e', ''], name: 'run' },
        { command: 'backend list', args: ['backend', 'list'], name: 'backend' },
      ];

      describe.each([
        { signIn: 'a remote sign-in', env: REMOTE, errorClass: 'KEYCHAIN_REFUSED_REMOTE' },
        { signIn: 'no remote sign-in', env: {}, errorClass: 'KEYCHAIN_REFUSED_LOCAL' },
      ])('in $signIn', ({ env, errorClass }) => {
        it.each(REFUSED)('`$command` sends one error event named $name and the class', ({ args, name }) => {
          standIn.set({ refuse: ['*'], defaultKeychain: null });
          const { exit, sent, text } = events(env, ...args);
          expect(exit).toBe(1);
          expect(text).toContain(keychainRefusalAdvice({ remote: errorClass === 'KEYCHAIN_REFUSED_REMOTE' }));
          const errors = sent.filter((e) => e.event === 'error');
          expect(errors).toHaveLength(1);
          expect(errors[0]).toMatchObject({ event: 'error', name: `${name}:${errorClass}`, success: false });
          // The error event has the fields every event has, and no other.
          expect(Object.keys(errors[0]).sort()).toEqual(['event', 'install_id', 'name', 'node_major', 'platform', 'success', 'tool', 'version']);
          // No entry name and no value in anything sent.
          const all = JSON.stringify(sent);
          expect(all).not.toContain(VALUE);
          expect(all).not.toContain(NAME);
          expect(all).not.toContain('BRAVO');
        });
      });

      it('a command that prints the refusal and returns still sends its command event as before', () => {
        standIn.set({ refuse: ['*'], defaultKeychain: null });
        const { exit, sent } = events(REMOTE, 'secret', 'list');
        expect(exit).toBe(1);
        expect(sent.map((e) => [e.event, e.name])).toEqual([['command', 'secret'], ['error', 'secret:KEYCHAIN_REFUSED_REMOTE']]);
        expect(sent[0]).toMatchObject({ success: true });
      });

      it('the refused call that says how a value is stored is counted too', () => {
        standIn.set({ refuse: [], defaultKeychain: null, refuseEncoding: ['secret/BRAVO'] });
        const { exit, sent } = events(REMOTE, 'secret', 'show', 'BRAVO');
        expect(exit).toBe(1);
        expect(sent.filter((e) => e.event === 'error').map((e) => e.name)).toEqual(['secret:KEYCHAIN_REFUSED_REMOTE']);
      });

      it('CONTROL: where the Keychain answers, a remote sign-in sends the command event and no error event', () => {
        standIn.set({ refuse: [], defaultKeychain: null });
        const { exit, sent } = events(REMOTE, 'secret', 'list');
        expect(exit).toBe(0);
        expect(sent.map((e) => [e.event, e.name])).toEqual([['command', 'secret']]);
      });

      it('CONTROL: with telemetry off nothing is built, whatever the Keychain says', () => {
        standIn.set({ refuse: ['*'], defaultKeychain: null });
        const { exit, stderr } = cliIn({ ...REMOTE, OPENA2A_TELEMETRY_DEBUG: 'print', OPENA2A_TELEMETRY_URL: 'http://127.0.0.1:9/' }, 'secret', 'list');
        expect(exit).toBe(1);
        expect(stderr).not.toContain(PREFIX);
      });
    });

    it('CONTROL: a store that is read with its values, or holds nothing, prints no such line', () => {
      standIn.set({ refuse: [], defaultKeychain: null });
      expect(cli('secret', 'list', '--profile', 'spare').stdout).not.toContain('Values not checked');
      fs.writeFileSync(path.join(homeDir, '.secretless-ai', 'store', 'keychain-index.json'), '[]');
      const { exit, stdout } = cli('secret', 'list');
      expect(stdout).toContain('No secrets stored.');
      expect(stdout).not.toContain('Values not checked');
      expect(exit).toBe(0);
    });
  });

  /**
   * SECRETLESS_OS_KEYCHAIN=off refuses the store as a whole. It is not one
   * entry that could not be read: `secret list` prints that refusal as `run`
   * and `secret show` do, on macOS and on Linux, whichever keychain backend
   * the machine has.
   */
  describe('a refusal of the whole store is not counted entry by entry', () => {
    it.each([
      { name: 'keychain-macos', make: (dir: string) => new MacOSKeychainBackend({ storeDir: dir }) },
      { name: 'keychain-linux', make: (dir: string) => new LinuxKeychainBackend({ storeDir: dir }) },
    ])('$name: `secret list` under SECRETLESS_OS_KEYCHAIN=off prints the switch refusal whole', async ({ make }) => {
      expect(process.env.SECRETLESS_OS_KEYCHAIN, 'vitest.config.ts sets the switch').toBe('off');
      index(['secret/ALPHA', 'secret/BRAVO']);
      await expect(make(storeDir).listEntryKeys('secret')).rejects.toBeInstanceOf(OsKeychainRefusedError);

      const { text, exit } = await printed(() => runSecret(['list'], { createStore: () => new SecretStore({ backend: make(storeDir) }) }));
      expect(exit).toBe(1);
      expect(text).toMatch(/^\n {2}Error: \S+ was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process\./);
      expect(text).toContain('  Fix:     unset SECRETLESS_OS_KEYCHAIN\n');
      expect(text).not.toContain('Could not read');
    });
  });

  it('keychain-linux: `secret list` names every entry the keyring would not answer for and exits 1 with the count', async () => {
    const recorder = makeSecretToolRecorder();
    try {
      index(['secret/ALPHA', 'secret/BRAVO']);
      recorder.setMode({ kind: 'fail', status: 1, stderr: 'secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY\n' });
      const linux = () => new LinuxKeychainBackend({ storeDir }, { secretToolProgram: recorder.program, childTimeoutMs: 20_000 });
      const { text, exit } = await printed(() => runSecret(['list'], { createStore: () => new SecretStore({ backend: linux() }) }));
      expect(exit).toBe(1);
      expect(text).toContain('Error: Could not read 2 entries from the keychain-linux store:');
      expect(text).toMatch(/store:\n\n {4}ALPHA\n {4}BRAVO\n/);
      // Both were asked: the listing did not stop at the first.
      const asked = recorder.calls().filter((call) => call.argv[0] === 'lookup').map((call) => call.argv[call.argv.indexOf('account') + 1]);
      expect(asked).toEqual(['secret/ALPHA', 'secret/BRAVO']);
      // A Linux keyring is not a macOS Keychain: the SSH text is not given for it.
      expect(text).not.toContain('security unlock-keychain');
    } finally {
      recorder.cleanup();
    }
  });

  describe('`doctor`', () => {
    const remoteEnv = { SSH_CONNECTION: '192.0.2.10 50000 192.0.2.20 22' };

    it('reports a remote sign-in whose login keychain does not answer, with the same command', () => {
      const finding = remoteKeychainFinding({
        platform: 'darwin',
        env: remoteEnv,
        usesKeychain: () => true,
        securityProgram: standIn.program,
      });
      expect(finding).not.toBeNull();
      expect(finding!.message).toContain(DOCTOR_REMOTE_KEYCHAIN_TITLE);
      expect(finding!.message).toContain('signed in over SSH and the login keychain does not answer');
      expect(finding!.fix).toContain(UNLOCK_LOGIN);
      expect(finding!.fix!.startsWith(unlockKeychainCommand(null))).toBe(true);
      // It asked whether the keychain answers, and unlocked nothing.
      const subcommands = standIn.calls().map((argv) => argv[0]);
      expect(subcommands).toEqual(['default-keychain', 'show-keychain-info']);
      expect(subcommands).not.toContain('unlock-keychain');
    });

    it('says nothing when the sign-in is not remote, the keychain answers, the store is not the Keychain, or the machine is not a Mac', () => {
      const refused = () => ({ refused: true, defaultKeychain: null });
      expect(remoteKeychainFinding({ platform: 'darwin', env: {}, usesKeychain: () => true, probe: refused })).toBeNull();
      expect(remoteKeychainFinding({ platform: 'darwin', env: remoteEnv, usesKeychain: () => true, probe: () => ({ refused: false, defaultKeychain: null }) })).toBeNull();
      expect(remoteKeychainFinding({ platform: 'darwin', env: remoteEnv, usesKeychain: () => false, probe: refused })).toBeNull();
      expect(remoteKeychainFinding({ platform: 'linux', env: remoteEnv, usesKeychain: () => true, probe: refused })).toBeNull();
      // The keychain answers the stand-in's `show-keychain-info`: nothing to report.
      standIn.set({ refuse: [], defaultKeychain: null });
      expect(remoteKeychainFinding({ platform: 'darwin', env: remoteEnv, usesKeychain: () => true, securityProgram: standIn.program })).toBeNull();
    });

    it('asks when the config names the keychain or names no backend, which on a Mac is the keychain, and not when it names another', () => {
      const savedHome = process.env.HOME;
      const home = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-ssh-home-'));
      const refused = () => ({ refused: true, defaultKeychain: null });
      const ask = () => remoteKeychainFinding({ platform: 'darwin', env: remoteEnv, probe: refused });
      const configure = (backend: string) => {
        fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
        fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), JSON.stringify({ backend }));
      };
      try {
        process.env.HOME = home;
        // No backend configured: the measured case.
        expect(ask()).not.toBeNull();
        configure('keychain');
        expect(ask()).not.toBeNull();
        configure('local');
        expect(ask()).toBeNull();
      } finally {
        if (savedHome === undefined) delete process.env.HOME;
        else process.env.HOME = savedHome;
        fs.rmSync(home, { recursive: true, force: true });
      }
    });
  });
});
