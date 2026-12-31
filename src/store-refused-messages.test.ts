// Every command that reads stored secrets says so when the store refuses to be
// read. "No secrets" over a store that is there and cannot be decrypted makes a
// person think their secrets are gone, and enter them again.
//
// How the list was drawn. Each `case` of `dispatch` in src/cli.ts was followed
// into the file it routes to, and a command is here when that path opens the
// store: `new SecretStore`, `new McpVault` or `createBackend` in src/run.ts,
// env.ts, env-import.ts, bundle-transfer.ts, manifest.ts, setup.ts,
// vault-core.ts (`vault migrate`), watch.ts, mcp/protect.ts, broker/resolver.ts
// and src/commands/{backend,core,mcp,scope,secrets,transcript}.ts. A form that
// takes another path to the store has a case of its own (`run` and `run
// --only`). `status` opens no store: it reads the backend's name and the names
// recorded as exposed, and is held here because it reports on the setup as a
// whole. The first test fails when the CLI gains a command that is neither
// covered here nor named in NOT_COVERED with the reason.
//
// Four are left out, since other tests hold them or will: `warm`, `secret list`
// with its flags, the prompt check (`hook --check-prompt`) and
// `git-credential`. Not the CLI's dispatch, so not here: the `secretless-mcp`
// program. The `vault` commands other than `migrate` read the identity vault,
// which is another store.
//
// How the store is made to refuse. The test of `warm` puts a stand-in in the
// place of the store inside its own process, which cannot reach a separate
// process of the built CLI. Here one byte of each encrypted store file in the
// temporary home is changed: the file is authenticated (AES-256-GCM), so every
// read of it is refused. No file of this machine's own home is read, the OS
// keychain is off, and PATH names an empty folder, so no other program (`op`,
// `gcloud`, the desktop notifier of `watch`) is started.
//
// An expected failure (`it.fails`) is a command that does not yet say it. Its
// comment names the line that decides the message. When the command is
// corrected the case fails, and `it.fails` becomes `it`.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, type ChildProcess } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { VERBS } from './argv';

const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'dist', 'cli.js');
const CHILD_TIMEOUT_MS = 60_000;
const SETUP_TIMEOUT_MS = 240_000;
const STARTED = 'Press Ctrl+C to stop.';

const WORD_NAME = 'REFUSED_WORD';
const KEY_NAME = 'REFUSED_KEY';
const MCP_NAME = 'REFUSED_MCP_TOKEN';
// Made when the test runs. The second has the form of a provider's key, so
// `clean` and `watch` redact it and then compare it with the stored values.
const random = (): string => crypto.randomBytes(48).toString('hex');
const WORD_VALUE = ['plain', 'word', random().slice(0, 16)].join('-');
const KEY_VALUE = [['sk', 'ant', 'api03'].join('-'), random().slice(0, 93)].join('-') + 'AA';
const MCP_VALUE = ['mcp', 'word', random().slice(0, 24)].join('-');
const IMPORTED_VALUE = ['imported', 'word', random().slice(0, 16)].join('-');
const PASSPHRASE = ['a', 'made', 'up', 'phrase', random().slice(0, 16)].join(' ');
const VALUES = [WORD_VALUE, KEY_VALUE, MCP_VALUE, IMPORTED_VALUE];

/** The store said it could not be read, in the tool's own words. */
const SAYS_REFUSED = /store could not be (?:decrypted|read)/i;
/** The ways the tool says that nothing is stored, or that a name is not. */
const SAYS_EMPTY = [
  /\bno (?:stored )?(?:secrets?|entries|keys) (?:are |is )?(?:found|stored|to purge|to migrate)/i,
  /\bstore is empty\b/i,
  /\bnothing (?:is )?stored\b/i,
  /\b(?:secret|credential)s?\b[^\n]*\bnot (?:found|stored)\b/i,
  /\bnot stored on this machine\b/i,
  /\bmissing secrets?\b/i,
  /\b0 (?:secrets|secret\(s\)|entries)(?! imported)/i,
];
const emptyClaims = (output: string): string[] =>
  output.split('\n').filter((line) => SAYS_EMPTY.some((pattern) => pattern.test(line)));

interface Finished { code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }
const outputOf = (r: Finished): string => `${r.stdout}\n${r.stderr}`;
const report = (r: Finished): string => `exit ${r.code ?? r.signal}\n${outputOf(r)}`;

/**
 * The folder the temporary homes are made in: the system's own, or /tmp where
 * that one is so long that the broker's socket, which is in the home, would
 * pass the 104 bytes macOS allows a socket path.
 */
function temporaryRoot(): string {
  const socket = path.join(os.tmpdir(), 'slrm-XXXXXX', '.secretless-ai', 'broker.sock');
  return process.platform === 'win32' || Buffer.byteLength(socket) < 104 ? os.tmpdir() : '/tmp';
}

/** A temporary home with a project folder in it, and the CLI run inside them. */
class Sandbox {
  readonly home = fs.mkdtempSync(path.join(temporaryRoot(), 'slrm-'));
  readonly project = path.join(this.home, 'project');
  private readonly children: ChildProcess[] = [];

  constructor() {
    fs.mkdirSync(this.project);
    fs.mkdirSync(path.join(this.home, 'no-programs'));
  }

  file(...parts: string[]): string {
    const file = path.join(this.home, ...parts);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    return file;
  }

  start(args: string[], extraEnv: NodeJS.ProcessEnv = {}, nodeFlags: string[] = []): { child: ChildProcess; out: Finished; ended: Promise<Finished> } {
    // Built from nothing: no setting, credential or agent variable of the
    // machine reaches the command.
    const child = spawn(process.execPath, [...nodeFlags, CLI_PATH, ...args], {
      cwd: this.project,
      env: {
        HOME: this.home,
        USERPROFILE: this.home,
        USER: 'refused-store-test',
        SHELL: '/bin/zsh',
        PATH: path.join(this.home, 'no-programs'),
        SECRETLESS_OS_KEYCHAIN: 'off',
        OPENA2A_TELEMETRY: 'off',
        ...extraEnv,
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.children.push(child);
    const out: Finished = { code: null, signal: null, stdout: '', stderr: '' };
    child.stdout!.on('data', (chunk) => { out.stdout += String(chunk); });
    child.stderr!.on('data', (chunk) => { out.stderr += String(chunk); });
    child.stdin!.on('error', () => {}); // It may exit without reading its input.
    const ended = new Promise<Finished>((resolve, reject) => {
      child.on('error', reject);
      child.on('close', (code, signal) => resolve(Object.assign(out, { code, signal })));
    });
    return { child, out, ended };
  }

  async run(args: string[], options: { input?: string; env?: NodeJS.ProcessEnv } = {}): Promise<Finished> {
    const { child, ended } = this.start(args, options.env);
    child.stdin!.end(options.input ?? '');
    const timer = setTimeout(() => child.kill('SIGKILL'), CHILD_TIMEOUT_MS);
    try {
      return await ended;
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Starts a command that runs until it is ended, hands it to `use` once it
   * says it is running, and ends it with SIGTERM.
   */
  async runUntil(args: string[], use: (out: Finished) => Promise<void>, nodeFlags?: string[]): Promise<Finished> {
    const { child, out, ended } = this.start(args, {}, nodeFlags);
    child.stdin!.end();
    try {
      await until(() => out.stdout.includes(STARTED) || child.exitCode !== null, () => report(out));
      expect(child.exitCode, report(out)).toBeNull();
      await use(out);
      child.kill('SIGTERM');
      await until(() => child.exitCode !== null || child.signalCode !== null, () => report(out));
      return await ended;
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    }
  }

  remove(): void {
    for (const child of this.children) {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    }
    fs.rmSync(this.home, { recursive: true, force: true });
  }
}

const sleep = (ms: number): Promise<void> => new Promise((resolve) => { setTimeout(resolve, ms); });

async function until(done: () => boolean, describeState: () => string): Promise<void> {
  const deadline = Date.now() + CHILD_TIMEOUT_MS;
  while (!done()) {
    if (Date.now() > deadline) throw new Error(`not within ${CHILD_TIMEOUT_MS / 1000} s:\n${describeState()}`);
    await sleep(50);
  }
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as net.AddressInfo;
      server.close(() => resolve(port));
    });
  });
}

let box: Sandbox;
/** Answers as a Vault that is up and holds nothing: the other store of `secret sync`, `push` and `migrate`. */
let vaultStandIn: http.Server;
let vaultEnv: NodeJS.ProcessEnv;

const STORES = ['store', 'mcp-vault'] as const;
const storeFile = (store: typeof STORES[number]): string => path.join(box.home, '.secretless-ai', store, 'secrets.enc');
const whole = new Map<string, Buffer>();

/** Writes each store file as it was, with its last byte changed. */
function damage(): void {
  for (const store of STORES) {
    const bytes = Buffer.from(whole.get(store)!);
    bytes[bytes.length - 1] ^= 0xff;
    fs.writeFileSync(storeFile(store), bytes);
  }
}

/** One line of a Claude Code transcript that holds the stored key. */
const transcriptLine = (): string =>
  `${JSON.stringify({ type: 'user', message: { role: 'user', content: `the key is ${KEY_VALUE}` } })}\n`;

const bundle = (): string => path.join(box.home, 'before.secretless-bundle');

/** Asks a running broker for the stored word, and adds its answer to the output. */
async function askBroker(): Promise<Finished> {
  const port = await freePort();
  return box.runUntil(['broker', 'start', '--port', String(port)], async (out) => {
    const token = fs.readFileSync(path.join(box.home, '.secretless-ai', 'broker.token'), 'utf-8');
    const answer = await fetch(`http://127.0.0.1:${port}/resolve`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ agentId: 'refused-store-agent', credentialName: WORD_NAME }),
    });
    out.stdout += `\nHTTP ${answer.status} ${await answer.text()}\n`;
  });
}

/** What docs/exit-codes.md gives: the code, and the words of the page that give it. */
interface PageCode { code: number; line: string }
/** The page's meaning of 1, for a command that did none of its work. */
const WORK_NOT_DONE: PageCode = {
  code: 1,
  line: '| `1` | The command ran and the answer is a failure: a credential was found, a part was not read, a check did not pass, or the work was not done.',
};

/**
 * Loaded into `watch start` before the CLI: `fs.watch` reports each new file
 * by listing the folder. A machine that closes file events to a process, as a
 * sandbox may, gives the watcher none. All that follows the event is the CLI's.
 */
const POLL_FOR_FILES = `
const fs = require('fs');
fs.watch = (dir, options, onEvent) => {
  const list = () => fs.readdirSync(dir, { recursive: true }).map(String);
  const seen = new Set(list());
  const timer = setInterval(() => {
    for (const name of list()) if (!seen.has(name)) { seen.add(name); onEvent('rename', name); }
  }, 100);
  return { close: () => clearInterval(timer), on: () => {} };
};
`;

interface Case {
  /** The command as typed, for the test's name. Its first word is the command covered. */
  command: string;
  run: () => Promise<Finished>;
  /** Absent where the page names no code for the command over a store it could not read. */
  exit?: PageCode;
  /** Set to `it.fails` where the command does not yet say it. */
  says?: typeof it.fails;
}

const cli = (args: string[], options?: Parameters<Sandbox['run']>[1]) => () => box.run(args, options);
const child = [process.execPath, '-e', "process.stdout.write('child started')"];

const CASES: Case[] = [
  { command: 'run', run: cli(['run', '--', ...child]), exit: WORK_NOT_DONE },
  { command: 'run --only', run: cli(['run', '--only', WORD_NAME, '--', ...child]), exit: WORK_NOT_DONE },
  { command: 'env', run: cli(['env']), exit: WORK_NOT_DONE },
  { command: 'env --only', run: cli(['env', '--only', WORD_NAME]), exit: WORK_NOT_DONE },
  // `status` exits 0 and does not mention the store. src/commands/core.ts:1999
  // (`if (unsupported)`) adds the "secret store not read" row for a backend
  // this version does not implement, and for no other store it cannot read.
  { command: 'status', run: cli(['status']), says: it.fails },
  // The same in JSON: `status` in src/status.ts:472 opens no store, and no
  // field of the document says whether it can be read.
  { command: 'status --json', run: cli(['status', '--json']), says: it.fails },
  {
    command: 'doctor',
    run: cli(['doctor']),
    exit: { code: 0, line: '| `0` | No key was found, and the secret store could not be read' },
  },
  // The page gives `clean`, `mcp-status` and `mcp-unprotect` no code for this
  // state. Each does the rest of its work, says what it could not read, and
  // exits 0.
  { command: 'clean', run: cli(['clean']) },
  {
    command: 'watch start',
    run: () => {
      const preload = box.file('poll.cjs');
      fs.writeFileSync(preload, POLL_FOR_FILES);
      return box.runUntil(['watch', 'start'], async (out) => {
        fs.writeFileSync(box.file('.claude', 'projects', 'demo', 'watched.jsonl'), transcriptLine());
        // Its last line for a redacted value is the one on the stored secrets.
        await until(() => /stored secret.*\n/i.test(out.stderr), () => report(out));
      }, [`--require=${preload}`]);
    },
    exit: { code: 0, line: '| `secretless-ai watch start` | `0` | The watcher ran until `SIGINT` (Ctrl+C) or `SIGTERM` ended it.' },
  },
  { command: 'protect-mcp', run: cli(['protect-mcp']), exit: WORK_NOT_DONE },
  { command: 'mcp-status', run: cli(['mcp-status']) },
  { command: 'backend list', run: cli(['backend', 'list']), exit: WORK_NOT_DONE },
  { command: 'backend purge', run: cli(['backend', 'purge', '--yes']), exit: WORK_NOT_DONE },
  { command: 'migrate', run: () => box.run(['migrate', '--from', 'local', '--to', 'vault'], { env: vaultEnv }), exit: WORK_NOT_DONE },
  { command: 'secret get', run: cli(['secret', 'get', WORD_NAME, '--force']), exit: WORK_NOT_DONE },
  { command: 'secret show', run: cli(['secret', 'show', WORD_NAME]), exit: WORK_NOT_DONE },
  { command: 'secret set', run: cli(['secret', 'set', WORD_NAME], { input: IMPORTED_VALUE }), exit: WORK_NOT_DONE },
  { command: 'secret rm', run: cli(['secret', 'rm', WORD_NAME]), exit: WORK_NOT_DONE },
  { command: 'secret exposed', run: cli(['secret', 'exposed', WORD_NAME, '--where', 'a test']), exit: WORK_NOT_DONE },
  { command: 'secret sync', run: () => box.run(['secret', 'sync', '--from', 'vault', '--only', WORD_NAME], { env: vaultEnv }), exit: WORK_NOT_DONE },
  { command: 'secret push', run: () => box.run(['secret', 'push', WORD_NAME, '--to', 'vault'], { env: vaultEnv }), exit: WORK_NOT_DONE },
  {
    command: 'import <file>',
    run: () => box.run(['import', '.env']),
    exit: { code: 1, line: '| `1` | A file was given, here `.env`, and the store could not be used' },
  },
  {
    command: 'import --detect',
    run: cli(['import', '--detect']),
    exit: { code: 0, line: '| `0` | `secretless-ai import --detect` found a `.env` file and could not import it' },
  },
  { command: 'import <bundle>', run: () => box.run(['import', bundle()], { env: { SECRETLESS_EXPORT_PASSPHRASE: PASSPHRASE } }), exit: WORK_NOT_DONE },
  { command: 'export', run: cli(['export', '--out', 'after.secretless-bundle'], { env: { SECRETLESS_EXPORT_PASSPHRASE: PASSPHRASE } }), exit: WORK_NOT_DONE },
  { command: 'setup', run: cli(['setup']), exit: WORK_NOT_DONE },
  { command: 'setup --check', run: cli(['setup', '--check']), exit: WORK_NOT_DONE },
  { command: 'scope discover', run: cli(['scope', 'discover', WORD_NAME]), exit: WORK_NOT_DONE },
  { command: 'scope check', run: cli(['scope', 'check', WORD_NAME]), exit: WORK_NOT_DONE },
  { command: 'vault migrate', run: cli(['vault', 'migrate']), exit: WORK_NOT_DONE },
  // The broker answers HTTP 500 "Internal error" and its output has no other
  // word on it: src/broker/server.ts:591, in the `catch` of `handleResolve`.
  {
    command: 'broker start, asked for a secret',
    run: () => askBroker(),
    exit: { code: 0, line: '| `secretless-ai broker start` | `0` | The broker ran until `SIGINT` (Ctrl+C) or `SIGTERM` ended it.' },
    says: it.fails,
  },
  // Last: it puts the MCP configuration back.
  { command: 'mcp-unprotect', run: cli(['mcp-unprotect']) },
];

/** Every other command of the CLI, and why it has no case here. */
const NOT_COVERED: Record<string, string> = {
  warm: 'left out: other tests hold it',
  hook: 'left out: --check-prompt is held by other tests, and the other forms open no store',
  'git-credential': 'left out: other tests hold it',
  init: 'opens no store',
  scan: 'opens no store',
  'scan-staged': 'opens no store',
  'scan-history': 'opens no store',
  'clean-history': 'opens no store',
  verify: 'opens no store: reads the environment and the files an AI tool loads',
  diff: 'opens no store',
  rules: 'opens no store',
  ignore: 'opens no store',
  trust: 'opens no store',
  cache: 'opens no store: reads and removes the cache file',
  'mcp-pin': 'opens no store: reads the MCP configs and writes the file of pinned programs',
  inventory: 'opens no store: reads and hashes the skills and instruction files an assistant loads',
  install: 'opens no store: registers the broker to start at login',
  telemetry: 'opens no store',
  feedback: 'opens no store',
};

beforeAll(async () => {
  vaultStandIn = http.createServer((req, res) => {
    res.writeHead(req.url === '/v1/sys/health' ? 200 : 404, { 'content-type': 'application/json' });
    res.end('{}');
  });
  await new Promise<void>((resolve) => { vaultStandIn.listen(0, '127.0.0.1', resolve); });
  vaultEnv = {
    VAULT_ADDR: `http://127.0.0.1:${(vaultStandIn.address() as net.AddressInfo).port}`,
    VAULT_TOKEN: ['stand', 'in'].join('-'),
  };

  box = new Sandbox();
  const ok = async (args: string[], options?: Parameters<Sandbox['run']>[1]): Promise<Finished> => {
    const result = await box.run(args, options);
    expect(result.code, `${args.join(' ')}: ${report(result)}`).toBe(0);
    return result;
  };
  await ok(['backend', 'set', 'local']);
  await ok(['secret', 'set', WORD_NAME], { input: WORD_VALUE });
  await ok(['secret', 'set', KEY_NAME], { input: KEY_VALUE });
  fs.writeFileSync(box.file('.cursor', 'mcp.json'), JSON.stringify({
    mcpServers: { demo: { command: 'node', args: ['server.js'], env: { [MCP_NAME]: MCP_VALUE } } },
  }));
  await ok(['protect-mcp']);
  await ok(['export', '--out', bundle()], { env: { SECRETLESS_EXPORT_PASSPHRASE: PASSPHRASE } });

  fs.writeFileSync(path.join(box.project, '.secretless'), `${WORD_NAME}\n`);
  fs.writeFileSync(path.join(box.project, '.env'), `REFUSED_IMPORT=${IMPORTED_VALUE}\n`);
  fs.writeFileSync(box.file('.claude', 'projects', 'demo', 'session.jsonl'), transcriptLine());
  fs.writeFileSync(box.file('.secretless-ai', 'scope-baselines.json'), JSON.stringify({
    baselines: { [WORD_NAME]: { credentialName: WORD_NAME, provider: 'vault', permissions: [], checkedAt: '2026-01-01T00:00:00.000Z' } },
  }));
  fs.writeFileSync(box.file('.secretless-ai', 'broker-policies.json'), JSON.stringify({
    rules: [{ id: 'refused-store', agentSelector: '*', credentialSelector: WORD_NAME, constraints: {}, effect: 'allow' }],
  }), { mode: 0o600 });

  // Both stores answer before they are damaged, so what follows is the damage.
  const read = await ok(['env']);
  expect(read.stdout.includes(WORD_VALUE) && read.stdout.includes(KEY_VALUE), 'the store answers with both values').toBe(true);
  expect((await askBroker()).stdout.includes('HTTP 200'), 'the broker answers with a value').toBe(true);
  for (const store of STORES) whole.set(store, fs.readFileSync(storeFile(store)));
}, SETUP_TIMEOUT_MS);

afterAll(async () => {
  box?.remove();
  await new Promise((resolve) => { vaultStandIn.close(resolve); });
});

it('every command of the CLI has a case here, or a reason it has none', () => {
  const covered = new Set(CASES.map((c) => c.command.split(' ')[0]));
  expect(Object.keys(VERBS).filter((verb) => !covered.has(verb) && !(verb in NOT_COVERED))).toEqual([]);
  expect(Object.keys(NOT_COVERED).filter((verb) => covered.has(verb) || !(verb in VERBS))).toEqual([]);
});

// Without this, a phrase SAYS_EMPTY does not know would pass every case below.
it('what the tool prints over a store that is empty is recognised', async () => {
  const empty = new Sandbox();
  try {
    expect((await empty.run(['backend', 'set', 'local'])).code).toBe(0);
    fs.writeFileSync(path.join(empty.project, '.secretless'), `${WORD_NAME}\n`);
    const lines: [string[], NodeJS.ProcessEnv?][] = [
      [['run', '--', ...child]],
      [['run', '--only', WORD_NAME, '--', ...child]],
      [['env', '--only', WORD_NAME]],
      [['doctor']],
      [['backend', 'list']],
      [['backend', 'purge', '--yes']],
      [['secret', 'get', WORD_NAME, '--force']],
      [['secret', 'show', WORD_NAME]],
      [['secret', 'rm', WORD_NAME]],
      [['secret', 'push', WORD_NAME, '--to', 'vault'], vaultEnv],
      [['secret', 'sync', '--from', 'vault', '--only', WORD_NAME], vaultEnv],
      [['export', '--out', 'x.secretless-bundle'], { SECRETLESS_EXPORT_PASSPHRASE: PASSPHRASE }],
      [['setup', '--check']],
      [['scope', 'discover', WORD_NAME]],
      [['vault', 'migrate']],
      [['migrate', '--from', 'local', '--to', 'vault'], vaultEnv],
    ];
    for (const [args, env] of lines) {
      const result = await empty.run(args, { env });
      expect(emptyClaims(outputOf(result)), `${args.join(' ')}: ${report(result)}`).not.toEqual([]);
      expect(outputOf(result)).not.toMatch(SAYS_REFUSED);
    }
  } finally {
    empty.remove();
  }
}, SETUP_TIMEOUT_MS);

describe.each(CASES)('$command, over a store that refuses to be read', (c) => {
  let result: Finished;
  // Here and not in a test: a command that could not be run at all fails the
  // suite, and is never taken for one of the expected failures.
  beforeAll(async () => {
    damage();
    result = await c.run();
  }, SETUP_TIMEOUT_MS);

  (c.says ?? it)('says that the store could not be read', () => {
    expect(outputOf(result)).toMatch(SAYS_REFUSED);
  });

  it('never says that nothing is stored', () => {
    expect(emptyClaims(outputOf(result))).toEqual([]);
  });

  it('prints no stored value', () => {
    // A boolean, so that a failure does not print the value either.
    expect(VALUES.some((value) => outputOf(result).includes(value))).toBe(false);
  });

  it(c.exit ? `exits ${c.exit.code}, as docs/exit-codes.md gives it` : 'ends by itself, and not as a refused command line', () => {
    if (!c.exit) {
      expect([0, 1], report(result)).toContain(result.code);
      return;
    }
    expect(fs.readFileSync(path.join(ROOT, 'docs', 'exit-codes.md'), 'utf-8')).toContain(c.exit.line);
    expect(result.code, report(result)).toBe(c.exit.code);
  });
});
