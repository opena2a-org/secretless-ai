// Who may read what the tool writes under the person's home directory. TABLE
// below is every file and folder the source creates outside the project, under
// HOME or the XDG config folder: the command that writes it, what it holds,
// and how it is checked here, or why it is not.
//
// A file that holds a secret's value in any form, a secret's name, a token, a
// key, a grant or a record of use has to give the group and others nothing,
// and the folder the tool makes for it has to be 0700. The commands run under
// umask 000, where a file created with no mode of its own comes out readable
// and writable by everyone, and then once more over the same files opened to
// 0666. Under the usual umask, 022, what comes out open here is readable by
// everyone.
//
// A file that is the person's own, such as a shell profile, keeps the mode it
// had. Two kinds of file that other programs make are held to owner-only all the
// same, because the tool narrows them when it writes them: an AI tool's MCP
// config, which `mcp-unprotect` puts secrets back into, and a transcript.
//
// An outcome of 'open' in TABLE is a fault the product has today. Its case is
// an expected failure (`it.fails`), and the comment above the row names the
// source line that writes the file. Whoever closes the fault changes 'open' to
// 'owner-only': until then the case fails, because it no longer fails.
//
// Held elsewhere, and not repeated:
// - file-store-modes.test.ts: the encrypted file store;
// - bundle-file-modes.test.ts: the bundle `export --out` writes.
//
// Every command is the built CLI as a process of its own, against a temporary
// home and project, with the OS keychain off, no variable inherited, and
// stand-ins first on PATH for each program of the machine that could ask the
// person something or read a credential.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { githubToken, literalValue } from './mcp-env-secret.test-support';
import { HOME_SOCKET_BYTES, makeSocketFolder } from './socket-folder.test-support';

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');

const CHILD_TIMEOUT_MS = 60_000;
const HOOK_TIMEOUT_MS = 240_000;

const UMASK = '000';
/** The mode a file created with no mode of its own has under that umask, and the one files are opened to. */
const OPEN_MODE = 0o666;
/** Any permission of the group or of others. */
const GROUP_OR_OTHER = 0o077;
const FOLDER_MODE = 0o700;
/** `mcp-history.jsonl` is moved aside when a line would take it past this (src/mcp/history.ts). */
const HISTORY_MAX_BYTES = 1024 * 1024;

// Made when the test runs, so no file holds one whole. None is a credential.
const NAME = 'HOME_MODES_FIRST';
const SECOND_NAME = 'HOME_MODES_SECOND';
const VALUE = literalValue(5289);
const SECOND_VALUE = literalValue(95289);
const GITHUB_SHAPED = githubToken(5289);
const SECOND_GITHUB_SHAPED = githubToken(95289);
/** The prefix by which `scope discover` takes a value for a HashiCorp Vault token. */
const VAULT_SHAPED = ['hv', 's', '.', literalValue(189)].join('');
const MADE_VALUES = [VALUE, SECOND_VALUE, GITHUB_SHAPED, SECOND_GITHUB_SHAPED, VAULT_SHAPED];

// @opena2a/aim-core, which the `vault` commands need, is an optional dependency.
let aimCoreAvailable = false;
try {
  require.resolve('@opena2a/aim-core');
  aimCoreAvailable = true;
} catch {
  // Not installed: the `vault` run is skipped.
}

const octal = (mode: number): string => (mode & 0o777).toString(8).padStart(3, '0');

// ── The machine a run has ──────────────────────────────────────────

interface Box {
  root: string;
  home: string;
  project: string;
  /** What the test itself put under the home, by path from it: a file's content, or null for a folder. */
  placed: Map<string, string | null>;
  /** Runs the built CLI under the umask, and fails unless it ends with `code` (0 unless given). */
  cli(args: string[], options?: RunOptions): void;
  /** Runs node under the umask, the same way. */
  node(args: string[], options?: RunOptions): void;
  /** Puts a file under the home, with exactly this mode. */
  place(file: string, content: string, mode: number): void;
  read(file: string): string;
}

interface RunOptions { stdin?: string; env?: Record<string, string>; code?: number }

function makeBox(): Box {
  // `broker start` refuses a HOME too long for broker.sock before it writes the files the rows read.
  const root = fs.realpathSync(makeSocketFolder('sl-hm-', Buffer.byteLength('/home') + HOME_SOCKET_BYTES));
  const home = path.join(root, 'home');
  const project = path.join(root, 'project');
  const bin = path.join(root, 'bin');
  for (const dir of [home, project, bin]) fs.mkdirSync(dir);
  fs.symlinkSync(process.execPath, path.join(bin, 'node'));
  for (const program of ['security', 'secret-tool', 'op', 'bioutil', 'swiftc', 'osascript', 'notify-send', 'launchctl']) {
    fs.writeFileSync(path.join(bin, program), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  }
  const env: NodeJS.ProcessEnv = {
    PATH: `${bin}:/usr/bin:/bin:/usr/sbin:/sbin`,
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    TMPDIR: root,
    USER: 'home-modes',
    SHELL: '/bin/zsh',
    SECRETLESS_OS_KEYCHAIN: 'off',
    OPENA2A_TELEMETRY: 'off',
    GIT_CONFIG_NOSYSTEM: '1',
    NO_COLOR: '1',
  };
  const placed = new Map<string, string | null>();

  // The shell sets the umask and is then replaced by node, so the one process
  // started is node itself.
  const node = (args: string[], options: RunOptions = {}): void => {
    const ran = spawnSync('/bin/sh', ['-c', 'umask "$1"; shift; exec "$@"', 'sh', UMASK, process.execPath, ...args], {
      cwd: project,
      env: { ...env, ...options.env },
      input: options.stdin ?? '',
      encoding: 'utf-8',
      timeout: CHILD_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    });
    // What it said, without the made-up values, even if it printed one.
    const said = MADE_VALUES.reduce((text, value) => text.split(value).join('<value>'), `${ran.stdout}${ran.stderr}`);
    expect(ran.status, `${args.slice(1, 4).join(' ')}: exit ${ran.status} ${ran.signal ?? ''}\n${said}`).toBe(options.code ?? 0);
  };

  return {
    root,
    home,
    project,
    placed,
    node,
    cli: (args, options) => node([CLI_PATH, ...args], options),
    place: (file, content, mode) => {
      for (let dir = path.dirname(file); dir !== '.'; dir = path.dirname(dir)) {
        if (!fs.existsSync(path.join(home, dir))) placed.set(dir, null);
      }
      fs.mkdirSync(path.join(home, path.dirname(file)), { recursive: true, mode: FOLDER_MODE });
      fs.writeFileSync(path.join(home, file), content);
      // Set after the file is made: the suite's own umask would narrow one named above.
      fs.chmodSync(path.join(home, file), mode);
      placed.set(file, content);
    },
    read: (file) => fs.readFileSync(path.join(home, file), 'utf-8'),
  };
}

// ── The runs: the commands that write the files ────────────────────

interface Run {
  title: string;
  /** Writes each file of the run for the first time. */
  first(box: Box): void;
  /** Writes them again, once the test has opened them to 0666. */
  again?(box: Box): void;
  skip?: boolean;
}

const MCP_CONFIG = '.cursor/mcp.json';
const TRANSCRIPT = '.claude/projects/home-modes/session.jsonl';
const GRANT_FILE = '.secretless-ai/broker-grants.json';
const ASSERTION_KEY = '.secretless-ai/broker-assertion.key';
/** The file the test names in SECRETLESS_BROKER_DECISION_EVENTS, in a folder that is not there. */
const DECISION_EVENTS = 'broker-events/decisions.jsonl';
const HISTORY = '.secretless-ai/mcp-history.jsonl';

/** Adds an MCP server with one secret in its env to the config, as a person would, keeping the file's mode. */
function addMcpServer(box: Box, server: string, name: string, value: string): void {
  const program = path.join(box.root, `${server}.js`);
  fs.writeFileSync(program, 'process.exit(process.env.EXPECTED_NAME in process.env ? 0 : 3);\n');
  const file = path.join(box.home, MCP_CONFIG);
  const config = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf-8')) : { mcpServers: {} };
  config.mcpServers[server] = { command: 'node', args: [program], env: { [name]: value } };
  const text = `${JSON.stringify(config, null, 2)}\n`;
  if (fs.existsSync(file)) fs.writeFileSync(file, text);
  else box.place(MCP_CONFIG, text, OPEN_MODE);
}

/** Starts a protected server as an AI tool does: the command and arguments of its entry. It exits 0 only when handed `name`. */
function startMcpServer(box: Box, server: string, name: string): void {
  const entry = JSON.parse(box.read(MCP_CONFIG)).mcpServers[server] as { command: string; args: string[] };
  expect(path.basename(entry.command), `the entry of ${server} runs through the wrapper`).toBe('mcp-wrapper.js');
  box.node([entry.command, ...entry.args], { env: { EXPECTED_NAME: name } });
}

/** Repeats the last line of the hand-over record until one more line takes it past its bound. */
function fillHistory(box: Box): void {
  const line = `${box.read(HISTORY).trimEnd().split('\n').pop()}\n`;
  fs.appendFileSync(path.join(box.home, HISTORY), line.repeat(Math.ceil(HISTORY_MAX_BYTES / line.length)));
}

/** A program named `op` that answers as the 1Password CLI does with two items stored. */
function standInForOp(box: Box): void {
  const file = path.join(box.root, 'bin', 'op');
  fs.rmSync(file);
  fs.writeFileSync(file, `#!${process.execPath}
const [noun, verb, id] = process.argv.slice(2);
const names = ${JSON.stringify([NAME, SECOND_NAME])};
const answer = noun === 'item' && verb === 'list' ? names.map((name) => ({ id: name, title: 'secret/' + name }))
  : noun === 'item' && verb === 'get' ? { value: process.env.STAND_IN_VALUE }
  : { id: 'stand-in' };
console.log(JSON.stringify(answer));
`, { mode: 0o755 });
}

/** Answers the one request `scope discover` makes of a Vault server, in the command's own process: no port is opened. */
function standInForVaultServer(box: Box): Record<string, string> {
  const file = path.join(box.root, 'vault-answer.cjs');
  fs.writeFileSync(file, `globalThis.fetch = async (url, init) => new Response(JSON.stringify({
  data: Object.fromEntries(JSON.parse(init.body).paths.map((p) => [p, ['read']])),
}), { status: 200 });
`);
  return { NODE_OPTIONS: `--require=${file}`, VAULT_ADDR: 'http://127.0.0.1:9' };
}

/** The text of a grant file the broker's loader accepts. It names no `keyFile`, so the assertion key is the one under the home. */
function grantFileText(keyId: string): string {
  const issuer = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as { x: string };
  return JSON.stringify({
    version: 1,
    trust: {
      trustedIssuers: ['did:opena2a:authority:stand-in-issuer'],
      publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: Buffer.from(issuer.x, 'base64url').toString('hex') }],
    },
    assertion: { issuer: 'https://broker.example', keyId },
    providers: {},
    bindings: [],
  });
}

/** A grant file the broker's loader accepts, with the assertion key it names. */
function placeGrantFile(box: Box): void {
  const key = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
  box.place(ASSERTION_KEY, String(key), 0o600);
  box.place(GRANT_FILE, grantFileText('home-modes-key'), 0o600);
}

/**
 * `broker issuer export` for a grant file outside the home, written here with this key id. The
 * two files it publishes go outside the home too, so all the command leaves under the home is
 * the assertion key, its public files and the folder it makes for them.
 */
function exportIssuer(box: Box, keyId: string): void {
  const grantFile = path.join(box.root, 'broker-grants.json');
  fs.writeFileSync(grantFile, grantFileText(keyId));
  box.cli(['broker', 'issuer', 'export', '--out', path.join(box.root, 'issuer'), '--grant-file', grantFile]);
}

const connect = (box: Box, id: string): void => box.cli([
  'broker', 'connect', id, '--token-endpoint', 'https://idp.example/token', '--grant', `grant://${id}`,
  '--trust-class', 'orders:read', '--scope', 'orders.read', '--audience', 'https://api.example', '--ttl', '300',
]);

const transcriptLine = (value: string): string =>
  `${JSON.stringify({ type: 'user', message: { role: 'user', content: `it is ${value} here` } })}\n`;

const RUNS = {
  annotations: {
    title: '`secret set --description`',
    first: (box) => {
      // With no backend configured a Mac names its keychain. This names the
      // encrypted file on every platform.
      box.cli(['backend', 'set', 'local']);
      box.cli(['secret', 'set', NAME, '--description', 'made up'], { stdin: VALUE });
    },
    again: (box) => box.cli(['secret', 'set', SECOND_NAME, '--description', 'made up'], { stdin: SECOND_VALUE }),
  },
  trust: {
    title: '`trust`',
    first: (box) => {
      fs.writeFileSync(path.join(box.project, '.secretless'), 'profile: work\n');
      box.cli(['trust']);
    },
    again: (box) => {
      fs.writeFileSync(path.join(box.project, '.secretless'), 'profile: other\n');
      box.cli(['trust']);
    },
  },
  session: {
    // The stand-in for `bioutil` says there is no Touch ID, so nothing is asked.
    title: '`warm --no-broker`',
    first: (box) => box.cli(['warm', '--no-broker']),
    again: (box) => {
      // A warm session is not written again, so the one there is made unusable.
      fs.writeFileSync(path.join(box.home, '.secretless-ai/session.json'), '{}');
      box.cli(['warm', '--no-broker']);
    },
  },
  cache: {
    title: '`run --only` with the 1Password backend, answered by a stand-in for `op`',
    first: (box) => {
      standInForOp(box);
      box.cli(['backend', 'set', '1password']);
      box.cli(['run', '--only', NAME, '--', process.execPath, '-e', `process.exit(process.env.${NAME} ? 0 : 3)`], { env: { STAND_IN_VALUE: VALUE } });
    },
    again: (box) =>
      box.cli(['run', '--only', SECOND_NAME, '--', process.execPath, '-e', `process.exit(process.env.${SECOND_NAME} ? 0 : 3)`], { env: { STAND_IN_VALUE: SECOND_VALUE } }),
  },
  scope: {
    title: '`scope discover`, with the Vault server answered by a stand-in',
    first: (box) => {
      box.cli(['backend', 'set', 'local']);
      for (const name of [NAME, SECOND_NAME]) box.cli(['secret', 'set', name], { stdin: VAULT_SHAPED });
      box.cli(['scope', 'discover', NAME], { env: standInForVaultServer(box) });
    },
    again: (box) => box.cli(['scope', 'discover', SECOND_NAME], { env: standInForVaultServer(box) }),
  },
  mcp: {
    title: '`protect-mcp`, then a start of the protected server',
    first: (box) => {
      box.cli(['backend', 'set', 'local']);
      addMcpServer(box, 'one', 'ONE_API_KEY', VALUE);
      box.cli(['protect-mcp']);
      startMcpServer(box, 'one', 'ONE_API_KEY');
    },
    again: (box) => {
      // A config that was restored is backed up anew when it is protected again.
      box.cli(['mcp-unprotect']);
      addMcpServer(box, 'two', 'TWO_API_KEY', SECOND_VALUE);
      fs.chmodSync(path.join(box.home, MCP_CONFIG), OPEN_MODE);
      box.cli(['protect-mcp']);
      startMcpServer(box, 'two', 'TWO_API_KEY');
    },
  },
  mcpRestored: {
    title: '`mcp-unprotect`',
    first: (box) => {
      box.cli(['backend', 'set', 'local']);
      addMcpServer(box, 'one', 'ONE_API_KEY', VALUE);
      box.cli(['protect-mcp']);
    },
    again: (box) => box.cli(['mcp-unprotect']),
  },
  mcpHistoryFull: {
    title: 'a start of a protected server whose record is full',
    first: (box) => {
      box.cli(['backend', 'set', 'local']);
      addMcpServer(box, 'one', 'ONE_API_KEY', VALUE);
      box.cli(['protect-mcp']);
      startMcpServer(box, 'one', 'ONE_API_KEY');
      fillHistory(box);
      startMcpServer(box, 'one', 'ONE_API_KEY');
    },
    again: (box) => {
      fillHistory(box);
      startMcpServer(box, 'one', 'ONE_API_KEY');
    },
  },
  watch: {
    // With no transcript folder the watcher logs that and ends by itself.
    title: '`watch start`',
    first: (box) => box.cli(['watch', 'start'], { code: 1 }),
    again: (box) => box.cli(['watch', 'start'], { code: 1 }),
  },
  transcripts: {
    title: '`clean`',
    first: (box) => {
      box.cli(['backend', 'set', 'local']);
      box.place(TRANSCRIPT, transcriptLine(GITHUB_SHAPED), OPEN_MODE);
      box.cli(['clean']);
    },
    again: (box) => {
      fs.appendFileSync(path.join(box.home, TRANSCRIPT), `\n${transcriptLine(SECOND_GITHUB_SHAPED)}`);
      box.cli(['clean']);
    },
  },
  shellHistory: {
    title: '`clean-history`',
    first: (box) => {
      box.place('.zsh_history', `export GITHUB_TOKEN=${GITHUB_SHAPED}\n`, 0o600);
      box.cli(['clean-history']);
    },
    again: (box) => {
      fs.appendFileSync(path.join(box.home, '.zsh_history'), `export GITHUB_TOKEN=${SECOND_GITHUB_SHAPED}\n`);
      box.cli(['clean-history']);
    },
  },
  profileMade: {
    title: '`doctor --fix` with no ~/.zshenv',
    first: (box) => {
      box.place('.zshrc', `export ANTHROPIC_API_KEY=${VALUE}\n`, 0o600);
      box.cli(['doctor', '--fix']);
    },
  },
  profileKept: {
    title: '`doctor --fix` with a ~/.zshenv',
    first: (box) => {
      box.place('.zshenv', '# mine\n', 0o600);
      box.place('.zshrc', `export ANTHROPIC_API_KEY=${VALUE}\n`, 0o600);
      box.cli(['doctor', '--fix']);
    },
    again: (box) => {
      fs.appendFileSync(path.join(box.home, '.zshrc'), `export OPENAI_API_KEY=${SECOND_VALUE}\n`);
      box.cli(['doctor', '--fix']);
    },
  },
  gitConfig: {
    title: '`git-credential install`',
    first: (box) => {
      box.place('.gitconfig', '[user]\n\tname = Test\n', 0o600);
      box.cli(['git-credential', 'install', '--host', 'git.example.com', '--name', NAME]);
    },
    again: (box) => box.cli(['git-credential', 'install', '--host', 'other.example.com', '--name', NAME]),
  },
  grants: {
    title: '`broker connect`',
    first: (box) => {
      placeGrantFile(box);
      connect(box, 'orders-idp');
    },
    again: (box) => connect(box, 'billing-idp'),
  },
  assertionKey: {
    // The export loads the grant file as `broker start` does, and so makes the key, with no
    // port and no terminal.
    title: '`broker issuer export`',
    first: (box) => exportIssuer(box, 'home-modes-key'),
    again: (box) => {
      // A changed key, made the way the loader says to: the key file is removed, and the
      // grant file gives the next key a new id. The export then keeps the public key before it.
      fs.rmSync(path.join(box.home, ASSERTION_KEY));
      exportIssuer(box, 'home-modes-next-key');
      expect(fs.existsSync(path.join(box.home, `${ASSERTION_KEY}.previous.pub.json`)), 'the export kept the public key before the change').toBe(true);
    },
  },
  brokerRefused: {
    // The start opens the decision events file first, then finds that the policy file it was
    // given is not there and ends, before a key, a token or a socket exists. Nothing listens.
    title: '`broker start`, refused for a policy file that is not there',
    first: (box) => box.cli(['broker', 'start', '--policy-file', path.join(box.root, 'no-such-policy.json')], {
      env: { SECRETLESS_BROKER_DECISION_EVENTS: path.join(box.home, DECISION_EVENTS) },
      code: 1,
    }),
  },
  vault: {
    title: '`vault init` and `vault register`',
    skip: !aimCoreAvailable,
    first: (box) => {
      box.cli(['vault', 'init']);
      box.cli(['vault', 'register', 'first-service'], { stdin: VALUE });
    },
    again: (box) => box.cli(['vault', 'register', 'second-service'], { stdin: SECOND_VALUE }),
  },
} satisfies Record<string, Run>;

type RunName = keyof typeof RUNS;

// ── The table ──────────────────────────────────────────────────────

/** 'open' is a fault the product has today: its case is an expected failure. */
type Outcome = 'owner-only' | 'open';

interface Checked {
  run: RunName;
  /** The mode it is made with. Left out where the run rewrites a file that was there. */
  made?: Outcome;
  /** The mode after a write over the same file opened to 0666. Left out where no command writes it twice. */
  rewritten?: Outcome;
  /** Text the file holds in the clear, which shows that it is the file the row describes. */
  shows?: string;
}

type Row = {
  /** From the home directory. A folder ends with `/`; `<...>` stands for one name. */
  path: string;
  command: string;
  holds: string;
} & (
  | { check: Checked }
  /** The person's own file: the run leaves its mode as it was. */
  | { keepsMode: RunName }
  | { heldBy: string }
  | { leftOut: string }
);

const NEEDS_A_PORT = 'not tested: `broker start` listens on a port';
const NOT_SENSITIVE = 'not tested: it holds no secret, name of a secret, token, key, grant or record of use';
const PUBLIC_KEY = 'not tested: the key it holds is a public one, written to be given to every verifier; the private key is in the row above';

const TABLE: Row[] = [
  // ~/.secretless-ai, by the command that makes it.
  { path: '.secretless-ai/', command: '`backend set`', holds: 'the files below', check: { run: 'annotations', made: 'owner-only' } },
  { path: '.secretless-ai/', command: '`trust`', holds: 'the files below', check: { run: 'trust', made: 'owner-only' } },
  { path: '.secretless-ai/', command: '`warm`', holds: 'the files below', check: { run: 'session', made: 'owner-only' } },
  // ~/.secretless-ai made by the watcher: src/watch.ts:85, fs.mkdirSync(SECRETLESS_DIR,
  // { recursive: true }) names no mode. src/watch.ts:408, `watch install`, does the same.
  { path: '.secretless-ai/', command: '`watch start`', holds: 'the files below', check: { run: 'watch', made: 'open' } },
  { path: '.secretless-ai/', command: '`broker issuer export`', holds: 'the files below', check: { run: 'assertionKey', made: 'owner-only' } },
  { path: '.secretless-ai/', command: '`broker start`', holds: 'the files below', check: { run: 'brokerRefused', made: 'owner-only' } },

  // The encrypted file store and the exported bundle.
  { path: '.secretless-ai/store/', command: '`secret set`, `import`', holds: 'the encrypted file store', heldBy: 'file-store-modes.test.ts' },
  { path: '.secretless-ai/store/<file>', command: '`secret set`, `import`', holds: 'every secret, encrypted, the salt of its key and the names', heldBy: 'file-store-modes.test.ts' },
  { path: 'the path given to `export --out`', command: '`export --out`', holds: 'the exported secrets, encrypted', heldBy: 'bundle-file-modes.test.ts' },
  {
    path: '.secretless-ai/store/keychain-index.json', command: '`secret set` with the OS keychain', holds: 'the names of the secrets in the keychain',
    leftOut: 'not tested: it is written only after the OS keychain took a secret, and the keychain is off here',
  },

  // Settings and records of the commands on secrets.
  { path: '.secretless-ai/config.json', command: '`backend set`, `cache ttl`', holds: 'the name of the backend and the cache lifetime', leftOut: NOT_SENSITIVE },
  {
    path: '.secretless-ai/secret-annotations.json', command: '`secret set --description`', holds: 'the names of secrets, with descriptions and exposure marks',
    check: { run: 'annotations', made: 'owner-only', rewritten: 'owner-only', shows: NAME },
  },
  {
    path: '.secretless-ai/trusted-repositories.json', command: '`trust`', holds: 'which repositories may choose the store that is read: a grant',
    check: { run: 'trust', made: 'owner-only', rewritten: 'owner-only' },
  },
  // ~/.secretless-ai/session.json over an open file: src/session/session-state.ts:138,
  // fs.writeFileSync(SESSION_FILE, ..., { mode: 0o600 }) names a mode, which applies only to
  // a file it creates.
  {
    path: '.secretless-ai/session.json', command: '`warm`', holds: 'when the person signed in and for how long that counts: a grant',
    check: { run: 'session', made: 'owner-only', rewritten: 'open' },
  },
  { path: '.secretless-ai/cache/', command: 'a read from a backend that is cached', holds: 'the value cache', check: { run: 'cache', made: 'owner-only' } },
  {
    path: '.secretless-ai/cache/.secret-cache', command: 'a read from a backend that is cached', holds: 'the values of secrets, encrypted',
    check: { run: 'cache', made: 'owner-only', rewritten: 'owner-only' },
  },
  {
    path: '.secretless-ai/cache/.salt', command: 'a read from a backend that is cached', holds: 'the salt the key of the value cache is derived with',
    check: { run: 'cache', made: 'owner-only' },
  },
  {
    path: '.secretless-ai/scope-baselines.json', command: '`scope discover`, `scope reset`', holds: 'the names of secrets and what each may do',
    check: { run: 'scope', made: 'owner-only', rewritten: 'owner-only', shows: NAME },
  },

  // MCP servers.
  {
    path: '.cursor/mcp.json', command: '`protect-mcp`, in the config of each AI tool',
    holds: 'the id that lets a server have its secrets, and the values of those not moved',
    check: { run: 'mcp', rewritten: 'owner-only' },
  },
  {
    path: '.cursor/mcp.json', command: '`mcp-unprotect`, in the config of each AI tool', holds: 'the values of the secrets, in the clear again',
    check: { run: 'mcpRestored', rewritten: 'owner-only', shows: 'ONE_API_KEY' },
  },
  { path: '.secretless-ai/mcp-vault/', command: '`protect-mcp`', holds: 'the store of the MCP servers\' secrets', check: { run: 'mcp', made: 'owner-only' } },
  // ~/.secretless-ai/mcp-vault/secrets.enc and secrets.meta.json over open files:
  // src/backends/local.ts:145, fs.fchmodSync(fd, mode), gives the new file the mode of the one
  // it replaces. `replaceFile` says so of itself, so this one is a choice. The same function
  // writes ~/.secretless-ai/store, and file-store-modes.test.ts names the case as not looked at.
  {
    path: '.secretless-ai/mcp-vault/secrets.enc', command: '`protect-mcp`', holds: 'the secrets of the MCP servers, encrypted',
    check: { run: 'mcp', made: 'owner-only', rewritten: 'open' },
  },
  {
    path: '.secretless-ai/mcp-vault/secrets.meta.json', command: '`protect-mcp`', holds: 'the names of those secrets',
    check: { run: 'mcp', made: 'owner-only', rewritten: 'open', shows: 'ONE_API_KEY' },
  },
  {
    path: '.secretless-ai/mcp-vault/.salt', command: '`protect-mcp`', holds: 'the salt the key of that store is derived with',
    check: { run: 'mcp', made: 'owner-only' },
  },
  { path: '.secretless-ai/mcp-backups/', command: '`protect-mcp`', holds: 'the configs as they were', check: { run: 'mcp', made: 'owner-only' } },
  {
    path: '.secretless-ai/mcp-backups/<sha256>.json', command: '`protect-mcp`', holds: 'a config with its secrets, encrypted',
    check: { run: 'mcp', made: 'owner-only', rewritten: 'owner-only' },
  },
  {
    path: '.secretless-ai/mcp-backups/.salt', command: '`protect-mcp`', holds: 'the salt the key of the backups is derived with',
    check: { run: 'mcp', made: 'owner-only' },
  },
  { path: '.secretless-ai/mcp-backups/manifest.json', command: '`protect-mcp`', holds: 'the path of each config and of its backup', leftOut: NOT_SENSITIVE },
  {
    path: '.secretless-ai/binding-home-id', command: '`protect-mcp`', holds: 'the id the bindings of this home are made with',
    check: { run: 'mcp', made: 'owner-only' },
  },
  {
    path: '.secretless-ai/mcp-pins.json', command: '`protect-mcp`, `mcp-pin`', holds: 'the program each server may hand its secrets to: a grant',
    check: { run: 'mcp', made: 'owner-only', rewritten: 'owner-only' },
  },
  // ~/.secretless-ai/mcp-history.jsonl over an open file: src/mcp/history.ts:60, fs.openSync(file,
  // ... O_APPEND | O_CREAT ..., 0o600) names a mode, which applies only to a file it creates.
  {
    path: '.secretless-ai/mcp-history.jsonl', command: 'the start of a protected server', holds: 'which server was handed which secrets, and when: a record of use',
    check: { run: 'mcp', made: 'owner-only', rewritten: 'open', shows: 'ONE_API_KEY' },
  },
  {
    path: '.secretless-ai/mcp-history.1.jsonl', command: 'the start of a protected server, once the record is full', holds: 'the older part of that record',
    check: { run: 'mcpHistoryFull', made: 'owner-only', rewritten: 'owner-only', shows: 'ONE_API_KEY' },
  },
  { path: '.secretless-ai/mcp-history.lock', command: 'the same, while the record is moved', holds: 'nothing: it is empty, and removed at once', leftOut: NOT_SENSITIVE },
  {
    path: '.secretless-ai/bin/<file>', command: 'none: only `installWrapper`, which the package exports', holds: 'a copy of the program and its version',
    leftOut: NOT_SENSITIVE,
  },

  // The watcher, transcripts and shell history.
  // ~/.secretless-ai/watch.log: src/watch.ts:321, fs.appendFileSync(logPath, line) names no mode.
  {
    path: '.secretless-ai/watch.log', command: '`watch start`', holds: 'each redaction, with the names of stored secrets found exposed: a record of use',
    check: { run: 'watch', made: 'open', rewritten: 'open' },
  },
  { path: '.secretless-ai/watch.pid', command: '`watch start`', holds: 'a process id and the folders watched', leftOut: NOT_SENSITIVE },
  {
    path: '.claude/projects/<project>/<session>.jsonl', command: '`clean`, `watch start`', holds: 'a transcript: what `clean` redacts are values of secrets',
    check: { run: 'transcripts', rewritten: 'owner-only', shows: 'REDACTED' },
  },
  { path: '.zsh_history', command: '`clean-history`, also in ~/.bash_history', holds: 'the person\'s shell history', keepsMode: 'shellHistory' },
  // ~/.zsh_history.bak, and ~/.bash_history.bak: src/history.ts:365, fs.writeFile(backupPath,
  // content, 'utf-8') names no mode. The history it copies was 0600.
  {
    path: '.zsh_history.bak', command: '`clean-history`, also as ~/.bash_history.bak', holds: 'the history before it was redacted: values of secrets in the clear',
    check: { run: 'shellHistory', made: 'open', rewritten: 'open', shows: GITHUB_SHAPED },
  },

  // The person's own configuration.
  // ~/.zshenv where there was none: src/doctor.ts:789, fs.writeFileSync(targetPath, existing + block)
  // names no mode. The ~/.zshrc its lines come from was 0600. `init` calls the same function.
  {
    path: '.zshenv', command: '`doctor --fix`, `init`, where there was none', holds: 'the export lines copied from another profile: values of secrets in the clear',
    check: { run: 'profileMade', made: 'open', shows: VALUE },
  },
  { path: '.zshenv', command: '`doctor --fix`, `init`', holds: 'the person\'s shell profile', keepsMode: 'profileKept' },
  {
    path: 'the hook in .zshenv or .bashrc', command: '`secret set`', holds: 'a line that loads the stored secrets',
    leftOut: 'not tested: `secret set` writes it only after a yes typed on a terminal',
  },
  { path: '.gitconfig', command: '`git-credential install`, `git-credential uninstall`', holds: 'the person\'s git configuration', keepsMode: 'gitConfig' },
  { path: '.config/opena2a/', command: '`telemetry on`, `telemetry off`', holds: 'the file below', leftOut: NOT_SENSITIVE },
  { path: '.config/opena2a/telemetry.json', command: '`telemetry on`, `telemetry off`, a run with telemetry on', holds: 'whether usage is sent, and a random install id', leftOut: NOT_SENSITIVE },
  { path: '.secretless-ai/replaced/', command: '`init`', holds: 'the files below', leftOut: NOT_SENSITIVE },
  { path: '.secretless-ai/replaced/<time>-<file>', command: '`init`', holds: 'a generated hook script `init` replaced', leftOut: NOT_SENSITIVE },
  { path: '.secretless-ai/bin/secretless-touchid<suffix>', command: '`warm` on a Mac with Touch ID', holds: 'the program that asks for a fingerprint, its source and its hash', leftOut: NOT_SENSITIVE },
  { path: 'Library/LaunchAgents/<label>.plist', command: '`install`, `watch install`, on macOS', holds: 'the command that starts the broker or the watcher at login', leftOut: NOT_SENSITIVE },

  // The broker.
  { path: GRANT_FILE, command: '`broker connect`', holds: 'the grants, in a file the person wrote', keepsMode: 'grants' },
  { path: '.secretless-ai/broker.token', command: '`broker start`', holds: 'the token a caller of the broker shows', leftOut: NEEDS_A_PORT },
  { path: '.secretless-ai/broker.sock', command: '`broker start`', holds: 'the socket callers connect to', leftOut: NEEDS_A_PORT },
  { path: '.secretless-ai/broker.pid', command: '`broker start`', holds: 'a process id, the socket and the port', leftOut: NEEDS_A_PORT },
  // The assertion key and its public files are written by the grant loader. Two commands have
  // it write them under the home: `broker start` (src/broker/daemon.ts:316) and `broker issuer
  // export` (src/broker/issuer.ts:398), which needs no port. `broker connect` and `broker check`
  // load read-only and write none of them, and `broker try` keeps a key of its own in a
  // temporary folder. The key is made once (src/broker/grant-config.ts:694) and never written
  // over: a key that is there and that others can read is refused (src/broker/grant-config.ts:709).
  {
    path: ASSERTION_KEY, command: '`broker start`, `broker issuer export`', holds: 'the private key the broker signs with',
    check: { run: 'assertionKey', made: 'owner-only', shows: 'PRIVATE KEY' },
  },
  { path: `${ASSERTION_KEY}.pub.json`, command: '`broker start`, `broker issuer export`', holds: 'its public key, which is published', leftOut: PUBLIC_KEY },
  {
    path: `${ASSERTION_KEY}.previous.pub.json`, command: '`broker start`, `broker issuer export`, after the key changed', holds: 'the public key before it, which is published',
    leftOut: PUBLIC_KEY,
  },
  { path: '.secretless-ai/broker-audit.log', command: '`broker start`, also as broker-audit.log.1 to .5', holds: 'each use of a grant', leftOut: NEEDS_A_PORT },
  { path: '.secretless-ai/broker-audit.log.key', command: '`broker start`', holds: 'the key the audit log is signed with', leftOut: NEEDS_A_PORT },
  { path: '.secretless-ai/broker-audit.log.pub', command: '`broker start`', holds: 'its public key', leftOut: NEEDS_A_PORT },
  // The decision events file is the one SECRETLESS_BROKER_DECISION_EVENTS names. A start makes
  // it, empty, and a folder for it (src/broker/decision-events.ts:122) before a key, a token or
  // a socket exists, so a start that is then refused makes them with no port, and that is what
  // is checked. Its lines are appended by a broker that listens
  // (src/broker/decision-events.ts:155): not tested.
  { path: 'broker-events/', command: '`broker start`, for the file SECRETLESS_BROKER_DECISION_EVENTS names', holds: 'the file below', check: { run: 'brokerRefused', made: 'owner-only' } },
  {
    path: DECISION_EVENTS, command: '`broker start`, at the path SECRETLESS_BROKER_DECISION_EVENTS names', holds: 'each decision on a call: a record of use',
    check: { run: 'brokerRefused', made: 'owner-only' },
  },
  { path: '.secretless-ai/broker.log', command: 'launchd, for the broker `install` sets up, also as broker.error.log', holds: 'what the broker prints', leftOut: NEEDS_A_PORT },
  { path: 'the folder given to `broker issuer export`', command: '`broker issuer export`', holds: 'two public files for a web server', leftOut: NOT_SENSITIVE },

  // The identity vault, written for the tool by its dependency @opena2a/aim-core 0.2.0.
  // ~/.aim: node_modules/@opena2a/aim-core/dist/vault/store.js:83, fs.mkdirSync(this.vaultDir,
  // { recursive: true }) names no mode, and only ~/.aim/vault is narrowed after it. Called from
  // `store.init` in src/vault-core.ts:436.
  { path: '.aim/', command: '`vault init`', holds: 'the folder below', check: { run: 'vault', made: 'open' } },
  { path: '.aim/vault/', command: '`vault init`', holds: 'the files below', check: { run: 'vault', made: 'owner-only' } },
  {
    path: '.aim/vault/vault.enc', command: '`vault init`, `vault register`', holds: 'the credentials of the vault, encrypted',
    check: { run: 'vault', made: 'owner-only', rewritten: 'owner-only', shows: 'first-service' },
  },
  {
    path: '.aim/vault/namespaces.json', command: '`vault register`', holds: 'the names of the credentials and who may use each: grants',
    check: { run: 'vault', made: 'owner-only', rewritten: 'owner-only', shows: 'first-service' },
  },
  // ~/.aim/vault/vault-audit.jsonl: node_modules/@opena2a/aim-core/dist/vault/audit.js:96,
  // fs.appendFileSync(filePath, ..., 'utf-8') names no mode. Called first from src/vault-core.ts:438.
  {
    path: '.aim/vault/vault-audit.jsonl', command: 'every `vault` command that uses a credential', holds: 'each use of a credential, by name: a record of use',
    check: { run: 'vault', made: 'open', rewritten: 'open', shows: 'first-service' },
  },
  // ~/.opena2a and ~/.opena2a/aim-core: node_modules/@opena2a/aim-core/dist/identity.js:66,
  // fs.mkdirSync(dataDir, { recursive: true }) names no mode. Called from `createIdentity` in
  // src/vault-core.ts:423.
  { path: '.opena2a/', command: '`vault init`', holds: 'the folder below', check: { run: 'vault', made: 'open' } },
  { path: '.opena2a/aim-core/', command: '`vault init`', holds: 'the file below', check: { run: 'vault', made: 'open' } },
  {
    path: '.opena2a/aim-core/identity.json', command: '`vault init`', holds: 'the private key the vault opens with',
    check: { run: 'vault', made: 'owner-only', shows: 'secretKey' },
  },
];

// ── The checks ─────────────────────────────────────────────────────

interface Entry { path: string; mode: number; ino: number; content: string }
type Listing = Entry[];

/** Everything under the home, folders with a `/` at the end. */
function list(home: string, dir = ''): Listing {
  return fs.readdirSync(path.join(home, dir), { withFileTypes: true }).flatMap((found) => {
    const rel = path.posix.join(dir, found.name);
    const full = path.join(home, rel);
    const { mode, ino } = fs.lstatSync(full);
    if (found.isDirectory()) return [{ path: `${rel}/`, mode, ino, content: '' }, ...list(home, rel)];
    return [{ path: rel, mode, ino, content: found.isFile() ? fs.readFileSync(full, 'latin1') : '' }];
  });
}

/** Whether a path under the home is the one a row names. */
function isRow(row: Row, found: string): boolean {
  const pattern = row.path
    .split(/(<[^>]+>)/)
    .map((part) => (part === '<sha256>' ? '[0-9a-f]{64}' : /^<.+>$/.test(part) ? '[^/]+' : part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
    .join('');
  return new RegExp(`^${pattern}$`).test(found);
}

function entryOf(listing: Listing, row: Row): Entry {
  const found = listing.filter((entry) => isRow(row, entry.path));
  expect(found.map((entry) => entry.path), `~/${row.path} after the run`).toHaveLength(1);
  return found[0];
}

function expectOwnerOnly({ path: file, mode }: Entry): void {
  if (file.endsWith('/')) expect(octal(mode), `~/${file}`).toBe(octal(FOLDER_MODE));
  else expect(mode & GROUP_OR_OTHER, `~/${file} ${octal(mode)}`).toBe(0);
}

// Windows has no permission bits for the group and others: a file there takes
// its directory's access list, and `mode` says nothing about who may read it.
describe.skipIf(process.platform === 'win32')(
  `the files the tool writes under the home directory, under umask ${UMASK} (skipped on Windows, which has no such mode bits)`,
  () => {
    it('the umask reaches the commands: a file created with no mode shows it', () => {
      // Without this, every case below would pass where the umask was not set.
      const box = makeBox();
      try {
        box.node(['-e', "require('fs').writeFileSync(process.argv[1], '')", path.join(box.home, 'no-mode-named')]);
        expect(octal(list(box.home)[0].mode)).toBe(octal(OPEN_MODE));
      } finally {
        fs.rmSync(box.root, { recursive: true, force: true });
      }
    });

    it('each run is checked by a row', () => {
      const used = new Set(TABLE.map((row) => ('check' in row ? row.check.run : 'keepsMode' in row ? row.keepsMode : undefined)));
      expect(Object.keys(RUNS).filter((name) => !used.has(name as RunName))).toEqual([]);
    });

    describe.each(Object.keys(RUNS) as RunName[])('%s', (name) => {
      const run: Run = RUNS[name];
      const checked = TABLE.flatMap((row) => ('check' in row && row.check.run === name ? [{ row, check: row.check }] : []));
      const kept = TABLE.filter((row) => 'keepsMode' in row && row.keepsMode === name);

      describe.skipIf(run.skip === true)(run.title, () => {
        let box: Box;
        /** After the first writes; once the files were opened; after the writes over them. */
        let made: Listing;
        let opened: Listing;
        let rewritten: Listing;

        beforeAll(() => {
          box = makeBox();
          run.first(box);
          made = list(box.home);
          if (!run.again) return;
          for (const row of [...kept, ...checked.filter(({ check }) => check.rewritten).map(({ row: r }) => r)]) {
            fs.chmodSync(path.join(box.home, entryOf(made, row).path), OPEN_MODE);
          }
          opened = list(box.home);
          run.again(box);
          rewritten = list(box.home);
        }, HOOK_TIMEOUT_MS);

        afterAll(() => {
          if (box) fs.rmSync(box.root, { recursive: true, force: true });
        });

        it('every file and folder it left is in the table', () => {
          const unknown = [...made, ...(rewritten ?? [])]
            .map((entry) => entry.path)
            .filter((file) => !box.placed.has(file.replace(/\/$/, '')))
            .filter((file) => !TABLE.some((row) => isRow(row, file)));
          expect([...new Set(unknown)]).toEqual([]);
        });

        // A case that is expected to fail must fail for the mode alone, so
        // that the file is there, and was written again, is a case of its own.
        for (const { row, check } of checked) it(`~/${row.path} was written`, () => {
          const first = entryOf(made, row);
          if (check.rewritten) {
            const before = entryOf(opened, row);
            const after = entryOf(rewritten, row);
            expect(octal(before.mode), `~/${before.path} before it is written again`).toBe(octal(OPEN_MODE));
            expect(after.ino !== before.ino || after.content !== before.content, `~/${after.path} was written again`).toBe(true);
          }
          // Compared outside the assertion, which would print the file.
          const shown = check.shows === undefined || (check.rewritten && !check.made ? entryOf(rewritten, row) : first).content.includes(check.shows);
          expect(shown, `~/${first.path} holds what its row says`).toBe(true);
        });

        for (const { row, check } of checked) {
          const expected = (outcome: Outcome) => (outcome === 'open' ? it.fails : it);
          if (check.made) {
            expected(check.made)(`~/${row.path} is made owner-only`, () => {
              expectOwnerOnly(entryOf(made, row));
            });
          }
          if (check.rewritten) {
            expected(check.rewritten)(`~/${row.path} is owner-only after a write over a file everyone could read`, () => {
              expectOwnerOnly(entryOf(rewritten, row));
            });
          }
        }

        for (const row of kept) {
          it(`~/${row.path}, the person's own, keeps its mode: 0600, and 0666`, () => {
            const first = entryOf(made, row);
            expect(first.content !== box.placed.get(first.path), `~/${first.path} was written`).toBe(true);
            expect(octal(first.mode)).toBe('600');

            const after = entryOf(rewritten, row);
            expect(after.content !== entryOf(opened, row).content, `~/${after.path} was written again`).toBe(true);
            expect(octal(after.mode)).toBe(octal(OPEN_MODE));
          });
        }
      });
    });
  },
);
