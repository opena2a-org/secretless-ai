// No command that stores, replaces or removes a secret reports success when the
// store refuses. The next thing a person does after "Stored" or "Imported" is
// delete the .env file or the copy they had, so a success said over a refused
// write loses the secret.
//
// How the list was drawn. The callers of `store` and `delete` on a backend
// were followed back to the command that reaches them: src/secret-store.ts
// (`secret set`, `secret rm`, `secret sync`, `import`, `setup`),
// src/backends/migrate.ts (`migrate`), src/commands/backend.ts (`backend
// purge`) and src/mcp/vault.ts (`protect-mcp`, `mcp-unprotect`). `secret set
// --from-clipboard` has a case of its own, since it stores through a function
// of its own and then clears the clipboard. `secret remove` and `secret
// delete` are other names for `secret rm`, on the same `case` label. The first
// test fails when the CLI gains a command that is neither covered here nor
// named in NOT_COVERED with the reason.
//
// How the store is made to refuse. As in src/store-refused-messages.test.ts,
// which holds the commands that read: the last byte of each encrypted store
// file in the temporary home is changed. The file is authenticated
// (AES-256-GCM), so every read of it is refused, and a write reads it first.
//
// Each command is run twice from the same state, first over the store as it
// is. That run has to exit 0, change the store and say so in a line
// `successClaims` recognises. Without it, a command line that never reached
// the store, or a wording the patterns do not know, would pass every case.
// CLAIM_LINES holds the patterns to every such line of these commands, the
// ones a run here does not reach as well.
//
// An expected failure (`it.fails`) is a command that exits 0 over a store that
// refused it. Its comment names the line that decides the code. When the
// command is corrected the case fails, and `it.fails` becomes `it`.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, type ChildProcess } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { VERBS } from './argv';
import { startListening } from './broker/start-listening.test-support';

const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'dist', 'cli.js');
const CHILD_TIMEOUT_MS = 60_000;
const SETUP_TIMEOUT_MS = 240_000;

/** In the store before each command. */
const STORED_NAME = 'REFUSED_STORED';
/** In no store on this machine before the command; the Vault stand-in holds it. */
const NEW_NAME = 'REFUSED_NEW';
const ENV_NAMES = ['REFUSED_ENV_ONE', 'REFUSED_ENV_TWO'];
const BUNDLED_NAME = 'REFUSED_BUNDLED';
const MCP_NAME = 'REFUSED_MCP_TOKEN';
const UNWRAPPED_MCP_NAME = 'REFUSED_NEW_MCP_TOKEN';
const NAMES = [STORED_NAME, NEW_NAME, ...ENV_NAMES, BUNDLED_NAME, MCP_NAME, UNWRAPPED_MCP_NAME];

// Made when the test runs.
const made = (kind: string): string => [kind, 'word', crypto.randomBytes(12).toString('hex')].join('-');
const STORED_VALUE = made('stored');
const NEW_VALUE = made('new');
const ENV_VALUES = [made('first'), made('second')];
const BUNDLED_VALUE = made('bundled');
const MCP_VALUE = made('mcp');
const UNWRAPPED_MCP_VALUE = made('other');
const PASSPHRASE = ['a', 'made', 'up', 'phrase', crypto.randomBytes(8).toString('hex')].join(' ');
const VALUES = [STORED_VALUE, NEW_VALUE, ...ENV_VALUES, BUNDLED_VALUE, MCP_VALUE, UNWRAPPED_MCP_VALUE, PASSPHRASE];

/** The store said it could not be read, in the tool's own words. */
const SAYS_REFUSED = /store could not be (?:decrypted|read)/i;

const DONE = 'stored|set|imported|replaced|created|updated|copied|migrated|encrypted|removed|deleted|purged|rotated';
const NAMED = NAMES.join('|');
/** `client/server`: what `protect-mcp` and `mcp-unprotect` name where they say what they stored or deleted. */
const PAIRS = ['cursor/demo', 'cursor/added'];
const NAMED_OR_PAIR = [...NAMES, ...PAIRS].join('|');
const SAYS_DONE = [
  // `Stored: NAME`, `created  NAME`, `Deleted from the store: client/server`.
  new RegExp(`\\b(?:${DONE})\\b.*\\b(?:${NAMED_OR_PAIR})\\b`, 'i'),
  // `NAME (encrypted)`. Not a pair: the line that says a pair was left in the
  // store begins with the pair, and may quote the store's own message, which
  // cites `backend set`.
  new RegExp(`\\b(?:${NAMED})\\b.*\\b(?:${DONE})\\b`, 'i'),
  // `+ NAME`, `+ client/server`: a row of a list of what was stored.
  new RegExp(`^\\s*\\+\\s+(?:${NAMED_OR_PAIR})\\b`),
  // A count above 0: `Imported 2 secret(s)`, `Migrated: 1`, `.env: 2 imported`,
  // `Deleted from the store: client/server (1 name(s); …)`.
  new RegExp(`\\b(?:${DONE}|total)\\b:?\\s+[1-9]`, 'i'),
  new RegExp(`\\b[1-9]\\d*\\b.*\\b(?:${DONE})\\b`, 'i'),
  new RegExp(`\\b(?:${DONE})\\b.*\\b[1-9]\\d*\\b`, 'i'),
  // Neither a name nor a count: `the imported values`, `the stored secrets`,
  // `now that it is imported`, `All 1 resolve from this machine's store`.
  new RegExp(`\\bthe (?:other )?(?:${DONE}) (?:values?|secrets?|lines?|entries|names?)\\b`, 'i'),
  new RegExp(`\\b(?:is|are|was|were) (?:${DONE})\\b`, 'i'),
  /\b(?:all|[1-9]\d*)\b.*\bresolves? from\b/i,
];
/** `Not stored: NAME`, `Nothing was imported`: taken out of a line before it is read, and only these words. */
const SAYS_NOT_DONE = new RegExp(`\\b(?:not|nothing)(?: (?:was|were|been))? (?:${DONE})\\b`, 'gi');
/** The lines that say a secret was stored or removed, or that count one that was. */
const successClaims = (output: string): string[] =>
  output.split('\n')
    // A temporary path may hold any digits, and a command the tool cites
    // (`secret set NAME`) is not a claim, so both are left out first.
    .map((line) => line.split(home).join('<home>').replace(/`[^`]*`/g, '<command>').replace(SAYS_NOT_DONE, '<not done>'))
    .filter((line) => SAYS_DONE.some((pattern) => pattern.test(line)));

/**
 * Every line by which a command covered here says that a secret is in the
 * store or out of it, as the command prints it for this test's names. `words`
 * are the part of the line the source file holds as written, so a line whose
 * wording changes fails here, and is then written again in its new words.
 * Without a row here, a line no pattern knows passes the case of its command
 * unseen: after a refusal it would not be counted as a claim.
 */
const CLAIM_LINES: Array<{ file: string; words: string; line: string }> = [
  // secret set, and with --from-clipboard.
  { file: 'src/commands/secrets.ts', words: '  Stored: ', line: `  Stored: ${NEW_NAME} (33 chars, printable ASCII)` },
  { file: 'src/commands/secrets.ts', words: ', from the clipboard)', line: `  Stored: ${NEW_NAME} (33 chars, printable ASCII, from the clipboard)` },
  // secret rm.
  { file: 'src/commands/secrets.ts', words: '  Removed: ', line: `  Removed: ${STORED_NAME}` },
  // secret sync: a row for each name, then the counts.
  { file: 'src/commands/secrets.ts', words: "create: ['created', ", line: `    created  ${NEW_NAME}` },
  { file: 'src/commands/secrets.ts', words: "update: ['updated', ", line: `    updated  ${STORED_NAME}` },
  { file: 'src/commands/secrets.ts', words: ' name(s): ', line: '  1 name(s): 1 created' },
  // import <.env file>, and what it says of the entries before one that failed.
  { file: 'src/commands/env-run.ts', words: ' secret(s) from ', line: '  Imported 2 secret(s) from .env:' },
  { file: 'src/commands/env-run.ts', words: '    + ', line: `    + ${ENV_NAMES[0]}` },
  { file: 'src/commands/env-run.ts', words: ' before the error: ', line: `  Stored from .env before the error: ${ENV_NAMES[0]}` },
  // import --detect.
  { file: 'src/commands/env-run.ts', words: ' imported`', line: '  .env: 2 imported' },
  { file: 'src/commands/env-run.ts', words: ' imported before the error', line: '  .env: 1 imported before the error' },
  { file: 'src/commands/env-run.ts', words: ' secret(s) imported.', line: '  Total: 2 secret(s) imported.' },
  { file: 'src/commands/env-run.ts', words: ' the imported values in plain text.', line: '  Next step: .env still holds the imported values in plain text.' },
  {
    file: 'src/commands/env-run.ts',
    words: '  Start the app with the stored secrets, and once it runs, delete the ',
    line: '  Start the app with the stored secrets, and once it runs, delete the imported lines from .env:',
  },
  // import <bundle>.
  { file: 'src/commands/bundle.ts', words: ' secret(s) from ', line: '  Imported 1 secret(s) from moved.secretless-bundle into local:' },
  { file: 'src/commands/bundle.ts', words: '    + ', line: `    + ${BUNDLED_NAME}   (replaced)` },
  { file: 'src/commands/bundle.ts', words: " resolve from this machine's store with the exported values.", line: "  All 1 resolve from this machine's store with the exported values." },
  { file: 'src/commands/bundle.ts', words: ' now that it is imported.', line: '  Delete moved.secretless-bundle now that it is imported.' },
  // setup.
  { file: 'src/commands/env-run.ts', words: '  Set:      ', line: '  Set:      1 secret(s)' },
  // migrate.
  { file: 'src/commands/backend.ts', words: '  Migrated: ', line: '  Migrated: 1 secret(s)' },
  // backend purge, and with --prefix.
  { file: 'src/commands/backend.ts', words: '  Deleted ', line: '  Deleted 1 entry from local.' },
  { file: 'src/commands/backend.ts', words: '  Deleted ', line: '  Deleted 2 mcp/ entries from local.' },
  // protect-mcp: a row for each server, one for each of its names, then the counts.
  { file: 'src/commands/mcp.ts', words: '  + ${server.client}/${server.server}', line: `  + ${PAIRS[1]}` },
  { file: 'src/commands/mcp.ts', words: ' (encrypted)', line: `      ${UNWRAPPED_MCP_NAME} (encrypted)` },
  { file: 'src/commands/mcp.ts', words: ' secret(s) encrypted across ', line: '  1 secret(s) encrypted across 1 server(s).' },
  // mcp-unprotect.
  {
    file: 'src/commands/mcp.ts',
    words: '  - Deleted from the store: ',
    line: `  - Deleted from the store: ${PAIRS[0]} (1 name(s); the restored file holds the same values)`,
  },
];

interface Finished { code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }
const outputOf = (r: Finished): string => `${r.stdout}\n${r.stderr}`;
/** For a failure's message: what was printed, with the made values taken out. */
const report = (r: Finished): string =>
  VALUES.reduce((text, value) => text.split(value).join('<value>'), `exit ${r.code ?? r.signal}\n${outputOf(r)}`);

/** The temporary home every command runs in, and a copy of it as it is before each. */
let home: string;
let before: string;
const inHome = (...parts: string[]): string => path.join(home, ...parts);
const children: ChildProcess[] = [];

interface RunOptions { input?: string; env?: NodeJS.ProcessEnv; nodeFlags?: string[] }

async function run(args: string[], options: RunOptions = {}): Promise<Finished> {
  // Built from nothing: no setting, credential or agent variable of the
  // machine reaches the command, and PATH holds the clipboard stand-in only.
  const child = spawn(process.execPath, [...(options.nodeFlags ?? []), CLI_PATH, ...args], {
    cwd: inHome('project'),
    env: {
      HOME: home,
      USERPROFILE: home,
      USER: 'refused-store-test',
      SHELL: '/bin/zsh',
      PATH: inHome('programs'),
      SECRETLESS_OS_KEYCHAIN: 'off',
      OPENA2A_TELEMETRY: 'off',
      ...options.env,
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  children.push(child);
  const out: Finished = { code: null, signal: null, stdout: '', stderr: '' };
  child.stdout!.on('data', (chunk) => { out.stdout += String(chunk); });
  child.stderr!.on('data', (chunk) => { out.stderr += String(chunk); });
  child.stdin!.on('error', () => {}); // It may exit without reading its input.
  const ended = new Promise<Finished>((resolve, reject) => {
    child.on('error', reject);
    child.on('close', (code, signal) => resolve(Object.assign(out, { code, signal })));
  });
  child.stdin!.end(options.input ?? '');
  const timer = setTimeout(() => child.kill('SIGKILL'), CHILD_TIMEOUT_MS);
  try {
    return await ended;
  } finally {
    clearTimeout(timer);
  }
}

const STORES = ['store', 'mcp-vault'] as const;
const storeFile = (store: typeof STORES[number]): string => inHome('.secretless-ai', store, 'secrets.enc');
const storeBytes = (): string[] => STORES.map((store) => fs.readFileSync(storeFile(store)).toString('base64'));

/** Puts the temporary home back as it was before the first command. */
function putBack(): void {
  for (const entry of fs.readdirSync(home)) fs.rmSync(inHome(entry), { recursive: true, force: true });
  fs.cpSync(before, home, { recursive: true });
}

/** Changes the last byte of each store file. */
function damage(): void {
  for (const store of STORES) {
    const bytes = fs.readFileSync(storeFile(store));
    bytes[bytes.length - 1] ^= 0xff;
    fs.writeFileSync(storeFile(store), bytes);
  }
}

/**
 * Answers as a Vault (KV v2) that holds NEW_NAME: the other store of `secret
 * sync` and `migrate`. Over a plain socket, since Vault lists with the method
 * LIST, which the HTTP server of Node.js refuses.
 */
let vaultStandIn: net.Server;
let vaultEnv: NodeJS.ProcessEnv;
function answerAsVault(socket: net.Socket): void {
  let request = '';
  socket.on('error', () => {}); // The command may end before it is answered.
  socket.on('data', (chunk) => {
    request += String(chunk);
    if (!request.includes('\r\n\r\n')) return;
    const url = request.split(' ')[1].split('?')[0];
    let body: unknown;
    if (url === '/v1/sys/health') body = {};
    else if (url.endsWith(`/data/secret/${NEW_NAME}`)) body = { data: { data: { value: NEW_VALUE } } };
    else if (/\/metadata\/secret\/?$/.test(url)) body = { data: { keys: [NEW_NAME] } };
    const text = JSON.stringify(body ?? {});
    socket.end([
      body === undefined ? 'HTTP/1.1 404 Not Found' : 'HTTP/1.1 200 OK',
      'Content-Type: application/json',
      `Content-Length: ${Buffer.byteLength(text)}`,
      'Connection: close',
      '',
      text,
    ].join('\r\n'));
  });
}

const ENV_FILE = ['project', '.env'];
const CLIPBOARD_FILE = ['clipboard'];
const MCP_CONFIG = ['.cursor', 'mcp.json'];
const BUNDLE = ['moved.secretless-bundle'];
const PRETEND_TERMINAL = ['terminal.cjs'];

/** The clipboard tools of macOS and of X11, over a file in the temporary home. */
const CLIPBOARD_STAND_IN = `#!/bin/sh
case "$0 $*" in
  *pbcopy*|*-i) exec /bin/cat > "$HOME/clipboard" ;;
  *) exec /bin/cat "$HOME/clipboard" ;;
esac
`;

/** What docs/exit-codes.md gives: the code, and the words of the page that give it. */
interface PageCode { code: number; line: string }
/** The page's meaning of 1, for a command that did none of its work. */
const WORK_NOT_DONE: PageCode = {
  code: 1,
  line: '| `1` | The command ran and the answer is a failure: a credential was found, a part was not read, a check did not pass, or the work was not done.',
};

interface Case {
  /** The command as typed, for the test's name. Its first word is the command covered. */
  command: string;
  run: () => Promise<Finished>;
  /** Absent where the page names no code for the command over a store that refuses. */
  exit?: PageCode;
  /** Set to `it.fails` where the command exits 0 after the refusal. */
  notZero?: typeof it.fails;
  /** The person's own copy, as a file in the home and the values it holds after a refusal. */
  copy?: { file: string[]; values: string[] };
  /** Set where the command cannot run on this platform. */
  skip?: boolean;
}

const CASES: Case[] = [
  { command: 'secret set, a new name, the value piped in', run: () => run(['secret', 'set', NEW_NAME], { input: NEW_VALUE }), exit: WORK_NOT_DONE },
  { command: 'secret set, a name that is stored, the value piped in', run: () => run(['secret', 'set', STORED_NAME], { input: NEW_VALUE }), exit: WORK_NOT_DONE },
  { command: 'secret set NAME=VALUE', run: () => run(['secret', 'set', `${NEW_NAME}=${NEW_VALUE}`]), exit: WORK_NOT_DONE },
  {
    command: 'secret set --from-clipboard',
    run: () => run(['secret', 'set', NEW_NAME, '--from-clipboard']),
    exit: WORK_NOT_DONE,
    copy: { file: CLIPBOARD_FILE, values: [NEW_VALUE] },
    skip: process.platform === 'win32', // Its clipboard tool is powershell.exe, which a script cannot stand in for.
  },
  { command: 'secret rm', run: () => run(['secret', 'rm', STORED_NAME]), exit: WORK_NOT_DONE },
  { command: 'secret sync', run: () => run(['secret', 'sync', '--from', 'vault', '--only', NEW_NAME], { env: vaultEnv }), exit: WORK_NOT_DONE },
  {
    command: 'import <.env file>',
    run: () => run(['import', '.env']),
    exit: { code: 1, line: '| `1` | A file was given, here `.env`, and the store could not be used' },
    copy: { file: ENV_FILE, values: ENV_VALUES },
  },
  {
    command: 'import --detect',
    run: () => run(['import', '--detect']),
    // It exits 0, and docs/exit-codes.md gives that code. src/commands/env-run.ts:200
    // (`return 0`) ends every `--detect` run that found a file, whatever the
    // `error` of each file was.
    exit: { code: 0, line: '| `0` | `secretless-ai import --detect` found a `.env` file and could not import it' },
    notZero: it.fails,
    copy: { file: ENV_FILE, values: ENV_VALUES },
  },
  {
    command: 'import <bundle>',
    run: () => run(['import', inHome(...BUNDLE)], { env: { SECRETLESS_EXPORT_PASSPHRASE: PASSPHRASE } }),
    exit: WORK_NOT_DONE,
  },
  {
    // It prompts, and so stores, at a terminal only. The preload says standard
    // input is one; the answer is read from the pipe.
    command: 'setup, at a terminal',
    run: () => run(['setup'], { input: `${NEW_VALUE}\n`, nodeFlags: [`--require=${inHome(...PRETEND_TERMINAL)}`] }),
    exit: WORK_NOT_DONE,
  },
  { command: 'migrate, into the store', run: () => run(['migrate', '--from', 'vault', '--to', 'local'], { env: vaultEnv }), exit: WORK_NOT_DONE },
  { command: 'backend purge', run: () => run(['backend', 'purge', '--yes']), exit: WORK_NOT_DONE },
  {
    command: 'protect-mcp',
    run: () => run(['protect-mcp']),
    exit: WORK_NOT_DONE,
    copy: { file: MCP_CONFIG, values: [UNWRAPPED_MCP_VALUE] },
  },
  {
    command: 'mcp-unprotect',
    run: () => run(['mcp-unprotect']),
    // It restores the config, says that what it stored was left in the store
    // and why, and exits 0: src/commands/mcp.ts:1540 (`return 0`).
    // `clearRestoredPairs` (line 1408) prints the refusal and hands nothing
    // back. The page gives no code for this state.
    notZero: it.fails,
    copy: { file: MCP_CONFIG, values: [MCP_VALUE] },
  },
];

/** Every other command of the CLI, and why it has no case here. */
const NOT_COVERED: Record<string, string> = {
  run: 'reads the store',
  env: 'reads the store',
  export: 'reads the store, and writes a file',
  status: 'opens no store',
  doctor: 'reads the store',
  clean: 'reads the store, and writes transcripts',
  watch: 'reads the store, and writes transcripts',
  'mcp-status': 'reads the store',
  scope: 'reads the store, and writes its baselines to a file of their own',
  broker: 'reads the store',
  vault: 'writes the identity vault, which is another store; `vault migrate` only reads this one',
  warm: 'reads the store, and writes the cache',
  cache: 'removes the cache file, and no stored secret',
  'git-credential': '`store` and `erase` leave the store as it is',
  hook: 'reads the store',
  init: 'opens no store',
  scan: 'opens no store',
  'scan-staged': 'opens no store',
  'scan-history': 'opens no store',
  'clean-history': 'opens no store',
  verify: 'opens no store',
  diff: 'opens no store',
  rules: 'opens no store',
  ignore: 'opens no store',
  trust: 'opens no store',
  'mcp-pin': 'opens no store',
  inventory: 'opens no store',
  install: 'opens no store',
  telemetry: 'opens no store',
  feedback: 'opens no store',
};

beforeAll(async () => {
  vaultStandIn = net.createServer(answerAsVault);
  await startListening(vaultStandIn);
  vaultEnv = {
    VAULT_ADDR: `http://127.0.0.1:${(vaultStandIn.address() as net.AddressInfo).port}`,
    VAULT_TOKEN: ['stand', 'in'].join('-'),
  };

  home = fs.mkdtempSync(path.join(os.tmpdir(), 'slrw-'));
  before = fs.mkdtempSync(path.join(os.tmpdir(), 'slrw-before-'));
  for (const folder of ['project', 'programs', '.cursor']) fs.mkdirSync(inHome(folder));
  const ok = async (args: string[], options?: RunOptions): Promise<void> => {
    const result = await run(args, options);
    expect(result.code, `${args[0]} ${args[1]}: ${report(result)}`).toBe(0);
  };
  const server = (env: Record<string, string>): object => ({ command: 'node', args: ['server.js'], env });

  await ok(['backend', 'set', 'local']);
  await ok(['secret', 'set', BUNDLED_NAME], { input: BUNDLED_VALUE });
  await ok(['export', '--out', inHome(...BUNDLE)], { env: { SECRETLESS_EXPORT_PASSPHRASE: PASSPHRASE } });
  await ok(['secret', 'rm', BUNDLED_NAME]);
  await ok(['secret', 'set', STORED_NAME], { input: STORED_VALUE });

  // One MCP server that runs through the wrapper, for `mcp-unprotect`, and one
  // added since, for `protect-mcp`.
  fs.writeFileSync(inHome(...MCP_CONFIG), JSON.stringify({ mcpServers: { demo: server({ [MCP_NAME]: MCP_VALUE }) } }));
  await ok(['protect-mcp']);
  const config = JSON.parse(fs.readFileSync(inHome(...MCP_CONFIG), 'utf-8'));
  config.mcpServers.added = server({ [UNWRAPPED_MCP_NAME]: UNWRAPPED_MCP_VALUE });
  fs.writeFileSync(inHome(...MCP_CONFIG), JSON.stringify(config));

  fs.writeFileSync(inHome('project', '.secretless'), `${NEW_NAME}\n`);
  fs.writeFileSync(inHome(...ENV_FILE), ENV_NAMES.map((name, i) => `${name}=${ENV_VALUES[i]}\n`).join(''));
  fs.writeFileSync(inHome(...CLIPBOARD_FILE), NEW_VALUE);
  for (const tool of ['pbpaste', 'pbcopy', 'xclip']) {
    fs.writeFileSync(inHome('programs', tool), CLIPBOARD_STAND_IN, { mode: 0o755 });
  }
  fs.writeFileSync(inHome(...PRETEND_TERMINAL), "Object.defineProperty(process.stdin, 'isTTY', { value: true });\n");
  fs.cpSync(home, before, { recursive: true });
}, SETUP_TIMEOUT_MS);

afterAll(async () => {
  for (const child of children) {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  }
  for (const folder of [home, before]) if (folder) fs.rmSync(folder, { recursive: true, force: true });
  await new Promise((resolve) => { vaultStandIn.close(resolve); });
});

it('every command of the CLI has a case here, or a reason it has none', () => {
  const covered = new Set(CASES.map((c) => c.command.split(/[ ,]/)[0]));
  expect(Object.keys(VERBS).filter((verb) => !covered.has(verb) && !(verb in NOT_COVERED))).toEqual([]);
  expect(Object.keys(NOT_COVERED).filter((verb) => covered.has(verb) || !(verb in VERBS))).toEqual([]);
});

it.each(CLAIM_LINES)('a line that says a secret was stored or removed is read as one: $line', ({ file, words, line }) => {
  expect(fs.readFileSync(path.join(ROOT, file), 'utf-8')).toContain(words);
  expect(successClaims(line)).toEqual([line]);
});

describe.each(CASES.filter((c) => !c.skip))('$command, over a store that refuses', (c) => {
  let worked: Finished;
  let changedWhenWorking: boolean;
  let result: Finished;
  let refused: string[];
  // Here and not in a test: a command that could not be run at all fails the
  // suite, and is never taken for one of the expected failures.
  beforeAll(async () => {
    putBack();
    const whole = storeBytes();
    worked = await c.run();
    changedWhenWorking = storeBytes().join() !== whole.join();

    putBack();
    damage();
    refused = storeBytes();
    result = await c.run();
    expect(result.signal, report(result)).toBeNull();
  }, SETUP_TIMEOUT_MS);

  it('changes the store and says so when the store does not refuse', () => {
    expect(worked.code, report(worked)).toBe(0);
    expect(changedWhenWorking, report(worked)).toBe(true);
    expect(outputOf(worked)).not.toMatch(SAYS_REFUSED);
    expect(successClaims(outputOf(worked)), report(worked)).not.toEqual([]);
  });

  (c.notZero ?? it)('does not exit 0', () => {
    expect(result.code, report(result)).not.toBe(0);
  });

  const { exit, copy } = c;
  if (exit) {
    it('exits with the code docs/exit-codes.md gives', () => {
      expect(fs.readFileSync(path.join(ROOT, 'docs', 'exit-codes.md'), 'utf-8')).toContain(exit.line);
      expect(result.code, report(result)).toBe(exit.code);
    });
  }

  it('says that the store refused', () => {
    expect(SAYS_REFUSED.test(outputOf(result)), report(result)).toBe(true);
  });

  it('never says that a secret was stored or removed, and counts none', () => {
    expect(successClaims(outputOf(result)), report(result)).toEqual([]);
  });

  it('prints no value', () => {
    // Booleans, here and below, so that a failure does not print the value either.
    expect(VALUES.some((value) => outputOf(result).includes(value))).toBe(false);
  });

  it('leaves the store as it was', () => {
    expect(storeBytes().join() === refused.join()).toBe(true);
  });

  if (copy) {
    it("leaves every value in the person's own copy", () => {
      const text = fs.readFileSync(inHome(...copy.file), 'utf-8');
      expect(copy.values.every((value) => text.includes(value))).toBe(true);
    });
  }
});
