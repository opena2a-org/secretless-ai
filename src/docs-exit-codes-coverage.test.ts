import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { argvOf, builtCli, start, walkEnv } from './readme-walk.test-support';
import { TRY_SOCKET_BYTES, makeSocketFolder } from './socket-folder.test-support';
import type { Run, WalkDirs } from './readme-walk.test-support';

/**
 * docs/exit-codes.md is where a person who scripts a command looks up what its
 * code means. A command the page does not have leaves them with a guess.
 *
 * The first half takes every top-level command of the built CLI and fails with
 * the name of each one that has no entry on the page. An entry is a heading
 * that is the command, `secretless-ai <command>`: a sentence that mentions a
 * command in passing gives no code for it. The commands are read as
 * src/llm-instructions-coverage.test.ts reads them, from the command table the
 * CLI parses with and from the top-level help it prints, so none is listed
 * here. EXEMPT holds aliases and the help and version entries, and nothing else.
 *
 * The second half runs the tables under "The other commands", the ones whose
 * first column is `Command line`. The command line, the code and the line of
 * output all come from the page. SETUPS makes the condition of a row, and a row
 * without a setup runs in an empty project. So a row added to the page is run
 * without a change here, and one whose condition this file does not make fails
 * on its code or its line. A row is passed over only when its last cell begins
 * with `not run by the test:` and gives the reason, or when its condition
 * begins with `On macOS` and the test runs on another system.
 *
 * The tables whose first column is `Exit code` are read by
 * src/exit-codes-page-runs.test.ts, which has an entry of its own for every
 * row, and are not run again here.
 *
 * The last part holds the one sentence the page has for all its commands at
 * once, on a flag a command does not have, against a run of every command.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/exit-codes.md';
const COMMAND_TIMEOUT_MS = 30_000;
/** How many commands run at once: the suite runs beside this file, on two cores in CI. */
const AT_ONCE = 3;
const VERSION: string = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')).version;
const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');

const roots: string[] = [];
const locked: string[] = [];
afterAll(() => {
  for (const file of locked) if (fs.existsSync(file)) fs.chmodSync(file, 0o600);
  for (const root of roots) fs.rmSync(root, { recursive: true, force: true });
});

function freshDirs(): WalkDirs {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'slcodes-'));
  roots.push(root);
  const dirs = { project: path.join(root, 'project'), home: path.join(root, 'home'), scratch: path.join(root, 'scratch') };
  for (const dir of Object.values(dirs)) fs.mkdirSync(dir);
  return dirs;
}

// ---------------------------------------------------------------------------
// Every command has an entry
// ---------------------------------------------------------------------------

/** Aliases and the help and version entries: a command gets an entry on the page, not here. */
const EXEMPT: Array<{ name: string; reason: string }> = [
  { name: '--help', reason: 'The help entry; its code is in the list under "What the three codes mean".' },
  { name: '-h', reason: 'An alias of --help.' },
  { name: '--version', reason: 'The version entry; its code is in the same list.' },
  { name: '-v', reason: 'An alias of --version.' },
  { name: '-V', reason: 'An alias of --version.' },
];

/** The command table of the built CLI, and the entries and `Options:` flags of its top-level help. */
function builtCommands(): { table: string[]; help: string[] } {
  const { VERBS } = require(path.join(path.dirname(builtCli()), 'argv.js')) as { VERBS: Record<string, unknown> };
  const dirs = freshDirs();
  const run = spawnSync(process.execPath, [builtCli(), '--help'], {
    cwd: dirs.project, env: walkEnv(dirs), encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: COMMAND_TIMEOUT_MS,
  });
  if (run.status !== 0) throw new Error(`\`secretless-ai --help\` exited ${run.status}: ${run.stderr}`);
  const help = [...run.stdout.matchAll(/^\s*(?:npx\s+)?secretless-ai\s+([a-z][a-z-]*)(?=\s|$)/gm)].map(m => m[1]);
  const options = run.stdout.match(/^\s*Options:\s*\n((?:.*\S.*\n)+)/m)?.[1] ?? '';
  for (const line of options.split('\n')) {
    help.push(...line.trim().split(/\s{2,}/)[0].split(/,\s*/).filter(flag => flag.startsWith('-')));
  }
  return { table: Object.keys(VERBS), help: [...new Set(help)] };
}

/** The commands `text` has an entry for. */
const entriesOf = (text: string): Set<string> =>
  new Set([...text.matchAll(/^#{2,3} `secretless-ai (\S+)`$/gm)].map(m => m[1]));

const missingFrom = (text: string, commands: string[]): string[] => {
  const entries = entriesOf(text);
  return commands
    .filter(name => !entries.has(name) && !EXEMPT.some(e => e.name === name))
    .map(name => `${PAGE} has no entry for \`secretless-ai ${name}\``);
};

describe('docs/exit-codes.md has an entry for every command of the built CLI', () => {
  const { table, help } = builtCommands();
  const commands = [...new Set([...table, ...help])].sort();

  it('reads the commands from the table and from the help', () => {
    // Guards against passing because nothing was read.
    for (const read of [table, help]) expect(read).toEqual(expect.arrayContaining(['init', 'scan', 'secret', 'run']));
    expect(help).toEqual(expect.arrayContaining(['--help', '--version']));
  });

  it('each command has a heading `secretless-ai <command>`, or is in EXEMPT', () => {
    expect(
      missingFrom(page, commands),
      `Add a section to ${PAGE}, under "The other commands", with the code on success, on a usage error and any other.`,
    ).toEqual([]);
  });

  it('fails with the name of each command whose entry is taken off the page', () => {
    for (const command of table) {
      const without = page.replace(new RegExp(`^#{2,3} \`secretless-ai ${command}\`\\n[\\s\\S]*?(?=^#{2,3} |(?![\\s\\S]))`, 'm'), '');
      expect(missingFrom(without, commands), command).toEqual([`${PAGE} has no entry for \`secretless-ai ${command}\``]);
    }
  });

  it('EXEMPT names only what the CLI has, and no command of the table', () => {
    for (const { name, reason } of EXEMPT) {
      expect(help, name).toContain(name);
      expect(table, name).not.toContain(name);
      expect(reason.trim(), name).not.toBe('');
    }
  });
});

// ---------------------------------------------------------------------------
// The rows of the page
// ---------------------------------------------------------------------------

interface Row { line: number; under: string; command: string; code: number; condition: string; prints: string }

const HEADER = ['Command line', 'Exit code', 'Condition', 'A line of the output'];
const NOT_RUN = 'not run by the test: ';

/** What a cell holds in code marks, or undefined for a cell of prose. */
const spanOf = (cell: string): string | undefined => cell.match(/^(`+) ?(.*?) ?\1$/)?.[2];

/** The rows of every table whose first column is `Command line`. A row that cannot be read throws. */
function rowsOf(text: string): Row[] {
  const rows: Row[] = [];
  let under = '';
  let header: string[] | undefined;
  text.split('\n').forEach((line, i) => {
    under = line.match(/^#+ (?:`secretless-ai (\S+)`)?/) ? line.match(/^#+ `secretless-ai (\S+)`$/)?.[1] ?? '' : under;
    if (!line.startsWith('|')) { header = undefined; return; }
    const cells = line.split('|').slice(1, -1).map(cell => cell.trim());
    if (!header) { header = cells; return; }
    if (header[0] !== HEADER[0] || /^-+$/.test(cells[0])) return;
    const command = spanOf(cells[0]);
    const code = cells[1]?.match(/^`(\d+)`$/)?.[1];
    if (header.join() !== HEADER.join() || cells.length !== 4 || !command || !code || !cells[2] || !cells[3]) {
      throw new Error(`${PAGE}:${i + 1}: this row cannot be read: ${line}`);
    }
    rows.push({ line: i + 1, under, command, code: Number(code), condition: cells[2], prints: cells[3] });
  });
  return rows;
}

// ---------------------------------------------------------------------------
// The conditions
// ---------------------------------------------------------------------------

/** A value in the format of an Anthropic API key, new for each run of this file. */
const KEY = [['sk', 'ant', 'api03'].join('-'), `${crypto.randomBytes(48).toString('hex').slice(0, 93)}AA`].join('-');
const WORD = 'placeholder-value';
const PASSPHRASE = { SECRETLESS_EXPORT_PASSPHRASE: ['demo', 'words', 'for', 'one', 'run'].join(' ') };

type Step = (dirs: WalkDirs) => void | Promise<void>;
interface Setup {
  lay?: Step[]; stdin?: string; env?: Record<string, string>;
  /** Makes the TMPDIR of the run, for a command whose socket would not fit below the one of `walkEnv`. */
  tmp?: () => string;
}

const put = (root: string, files: Record<string, string>): void => {
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
};
const project = (files: Record<string, string>): Step => d => put(d.project, files);
const home = (files: Record<string, string>): Step => d => put(d.home, files);
const unreadable = (name: string): Step => (d) => {
  fs.chmodSync(path.join(d.home, name), 0o000);
  locked.push(path.join(d.home, name));
};
const backend = (name: string): Step => home({ '.secretless-ai/config.json': JSON.stringify({ backend: name }) });

/** The environment of `walkEnv`, with sh on PATH and SHELL as the runs of the page had it. */
function envOf(dirs: WalkDirs, more: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env = { ...walkEnv(dirs), SHELL: '/bin/zsh', ...more };
  const sh = path.join(dirs.scratch, 'bin', 'sh');
  if (!fs.existsSync(sh)) fs.symlinkSync('/bin/sh', sh);
  return env;
}

/** Runs the CLI to make a condition. It must succeed, or the row would be run in another state. */
const cli = (...argv: string[]): Step => async (d) => {
  const ran = await start(builtCli(), argv, d.project, envOf(d), path.join(d.scratch, 'before'), COMMAND_TIMEOUT_MS);
  if (ran.status !== 0) throw new Error(`\`secretless-ai ${argv.join(' ')}\` exited ${ran.status}:\n${ran.output}`);
};

/** Puts git on the PATH of the project and runs it there, with the HOME of the walk. */
const git = (...argv: string[]): Step => (d) => {
  const env = envOf(d);
  const link = path.join(d.scratch, 'bin', 'git');
  if (!fs.existsSync(link)) {
    const found = (process.env.PATH ?? '').split(path.delimiter).map(dir => path.join(dir, 'git')).find(file => fs.existsSync(file));
    if (!found) throw new Error('git is not on the PATH of this test');
    fs.symlinkSync(found, link);
  }
  const ran = spawnSync(link, argv, { cwd: d.project, env, encoding: 'utf-8' });
  if (ran.status !== 0) throw new Error(`git ${argv.join(' ')} exited ${ran.status}: ${ran.stderr}`);
};

const REPO = git('init', '-q');
const COMMIT = [REPO, git('-c', 'user.name=demo', '-c', 'user.email=demo@example.com', 'commit', '-q', '--allow-empty', '-m', 'first')];
const staged = (files: Record<string, string>): Setup => ({ lay: [project(files), REPO, git('add', '-A')] });
const LONG_LINE = { 'a.js': `// ${'x '.repeat(2100)}\n` };

const STORED = cli('secret', 'set', `DEMO_WORD=${WORD}`, '--no-shell-hook');
const VAULT = cli('vault', 'init');
const REGISTERED = [VAULT, cli('vault', 'register', 'demo', '--value', WORD)];
const NOSUCH: Setup = { lay: [backend('nosuch')] };
const AGENT = { CLAUDECODE: '1' };

const TRANSCRIPT = '.claude/projects/demo/session.jsonl';
const transcript = (content: string): Step => home({ [TRANSCRIPT]: `${JSON.stringify({ type: 'user', message: { role: 'user', content } })}\n` });
const HISTORY = home({ '.zsh_history': 'ls\n' });
const HISTORY_FINDING: Setup = { lay: [home({ '.zsh_history': `export K=${KEY}\n` })] };
const HISTORY_UNREADABLE: Setup = { lay: [HISTORY, unreadable('.zsh_history')] };
const MCP = home({ '.cursor/mcp.json': JSON.stringify({ mcpServers: { demo: { command: 'node', args: ['x.js'], env: { DEMO_TOKEN: KEY } } } }) });
/** A server whose command names a package at one exact version: a program that can be pinned with no file. */
const MCP_PACKAGE = home({ '.cursor/mcp.json': JSON.stringify({ mcpServers: { demo: { command: 'npx', args: ['-y', 'some-mcp-server@1.2.3'], env: { DEMO_TOKEN: KEY } } } }) });
const MANIFEST = project({ '.secretless': 'DEMO_WORD\n' });

const request = (host: string): string => `protocol=https\nhost=${host}\n\n`;
const prompt = (text: string): string => JSON.stringify({ prompt: text });
const session = (state: object): Step => home({ '.secretless-ai/session.json': JSON.stringify(state) });

/** A grant file that loads, with no provider yet, and the broker's key beside it. */
const GRANTS: Step = (d) => {
  const issuer = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as { x: string };
  put(d.project, {
    'grants.json': JSON.stringify({
      version: 1,
      trust: {
        trustedIssuers: ['did:opena2a:authority:demo-issuer'],
        publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: Buffer.from(issuer.x, 'base64url').toString('hex') }],
      },
      assertion: { issuer: 'https://broker.example', keyId: 'demo-key', keyFile: 'assertion.key' },
      providers: {},
      bindings: [],
    }),
  });
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  fs.writeFileSync(path.join(d.project, 'assertion.key'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
};
/** A TMPDIR `broker try` can put its socket below. */
const tryTmp = (): string => {
  const dir = makeSocketFolder('slt-', TRY_SOCKET_BYTES);
  roots.push(dir);
  return dir;
};
const NO_GRANTS: Setup = { lay: [project({ 'grants.json': '{}' })] };

/**
 * What makes the condition of a row, by the condition as the page writes it.
 * The words mean the same under every command, so one entry serves each row
 * that has them. A row whose condition is not here runs in an empty project,
 * with the `local` backend configured and nothing stored.
 */
const SETUPS: Record<string, Setup> = {
  // broker try
  'The grant was served, against stand-ins on this machine.': { tmp: tryTmp },
  'The stand-in refused the grant, as the flag asks.': { tmp: tryTmp },

  'The configuration names a backend this version does not implement.': NOSUCH,
  'A variable of an AI agent runtime is set, here `CLAUDECODE`.': { env: AGENT },

  // git
  'A git repository where a file without a credential is staged.': staged({ 'a.js': 'const a = 1;\n' }),
  'A git repository where nothing is staged.': { lay: [REPO] },
  'A git repository where a staged file has a line longer than 4,096 characters. That line was not scanned.': staged(LONG_LINE),
  'A git repository where a staged file holds a credential.': staged({ 'a.js': `const k = "${KEY}";\n` }),
  'A git repository where `.env` is staged, whatever it holds.': staged({ '.env': 'A=1\n' }),
  'A git repository where a staged file has a line longer than 4,096 characters.': staged(LONG_LINE),
  'A git repository with no pre-commit hook.': { lay: [REPO] },
  'A git repository with a pre-commit hook of another origin.': { lay: [REPO, project({ '.git/hooks/pre-commit': '#!/bin/sh\n' })] },
  'A git repository where the hook is installed.': { lay: [REPO, cli('hook', 'install')] },
  '`git` is on `PATH`, as in a git repository here.': { lay: [REPO] },
  '`git` is on `PATH`, as in a git repository here, and nothing is installed for the host.': { lay: [REPO] },
  'A git repository with a commit, and no managed file has changed.': { lay: COMMIT },
  'A git repository with a commit, and `init` was run after it. A change does not set the code.': { lay: [...COMMIT, cli('init', '--no-watch')] },
  'A flag it does not have, here `--jsno`, in a git repository with a commit. It is passed over with a warning.': { lay: COMMIT },
  'A git repository with no commit.': { lay: [REPO] },
  'A git repository with a commit, and without that ref.': { lay: COMMIT },

  // Shell history and transcripts
  'The history file was read and holds no credential.': { lay: [HISTORY] },
  'The history file holds no credential.': { lay: [HISTORY] },
  'A history file holds a credential.': HISTORY_FINDING,
  'The history file holds a credential. It was redacted, and a backup was written.': HISTORY_FINDING,
  'The history file holds a credential. It was left as it was.': HISTORY_FINDING,
  'The one history file, `~/.zsh_history`, could not be read.': HISTORY_UNREADABLE,
  'The transcripts hold no credential.': { lay: [transcript('hello')] },
  'A transcript holds a credential. It was redacted.': { lay: [transcript(`the key is ${KEY}`)] },
  'A transcript holds a credential. It was left as it was.': { lay: [transcript(`the key is ${KEY}`)] },
  'A transcript could not be read.': { lay: [transcript('hello'), unreadable(TRANSCRIPT)] },
  'A transcript holds a credential, and the configuration names a backend this version does not implement. The credential was redacted, and was not compared with the stored secrets.':
    { lay: [transcript(`the key is ${KEY}`), backend('nosuch')] },

  // Stored secrets
  'The value was on standard input.': { stdin: WORD },
  'The value was on standard input, and the configuration names a backend this version does not implement.': { ...NOSUCH, stdin: WORD },
  'One secret is stored.': { lay: [STORED] },
  'A secret is stored.': { lay: [STORED] },
  'A secret is stored. Without `--yes` nothing was deleted.': { lay: [STORED] },
  'A secret is stored. It was deleted.': { lay: [STORED] },
  'The secret is stored.': { lay: [STORED] },
  'No exposure is recorded.': { lay: [STORED] },
  'A stored secret was recorded as exposed and has no new value yet.': { lay: [STORED, cli('secret', 'exposed', 'DEMO_WORD', '--where', 'demo')] },
  'The secret is stored, and standard output is not a terminal.': { lay: [STORED] },
  'The secret is stored, and a variable of an AI agent runtime is set, here `CLAUDECODE`.': { lay: [STORED], env: AGENT },
  'The secret is stored, and `VAULT_ADDR` and `VAULT_TOKEN` are not set.': { lay: [STORED] },
  'The secret is stored, and its value is not of a provider the command knows.': { lay: [STORED] },
  'A secret is stored, and `SECRETLESS_EXPORT_PASSPHRASE` is set.': { lay: [STORED], env: PASSPHRASE },
  'Nothing is stored, and `SECRETLESS_EXPORT_PASSPHRASE` is set.': { env: PASSPHRASE },
  'The file exists already.': { lay: [project({ 'demo.secretless-bundle': 'x' })] },
  'On macOS, with a secret stored, and the keychain turned off by `SECRETLESS_OS_KEYCHAIN=off`. No secret was copied, and the configuration names the new backend all the same.':
    { lay: [STORED] },
  "The secret is stored, and standard input holds git's request for that host.": { lay: [STORED], stdin: request('git.example.com') },
  "Standard input holds git's request for another host. Nothing is answered, so git asks elsewhere.": { stdin: request('other.example.com') },
  "The secret is not stored, and standard input holds git's request for that host.": { stdin: request('git.example.com') },
  "Standard input holds git's request for that host. The secret is left in the store.": { stdin: request('git.example.com') },

  // .secretless
  '`.secretless` requires a name, and it is stored.': { lay: [MANIFEST, STORED] },
  '`.secretless` requires a name, and a variable of that name is set.': { lay: [MANIFEST], env: { DEMO_WORD: WORD } },
  '`.secretless` requires a name that is neither stored nor set.': { lay: [MANIFEST] },
  '`.secretless` requires a name that is neither stored nor set, and there is no terminal to ask on.': { lay: [MANIFEST] },
  '`.secretless` holds a line that is not a name.': { lay: [project({ '.secretless': '!! what\n' })] },
  'The current directory holds a `.secretless`.': { lay: [MANIFEST] },

  // Sessions and prompts
  'The session is warm.': { lay: [cli('warm', '--no-broker')] },
  'The session is warm already. The preload is run again, and the store answers or needs none.': { lay: [cli('warm', '--no-broker')] },
  'On macOS, with the keychain backend and nothing stored. The store answered and holds no entry.': { lay: [backend('keychain')] },
  'On macOS, with the keychain backend, one name in its index, and the keychain turned off by `SECRETLESS_OS_KEYCHAIN=off`. The store refused the preload. The session was warmed all the same, with no Touch ID tool on `PATH`.':
    { lay: [backend('keychain'), home({ '.secretless-ai/store/keychain-index.json': JSON.stringify(['secret/DEMO_NAME']) })] },
  'The session file fails its integrity check.': { lay: [session({ version: 1, authenticatedAt: '2026-01-01T00:00:00.000Z', ttlSeconds: 300 })] },
  'The session has expired.': { lay: [cli('warm', '--no-broker', '--ttl', '1'), () => new Promise(done => setTimeout(done, 1_200))] },
  'The prompt on standard input holds no credential.': { stdin: prompt('hello') },
  'The prompt on standard input holds no credential, and the configuration names a backend this version does not implement, so the prompt was not compared with the stored values.':
    { ...NOSUCH, stdin: prompt('hello') },
  'The prompt on standard input holds a credential.': { stdin: prompt(`the key is ${KEY}`) },

  // MCP
  '`~/.cursor/mcp.json` holds a server with a credential. It was encrypted.': { lay: [MCP] },
  '`~/.cursor/mcp.json` holds a server with a credential, and `VAULT_ADDR` and `VAULT_TOKEN` are not set.': { lay: [MCP] },
  '`~/.cursor/mcp.json` holds a server with a credential in plain text.': { lay: [MCP] },
  '`protect-mcp` changed a configuration before. It was restored.': { lay: [MCP, cli('protect-mcp')] },
  '`protect-mcp` protected a server that starts a package at one exact version, and pinned it.': { lay: [MCP_PACKAGE, cli('protect-mcp')] },
  '`protect-mcp` protected a server of `~/.cursor/mcp.json` that names its script by a relative path, which cannot be pinned.': { lay: [MCP, cli('protect-mcp')] },
  '`protect-mcp` changed a configuration before, and the configuration of the tool now names a backend this version does not implement. Nothing was restored.':
    { lay: [MCP, cli('protect-mcp'), backend('nosuch')] },

  // The broker
  '`grants.json` is a grant file that loads. The provider was added, and no request was made.': { lay: [GRANTS] },
  '`grants.json` is a grant file that loads.': { lay: [GRANTS] },
  '`grants.json` does not load. It was not changed.': NO_GRANTS,
  '`grants.json` does not load.': NO_GRANTS,

  // The identity vault
  'There is a vault. It was left as it was.': { lay: [VAULT] },
  'There is a vault.': { lay: [VAULT] },
  'There is a vault, and the value was on standard input.': { lay: [VAULT], stdin: WORD },
  'There is a vault, and no value was on standard input.': { lay: [VAULT] },
  'There is a vault, and `demo` is not registered. The command was not started.': { lay: [VAULT] },
  'There is a vault, and `demo` is not registered.': { lay: [VAULT] },
  'There is a vault, `demo` is not registered, and the new value was on standard input.': { lay: [VAULT], stdin: WORD },
  'There is a vault, and a secret is stored.': { lay: [VAULT, STORED] },
  '`demo` is registered.': { lay: REGISTERED },
  '`demo` is registered. The code is that of the command.': { lay: REGISTERED },
  '`demo` is registered. A signal ended the command.': { lay: REGISTERED },
  '`demo` is registered. The command could not be started.': { lay: REGISTERED },
  '`demo` is registered, and the new value was on standard input.': { lay: REGISTERED, stdin: `${WORD}-2` },
  'The folder holds a credential. Unlike `scan`, the code does not say so.': { lay: [project({ '.env': `DEMO_TOKEN=${KEY}\n` })] },

  // Files of the project
  'The line is there already.': { lay: [project({ '.secretlessignore': 'docs/a.md\n' })] },
  '`.secretlessignore` is a symbolic link. Nothing was written.': {
    lay: [(d) => {
      put(d.scratch, { ignore: '' });
      fs.symlinkSync(path.join(d.scratch, 'ignore'), path.join(d.project, '.secretlessignore'));
    }],
  },
  '`.secretless-rules.yaml` holds one rule.': { lay: [project({ '.secretless-rules.yaml': 'env:\n  - ACME_*\n' })] },
  '`.secretless-rules.yaml` holds a line this version does not read.': { lay: [project({ '.secretless-rules.yaml': 'nosuch-one: 1\n' })] },
};

/** The conditions that take a permission away, which does not bind root. */
const LOCKS = ['The one history file, `~/.zsh_history`, could not be read.', 'A transcript could not be read.'];

// ---------------------------------------------------------------------------
// Running the rows
// ---------------------------------------------------------------------------

/**
 * A flag the command does not have, which stands in the condition and not in
 * the command line: src/docs-commands.test.ts refuses a page that shows a
 * command to copy which the CLI refuses.
 */
const FLAG = /^A flag it does not have, here `(--[a-z]+)`/;

async function runRow(row: Row): Promise<Run> {
  const split = argvOf(row.command);
  if (!('argv' in split)) throw new Error(`${PAGE}:${row.line}: \`${row.command}\` cannot be run: ${split.refused}`);
  const flag = row.condition.match(FLAG)?.[1];
  const argv = flag === undefined ? split.argv : [...split.argv, flag];
  const { lay = [], stdin, env, tmp } = SETUPS[row.condition] ?? {};
  const dirs = freshDirs();
  await backend('local')(dirs);
  for (const step of lay) await step(dirs);
  const input = path.join(dirs.scratch, 'stdin');
  if (stdin !== undefined) fs.writeFileSync(input, stdin);
  return start(
    builtCli(), argv, dirs.project, envOf(dirs, tmp === undefined ? env : { ...env, TMPDIR: tmp() }), path.join(dirs.scratch, 'output'), COMMAND_TIMEOUT_MS,
    undefined, stdin === undefined ? undefined : input,
  );
}

const oneLine = (text: string): string => text.replace(/\x1b\[[0-9;]*m/g, '').replace(/\s+/g, ' ').trim();
const pageVersion = page.match(/source build at version (\d+\.\d+\.\d+)/)?.[1] ?? VERSION;

/** What is wrong between a row and its run; empty when the page is right. */
function problemsOf(row: Row, ran: Run): string[] {
  const problems: string[] = [];
  if (ran.status !== row.code) problems.push(`the page says exit ${row.code} and the CLI exited ${ran.status}`);
  const output = oneLine(ran.output);
  const quoted = spanOf(row.prints);
  if (row.prints === 'none') {
    if (output !== '') problems.push('the page says the run prints nothing');
  } else if (quoted === undefined) {
    problems.push(`the last cell is neither a quoted line, nor \`none\`, nor begins with "${NOT_RUN}"`);
  } else {
    const pattern = oneLine(quoted).split(pageVersion).join(VERSION).split('<path>')
      .map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.+');
    if (!new RegExp(pattern).test(output)) problems.push(`the output lacks the line of the row: ${quoted}`);
  }
  return problems.length === 0 ? [] : [`${PAGE}:${row.line} \`${row.command}\`, "${row.condition}": ${problems.join('; ')}\n${ran.output}`];
}

describe.skipIf(process.platform === 'win32')('the rows of "The other commands", against the built CLI', () => {
  const rows = rowsOf(page);
  const isRoot = process.getuid?.() === 0;
  const isRun = (row: Row): boolean => !row.prints.startsWith(NOT_RUN);
  const here = (row: Row): boolean =>
    isRun(row) && !(row.condition.startsWith('On macOS') && process.platform !== 'darwin') && !(isRoot && LOCKS.includes(row.condition));
  const results = new Map<Row, Run | Error>();

  beforeAll(async () => {
    const waiting = rows.filter(here);
    await Promise.all(Array.from({ length: AT_ONCE }, async () => {
      for (let row = waiting.shift(); row; row = waiting.shift()) {
        // Kept for the test of the row, so that one row does not end the others.
        results.set(row, await runRow(row).catch((err: unknown) => (err instanceof Error ? err : new Error(String(err)))));
      }
    }));
  }, 600_000);

  it('each table stands under its command, which has a row that was run', () => {
    // Guards against passing because no row was read.
    expect(rows.length).toBeGreaterThan(100);
    expect(rows.filter(row => row.command.split(' ')[1] !== row.under).map(row => `${PAGE}:${row.line} \`${row.command}\``)).toEqual([]);
    for (const name of new Set(rows.map(row => row.under))) expect(rows.some(row => row.under === name && isRun(row)), name).toBe(true);
  });

  it('a row that is not run gives a reason, and no row stands twice', () => {
    for (const row of rows.filter(r => !isRun(r))) expect(row.prints.slice(NOT_RUN.length).trim(), `${PAGE}:${row.line}`).not.toBe('');
    const keys = rows.map(row => `${row.command} | ${row.condition}`);
    expect(keys.filter((key, i) => keys.indexOf(key) !== i)).toEqual([]);
  });

  it('every setup here is of a condition on the page', () => {
    const conditions = new Set(rows.filter(isRun).map(row => row.condition));
    expect(Object.keys(SETUPS).filter(condition => !conditions.has(condition))).toEqual([]);
    expect(LOCKS.filter(condition => !conditions.has(condition))).toEqual([]);
  });

  it('a wrong code and a wrong line on the page are reported', () => {
    const row = rows.find(r => r.command === 'secretless-ai secret nosuch') as Row;
    const ran = results.get(row) as Run;
    expect(problemsOf(row, ran)).toEqual([]);
    expect(problemsOf({ ...row, code: 1 }, ran)).toHaveLength(1);
    expect(problemsOf({ ...row, prints: '`No such line.`' }, ran)).toHaveLength(1);
    expect(problemsOf({ ...row, prints: 'none' }, ran)).toHaveLength(1);
  });

  for (const row of rows.filter(isRun)) {
    it.skipIf(!here(row))(`line ${row.line}, exit ${row.code}: ${row.command}: ${row.condition}`, () => {
      const ran = results.get(row);
      if (ran === undefined || ran instanceof Error) throw ran ?? new Error('the row was not run');
      expect(problemsOf(row, ran).join('\n')).toBe('');
    });
  }
});

// ---------------------------------------------------------------------------
// A flag a command does not have
// ---------------------------------------------------------------------------

/**
 * The page has one sentence for all its commands at once, in the list under
 * "What the three codes mean": a flag a command does not have exits 2. The
 * list item names before that sentence the commands it does not hold for, which
 * warn and go on. A sentence under "The other commands" names them again.
 *
 * So every command of the table is run with such a flag, and each must do what
 * the item says of it. One the item does not name is refused with exit 2. One
 * it names prints the warning, ends on the code the same run has without the
 * flag, and refuses `--json`, as the item says. A command that begins to warn,
 * or stops, fails here with its name until the item says so.
 */
const NO_SUCH_FLAG = '--jsno';
const RULE = 'A flag that a command on this page does not have exits 2.';
const WARNERS = 'take a flag they do not have for a warning and not for a refusal:';

interface FlagRuns { flagged: Run; bare?: Run; json?: Run }

/** The commands among `commands` that `text` has in code marks. */
const namedIn = (text: string, commands: string[]): string[] => commands.filter(name => text.includes(`\`${name}\``)).sort();

/** What is wrong between the item, which names `warners`, and the runs; empty when the page is right. */
function flagProblems(warners: string[], runs: Map<string, FlagRuns>): string[] {
  const problems: string[] = [];
  for (const [command, { flagged, bare, json }] of runs) {
    const ran = `\`secretless-ai ${command} ${NO_SUCH_FLAG}\``;
    const output = oneLine(flagged.output);
    const refused = flagged.status === 2 && output.includes(`Unknown option: ${NO_SUCH_FLAG}`);
    const warned = output.includes(`Warning: ignoring unknown flag ${NO_SUCH_FLAG}`) && !output.includes('Unknown option');
    if (!warners.includes(command)) {
      if (!refused) problems.push(`${PAGE} says ${ran} is refused with exit 2, and it ${warned ? 'warned and ' : ''}exited ${flagged.status}`);
      continue;
    }
    if (!warned) problems.push(`${PAGE} says ${ran} warns and goes on, and it exited ${flagged.status} without the warning`);
    if (bare?.status !== flagged.status) {
      problems.push(`${PAGE} says ${ran} ends on the code of the run without the flag, ${bare?.status}, and it exited ${flagged.status}`);
    }
    if (json?.status !== 2 || !oneLine(json.output).includes('--json is not implemented by this command')) {
      problems.push(`${PAGE} says \`secretless-ai ${command} --json\` is refused with exit 2, and it exited ${json?.status}`);
    }
  }
  return problems;
}

describe.skipIf(process.platform === 'win32')('a flag a command does not have, on every command of the built CLI', () => {
  const { table } = builtCommands();
  const items = page.split('\n').filter(line => line.includes(RULE));
  const warners = namedIn((items[0] ?? '').split(RULE)[0], table);
  const runs = new Map<string, FlagRuns>();

  /** A run in an empty project, with the `local` backend configured and nothing stored. */
  const run = async (...argv: string[]): Promise<Run> => {
    const dirs = freshDirs();
    await backend('local')(dirs);
    return start(builtCli(), argv, dirs.project, envOf(dirs), path.join(dirs.scratch, 'output'), COMMAND_TIMEOUT_MS);
  };

  beforeAll(async () => {
    const waiting = [...table];
    await Promise.all(Array.from({ length: AT_ONCE }, async () => {
      for (let command = waiting.shift(); command; command = waiting.shift()) {
        const flagged = await run(command, NO_SUCH_FLAG);
        // The run without the flag and the one with `--json`, for a command the page says warns.
        const more = warners.includes(command) ? { bare: await run(command), json: await run(command, '--json') } : {};
        runs.set(command, { flagged, ...more });
      }
    }));
  }, 600_000);

  it('the sentence stands once, in a list item that names the commands that warn', () => {
    expect(items).toHaveLength(1);
    expect(items[0].startsWith('- ')).toBe(true);
    // Guards against passing because no name was read from the item.
    expect(warners.length).toBeGreaterThan(0);
  });

  it('the sentence under "The other commands" names the same commands', () => {
    const sentences = page.split(WARNERS).slice(1).map(rest => rest.split(/\.(?:\s|$)/)[0]);
    expect(sentences).toHaveLength(1);
    expect(namedIn(sentences[0], table)).toEqual(warners);
  });

  it('each command the item does not name is refused with exit 2, and each it names warns and goes on', () => {
    expect([...runs.keys()].sort()).toEqual([...table].sort());
    expect(flagProblems(warners, runs).join('\n')).toBe('');
  });

  it('fails with the name of a command the item is wrong about', () => {
    // A command that warns and is taken out of the item, which is the page as it was before the item named any.
    for (const command of warners) {
      const problems = flagProblems(warners.filter(name => name !== command), runs);
      expect(problems, command).toHaveLength(1);
      expect(problems[0], command).toContain(`\`secretless-ai ${command} ${NO_SUCH_FLAG}\` is refused with exit 2`);
    }
    expect(flagProblems([], runs)).toHaveLength(warners.length);
    // A command that refuses and is put into the item.
    const refusing = table.find(name => !warners.includes(name)) as string;
    expect(flagProblems([...warners, refusing], runs).join('\n')).toContain(`\`secretless-ai ${refusing} ${NO_SUCH_FLAG}\` warns and goes on`);
  });
});
