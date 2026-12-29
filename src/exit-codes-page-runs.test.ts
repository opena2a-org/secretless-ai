import { afterAll, describe, expect, it } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { LocalBackend } from './backends/local';
import { builtCli, start, walkEnv } from './readme-walk.test-support';
import type { WalkDirs } from './readme-walk.test-support';

/**
 * docs/exit-codes.md is the page a CI step or a shell condition is written
 * from, so a wrong code on it lets a pipeline pass that should stop. This test
 * reads the page when it runs, takes every claim that a command under a
 * condition exits with a code, makes that condition in a new project under a
 * new HOME, runs the built CLI there and compares the code.
 *
 * A claim is one of three things (`claimsOf`):
 *   - a row of a table whose first column is `Exit code`. The run must also
 *     print the line the row quotes, so that a run which exited with the right
 *     code for another reason does not pass for the row;
 *   - a code in a sentence: `exits 2`, `exited 0`, `gave ... exit 1`,
 *     `receives 1`;
 *   - an item of a list whose lead-in, a line that ends in a colon, states the
 *     code for every item under it.
 *
 * The code always comes from the page and the condition from RUNS. ROWS, PROSE
 * and ITEMS say which runs make the condition of which claim; one run serves
 * every claim about the same condition and is started once. Where the page
 * says the same of several files, one run holds all of them when its output or
 * its code tells about each: 13 unreadable files and exit 0 is 13 files passed
 * over.
 *
 * It fails when a run exits with another code than the page gives, when a
 * claim has neither a run nor an entry in NOT_RUN, when an entry of a table
 * is no longer on the page, and when the page names a command the built CLI
 * does not list.
 *
 * The CLI is started by `start` of readme-walk.test-support.ts with the
 * environment of `walkEnv`: built from nothing, the OS keychain and telemetry
 * off, and a PATH that holds node and, for `run -- sh -c ...`, sh.
 *
 * Not looked at: a sentence that says what a code means and not that a command
 * returns it (`Exit 0 is not a statement that ...`, see GLOSS), and the shell
 * example at the end of the page.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/exit-codes.md';
const COMMAND_TIMEOUT_MS = 30_000;
const VERSION: string = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')).version;

// ---------------------------------------------------------------------------
// The conditions
// ---------------------------------------------------------------------------

/** A value in the format of an Anthropic API key, new for each run of this file. */
const KEY = [['sk', 'ant', 'api03'].join('-'), `${crypto.randomBytes(48).toString('hex').slice(0, 93)}AA`].join('-');
const WORD = 'placeholder-value';

interface Case {
  argv: string[];
  /** Puts the condition in place, in a project and a HOME that hold nothing. */
  lay?: (dirs: WalkDirs) => void | Promise<void>;
  /** Runs in the project and HOME another run left, in place of new ones. */
  after?: string;
  env?: Record<string, string>;
  /** Text the output must hold, beside the line of a table row. */
  shows?: string[];
  /** For `run`: the code the started command exits with, where the page says `run` hands it on. */
  handsOn?: number;
  /** Takes a permission away, which does not bind root. */
  locks?: true;
}

const put = (root: string, files: Record<string, string>): void => {
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
};
const project = (files: Record<string, string>) => (d: WalkDirs): void => put(d.project, files);
const home = (files: Record<string, string>) => (d: WalkDirs): void => put(d.home, files);
const all = (...steps: Array<(d: WalkDirs) => void>) => (d: WalkDirs): void => steps.forEach(step => step(d));

const locked: string[] = [];
const lock = (where: 'project' | 'home', mode: number, ...names: string[]) => (d: WalkDirs): void => {
  for (const name of names) {
    const target = path.join(d[where], name);
    fs.chmodSync(target, mode);
    locked.push(target);
  }
};
/** No read permission on a file. */
const unreadable = (where: 'project' | 'home', ...names: string[]) => lock(where, 0o000, ...names);
/** Read but no search permission on a directory. */
const unsearchable = (...names: string[]) => lock('home', 0o600, ...names);

const each = (names: string[], text: string): Record<string, string> => Object.fromEntries(names.map(n => [n, text]));
const backend = (name: string) => home({ '.secretless-ai/config.json': JSON.stringify({ backend: name }) });

const CLEAN = 'const a = 1;\n';
const SOURCE = `const k = "${KEY}";\n`;
const TEXT = `the key is ${KEY}\n`;
/** `text` on one line that is over the 4,096 characters a line may have. */
const long = (text: string): string => `${text.trimEnd()} ${'x '.repeat(2050)}\n`;
const MB = 1024 * 1024;
const bigger = (text: string, size: number): string => text + '# filler\n'.repeat(Math.ceil(size / 9));

const HOME_FILES = ['.claude/CLAUDE.md', '.claude/settings.json', '.claude.json', '.cursor/mcp.json'];
/** The files of HOME_FILES as a credential on a line of its own, which is line 2. */
const homeFiles = (text = `\n${TEXT}`) => home(each(HOME_FILES, text));

const KEY_SET = { ANTHROPIC_API_KEY: KEY };
const BOTH = ['.env', 'CLAUDE.md'];
const VERIFY_HOME = ['.claude/CLAUDE.md', '.claude/settings.json'];
/** The project files `verify` reads beside `.env` and `CLAUDE.md`. */
const VERIFY_PROJECT = [
  '.cursorrules', '.windsurfrules', '.clinerules', '.github/copilot-instructions.md', '.claude/settings.json',
  '.cursor/mcp.json', '.vscode/mcp.json', 'mcp.json', '.mcp.json', '.env.local', 'config.json',
];
const PASS = 'PASS Secrets accessible via env vars';
const NOTHING_FOUND = 'No hardcoded credentials found.';

/** `count` transcripts, the first the oldest and the one that holds the credential. */
const transcripts = (count: number) => (d: WalkDirs): void => {
  for (let i = 0; i < count; i++) {
    const name = `.claude/projects/demo/session-${i}.jsonl`;
    const content = i === 0 ? TEXT.trim() : 'nothing here';
    put(d.home, { [name]: `${JSON.stringify({ type: 'user', message: { role: 'user', content } })}\n` });
    const at = new Date(Date.now() - (count - i) * 60_000);
    fs.utimesSync(path.join(d.home, name), at, at);
  }
};

const UNREADABLE_HISTORY = all(home({ '.zsh_history': 'ls\n' }), unreadable('home', '.zsh_history'));
const HALF_READ_HISTORY = all(home({ '.bash_history': 'ls\n', '.zsh_history': 'ls\n' }), unreadable('home', '.zsh_history'));
const LONG_HISTORY = home({ '.zsh_history': 'ls\n'.repeat(10_001) });
const LONG_LINE_HISTORY = home({ '.zsh_history': long('ls') });

const EXPORTS = `export ANTHROPIC_API_KEY=${WORD}\n`;
const ENV_FILE = project({ '.env': `DEMO_WORD=${WORD}\n` });

/**
 * A store with a NUL byte in a value and in a name. `import` and `secret set`
 * refuse one, so it is written with the store's own code, under the key the
 * CLI derives from this HOME and an environment without USER.
 */
const NUL_STORE = async (d: WalkDirs): Promise<void> => {
  backend('local')(d);
  const store = new LocalBackend({ storeDir: path.join(d.home, '.secretless-ai/store'), key: `${d.home}-secretless-default` });
  await store.store('secret/NUL_VALUE', `${WORD}\0`);
  await store.store('secret/NUL\0NAME', WORD);
};

/** Each run by name. A name says the condition, for the claims under it and for a failure. */
const RUNS: Record<string, Case> = {
  // The program itself.
  'no command': { argv: [], shows: ['npx secretless-ai scan'] },
  '--help': { argv: ['--help'] },
  '--version': { argv: ['--version'], shows: [VERSION] },
  'scan --help': { argv: ['scan', '--help'], shows: ['Usage:'] },
  'unknown command': { argv: ['nosuch'], shows: ['Unknown command: nosuch'] },

  // scan
  'scan: clean': { argv: ['scan'], lay: project({ 'a.js': CLEAN }) },
  'scan: clean, --json': { argv: ['scan', '--json'], lay: project({ 'a.js': CLEAN }), shows: ['"findings": []'] },
  'scan: hidden by --min-confidence': { argv: ['scan', '--min-confidence', '0.99'], lay: project({ 'a.js': SOURCE }) },
  'scan: long lines': { argv: ['scan'], lay: project({ 'a.js': long(SOURCE), '.env': long(`ANTHROPIC_API_KEY=${KEY}`) }), shows: [NOTHING_FOUND] },
  'scan: long line, file as target': { argv: ['scan', 'a.js'], lay: project({ 'a.js': long(SOURCE) }), shows: [NOTHING_FOUND] },
  'scan: long line, --json': {
    argv: ['scan', '--json'], lay: project({ 'a.js': long(SOURCE) }),
    shows: ['"findings": []'],
  },
  'scan: long lines in home': { argv: ['scan'], lay: all(project({ 'a.js': CLEAN }), homeFiles(long(TEXT))), shows: [NOTHING_FOUND] },
  'scan: unreadable in home': {
    argv: ['scan'], lay: all(project({ 'a.js': CLEAN }), homeFiles(), unreadable('home', ...HOME_FILES)), locks: true,
    shows: [NOTHING_FOUND],
  },
  'scan: unreadable in home, --json': {
    argv: ['scan', '--json'], lay: all(project({ 'a.js': CLEAN }), homeFiles(), unreadable('home', ...HOME_FILES)), locks: true,
    shows: ['"findings": []', '"unreadable": 0'],
  },
  'scan: readable in home': {
    argv: ['scan'], lay: all(project({ 'a.js': CLEAN }), homeFiles()),
    shows: HOME_FILES.map(name => `~/${name}:2`),
  },
  'scan: unsearchable in home': {
    argv: ['scan'], lay: all(project({ 'a.js': CLEAN }), homeFiles(), (d) => fs.rmSync(path.join(d.home, '.claude.json')), unsearchable('.claude', '.cursor')),
    locks: true, shows: [NOTHING_FOUND],
  },
  'scan: over the cap in home': {
    argv: ['scan', '--max-file-size', '1kb'], lay: all(project({ 'a.js': CLEAN }), homeFiles(bigger(TEXT, 2048))),
    shows: ['skipped for size, so not known to be clean.', ...HOME_FILES],
  },
  'scan: 11 MB in home': {
    argv: ['scan'], lay: all(project({ 'a.js': CLEAN }), home({ '.claude/CLAUDE.md': bigger(TEXT, 11 * MB) })),
    shows: ['1 file skipped for size, so not known to be clean.', '.claude/CLAUDE.md'],
  },
  ...Object.fromEntries(HOME_FILES.map((name): [string, Case] => [`scan: unreadable ~/${name} as target`, {
    argv: ['scan', `~/${name}`], lay: all(homeFiles(), unreadable('home', name)), locks: true,
    shows: ['1 path could not be read, so not known to be clean.'],
  }])),
  'scan: target in an unsearchable folder': {
    argv: ['scan', '~/.claude/CLAUDE.md'], lay: all(homeFiles(), unsearchable('.claude')), locks: true,
    shows: ['Permission denied: '],
  },
  'scan: clean target, credential in home': { argv: ['scan', 'a.js'], lay: all(project({ 'a.js': CLEAN }), homeFiles()), shows: [NOTHING_FOUND] },
  'scan: regex comment': { argv: ['scan'], lay: project({ 'a.js': `// regex ${KEY}\n` }), shows: [NOTHING_FOUND] },
  'scan: regex comment, file as target': { argv: ['scan', 'a.js'], lay: project({ 'a.js': `// regex ${KEY}\n` }), shows: [NOTHING_FOUND] },
  'scan: code line that ends in // regex': { argv: ['scan'], lay: project({ 'a.js': `${SOURCE.trimEnd()} // regex\n` }), shows: ['1 credential found'] },
  'scan: in node_modules': { argv: ['scan'], lay: project({ 'a.js': CLEAN, 'node_modules/b.js': SOURCE }), shows: ['node_modules'] },
  'scan: in test': { argv: ['scan'], lay: project({ 'a.js': CLEAN, 'test/b.js': SOURCE }), shows: ['test'] },
  'scan: in notes.xyz': { argv: ['scan'], lay: project({ 'a.js': CLEAN, 'notes.xyz': TEXT }), shows: ['notes.xyz'] },
  'scan: notes.xyz as target': { argv: ['scan', 'notes.xyz'], lay: project({ 'notes.xyz': TEXT }), shows: ['1 credential found'] },
  'scan: link out of the folder': {
    argv: ['scan'],
    lay: all(project({ 'a.js': CLEAN }), (d) => {
      put(d.scratch, { 'outside/b.js': SOURCE });
      fs.symlinkSync(path.join(d.scratch, 'outside'), path.join(d.project, 'link'));
    }),
  },
  'scan: finding': { argv: ['scan'], lay: project({ 'a.js': SOURCE }), shows: ['1 credential found'] },
  'scan: finding in a file target': { argv: ['scan', 'a.js'], lay: project({ 'a.js': SOURCE }) },
  'scan: finding, --json': { argv: ['scan', '--json'], lay: project({ 'a.js': SOURCE }), shows: ['"findings": [ {'] },
  'scan: finding, --format sarif': { argv: ['scan', '--format', 'sarif'], lay: project({ 'a.js': SOURCE }), shows: ['"runs"'] },
  'scan: finding, --explain': { argv: ['scan', '--explain'], lay: project({ 'a.js': SOURCE }), shows: ['Found 1 credential(s):'] },
  'scan: file cap': { argv: ['scan', '--max-files', '1'], lay: project({ 'a.js': CLEAN, 'b.js': CLEAN }) },
  'scan: unreadable source file': { argv: ['scan'], lay: all(project({ 'a.js': CLEAN, 'b.js': SOURCE }), unreadable('project', 'b.js')), locks: true, shows: ['b.js'] },
  'scan: unreadable .env': {
    argv: ['scan'], lay: all(project({ 'a.js': CLEAN, '.env': TEXT }), unreadable('project', '.env')), locks: true,
    shows: ['1 path could not be read, so not known to be clean.', '.env'],
  },
  'scan: unreadable target': { argv: ['scan', 'b.js'], lay: all(project({ 'b.js': SOURCE }), unreadable('project', 'b.js')), locks: true },
  'scan: size cap': { argv: ['scan', '--max-file-size', '1kb'], lay: project({ 'a.js': bigger(CLEAN, 2048) }) },
  'scan: .secretlessignore': { argv: ['scan'], lay: project({ 'a.js': CLEAN, 'b.js': SOURCE, '.secretlessignore': 'b.js\n' }) },
  'scan: missing target': { argv: ['scan', 'missing.js'] },
  'scan: missing target, --json': { argv: ['scan', 'missing.js', '--json'], shows: ['File or directory not found: '] },
  'scan: --jsno': { argv: ['scan', '--jsno'] },
  'scan: --max-files 0': { argv: ['scan', '--max-files', '0'] },
  'scan: --json --format sarif': { argv: ['scan', '--json', '--format', 'sarif'] },

  // scan --history
  'history: clean': { argv: ['scan', '--history'], lay: home({ '.zsh_history': 'ls\n' }) },
  'history: none': { argv: ['scan', '--history'] },
  'history: unreadable': { argv: ['scan', '--history'], lay: UNREADABLE_HISTORY, locks: true },
  'history: one of two unreadable': { argv: ['scan', '--history'], lay: HALF_READ_HISTORY, locks: true },
  'history: over 10,000 lines': { argv: ['scan', '--history'], lay: LONG_HISTORY },
  'history: long line': { argv: ['scan', '--history'], lay: LONG_LINE_HISTORY },
  'history: unreadable, --json': { argv: ['scan', '--history', '--json'], lay: UNREADABLE_HISTORY, locks: true, shows: ['"notRead"', '.zsh_history'] },
  'history: one of two unreadable, --json': { argv: ['scan', '--history', '--json'], lay: HALF_READ_HISTORY, locks: true, shows: ['"notRead"', '.zsh_history'] },
  'history: over 10,000 lines, --json': { argv: ['scan', '--history', '--json'], lay: LONG_HISTORY, shows: ['"notRead"', '.zsh_history'] },
  'history: long line, --json': { argv: ['scan', '--history', '--json'], lay: LONG_LINE_HISTORY, shows: ['"notRead"', '.zsh_history'] },
  'history: finding': { argv: ['scan', '--history'], lay: home({ '.zsh_history': `export K=${KEY}\n` }) },
  'history: with a path': { argv: ['scan', '--history', './x'] },

  // verify
  'verify: key set': { argv: ['verify'], env: KEY_SET },
  'verify: unreadable': { argv: ['verify'], env: KEY_SET, lay: all(project(each(BOTH, TEXT)), unreadable('project', ...BOTH)), locks: true, shows: [PASS] },
  'verify: over 10 MB': { argv: ['verify'], env: KEY_SET, lay: project(each(BOTH, bigger(TEXT, 10 * MB))), shows: [PASS] },
  'verify: long lines': { argv: ['verify'], env: KEY_SET, lay: project(each(BOTH, long(TEXT))), shows: ['files read: CLAUDE.md, .env'] },
  'verify: no key set': { argv: ['verify'], shows: ['AI context: clean (no credentials found)'] },
  'verify: in .env, key set': { argv: ['verify'], env: KEY_SET, lay: project({ '.env': TEXT }), shows: ['FAIL'] },
  'verify: in CLAUDE.md, no key set': { argv: ['verify'], lay: project({ 'CLAUDE.md': TEXT }), shows: ['FAIL'] },
  'verify: linked transcript': {
    argv: ['verify'], env: KEY_SET,
    lay: (d) => {
      put(d.scratch, { 'session.jsonl': '{}\n' });
      fs.mkdirSync(path.join(d.home, '.claude/projects/demo'), { recursive: true });
      fs.symlinkSync(path.join(d.scratch, 'session.jsonl'), path.join(d.home, '.claude/projects/demo/session.jsonl'));
    },
    shows: ['NOT CHECKED'],
  },
  'verify: backend nosuch': { argv: ['verify'], env: KEY_SET, lay: backend('nosuch') },
  'verify: missing directory': { argv: ['verify', 'missing'] },
  'verify: --jsno': { argv: ['verify', '--jsno'] },
  'verify: --json': { argv: ['verify', '--json'], shows: ['--json is not implemented by this command'] },
  'verify: the other files unreadable': {
    argv: ['verify'], env: KEY_SET, locks: true, shows: [PASS],
    lay: all(
      project(each(VERIFY_PROJECT, TEXT)), home(each(VERIFY_HOME, TEXT)),
      unreadable('project', ...VERIFY_PROJECT), unreadable('home', ...VERIFY_HOME),
    ),
  },
  'verify: the other files readable': {
    argv: ['verify'], env: KEY_SET, lay: all(project(each(VERIFY_PROJECT, TEXT)), home(each(VERIFY_HOME, TEXT))),
    shows: ['FAIL', ...VERIFY_PROJECT, ...VERIFY_HOME.map(name => `~/${name}`)],
  },
  'verify: home files over 10 MB': { argv: ['verify'], env: KEY_SET, lay: home(each(VERIFY_HOME, bigger(TEXT, 10 * MB))), shows: [PASS] },
  'verify: home files with long lines': { argv: ['verify'], env: KEY_SET, lay: home(each(VERIFY_HOME, long(TEXT))), shows: [PASS] },
  'verify: sixth transcript': { argv: ['verify'], env: KEY_SET, lay: transcripts(6), shows: ['files read: 5 recent transcripts', PASS] },
  'verify: fifth transcript': { argv: ['verify'], env: KEY_SET, lay: transcripts(5), shows: ['FAIL'] },

  // status
  'status: not set up': { argv: ['status'] },
  'status: set up': { argv: ['status'], after: 'init: empty folder' },
  'status: not set up, --json': { argv: ['status', '--json'] },
  'status: missing directory': { argv: ['status', 'missing'] },
  'status: backend nosuch': { argv: ['status'], lay: backend('nosuch') },
  'status: --jsno': { argv: ['status', '--jsno'] },
  'status: not set up, with a credential': { argv: ['status'], lay: project({ 'a.js': SOURCE }), shows: ['1 credential detected in project files', 'Not protected'] },

  // doctor
  'doctor: nothing': { argv: ['doctor'], lay: backend('local') },
  'doctor: stored secret': { argv: ['doctor'], after: 'import: .env' },
  'doctor: healthy': { argv: ['doctor'], lay: home({ '.zshenv': EXPORTS }), env: { ANTHROPIC_API_KEY: WORD } },
  'doctor: --fix': { argv: ['doctor', '--fix'], lay: home({ '.zshrc': EXPORTS }) },
  'doctor: git credentials': {
    argv: ['doctor'], lay: all(backend('local'), home({ '.git-credentials': `https://${['demo', WORD].join(':')}@git.example.com\n` })),
  },
  'doctor: unreadable profile': { argv: ['doctor'], lay: all(backend('local'), home({ '.zshenv': EXPORTS }), unreadable('home', '.zshenv')), locks: true },
  'doctor: vault not reachable': { argv: ['doctor'], lay: backend('vault') },
  'doctor --fix: vault not reachable': { argv: ['doctor', '--fix'], lay: backend('vault'), shows: ['The secret store could not be read'] },
  'secret list: vault not reachable': {
    argv: ['secret', 'list'], lay: backend('vault'),
    shows: ['Error: Configured backend "vault" is not reachable: VAULT_ADDR and VAULT_TOKEN must be set'],
  },
  'doctor: broken': { argv: ['doctor'], lay: home({ '.zshrc': EXPORTS }) },
  'doctor: degraded': { argv: ['doctor'], lay: home({ '.zshrc': EXPORTS }), env: { ANTHROPIC_API_KEY: WORD } },
  'doctor: plain text': { argv: ['doctor'], lay: home({ '.zshenv': `export DEMO_TOKEN=${KEY}\n` }) },
  'doctor --fix: plain text': { argv: ['doctor', '--fix'], lay: home({ '.zshenv': `export DEMO_TOKEN=${KEY}\n` }) },
  'doctor: credential under another name': { argv: ['doctor'], lay: home({ '.zshenv': `export DEMO_SETTING=${KEY}\n` }), shows: ['~/.zshenv (RECOMMENDED): no keys'] },
  'doctor: backend nosuch': { argv: ['doctor'], lay: backend('nosuch') },
  'doctor: --fixx': { argv: ['doctor', '--fixx'] },
  'doctor: argument': { argv: ['doctor', 'now'] },

  // init
  'init: empty folder': { argv: ['init'] },
  'init: second run': { argv: ['init'], after: 'init: empty folder' },
  'init: refused path': {
    argv: ['init'],
    lay: (d) => {
      put(d.scratch, { rules: 'rules\n' });
      put(d.project, { 'CLAUDE.md': 'notes\n' });
      fs.symlinkSync(path.join(d.scratch, 'rules'), path.join(d.project, '.windsurfrules'));
    },
  },
  'init: settings with a comment': { argv: ['init'], lay: project({ '.claude/settings.json': '// a comment\n{}\n' }) },
  'init: settings that are a list': { argv: ['init'], lay: project({ '.claude/settings.json': '[]\n' }) },
  'init: rules it does not read': { argv: ['init'], lay: project({ '.secretless-rules.yaml': 'nosuch-one: 1\nnosuch-two: 2\n' }) },
  'init: missing directory': { argv: ['init', 'missing'] },
  'init: file': { argv: ['init', 'a.js'], lay: project({ 'a.js': CLEAN }) },
  'init: --ci': { argv: ['init', '--ci'] },
  'init: two directories': { argv: ['init', 'a', 'b'], lay: project({ 'a/a.js': CLEAN, 'b/b.js': CLEAN }) },
  'init: dangling link': {
    argv: ['init', 'link'], lay: d => fs.symlinkSync(path.join(d.project, 'missing'), path.join(d.project, 'link')),
    shows: ['is a symbolic link to a path that does not exist'],
  },
  'init: under a file': { argv: ['init', 'a.js/sub'], lay: project({ 'a.js': CLEAN }), shows: ['which is a file, so no directory can be made there'] },
  'init: unreadable settings': {
    argv: ['init'], lay: all(project({ '.claude/settings.json': '{}\n' }), unreadable('project', '.claude/settings.json')), locks: true,
    shows: ['Could not update .claude/settings.json'],
  },
  'init: rules refused': { argv: ['init'], lay: d => fs.mkdirSync(path.join(d.project, '.secretless-rules.yaml')), shows: ['.secretless-rules.yaml'] },

  // run. The store is the one `import .env` left.
  ...Object.fromEntries([7, 0, 1, 2, 3].map((code): [string, Case] => [`run: exit ${code}`, {
    argv: ['run', '--only', 'DEMO_WORD', '--', 'sh', '-c', `exit ${code}`], after: 'import: .env', handsOn: code,
  }])),
  'run: nothing stored': { argv: ['run', '--', 'sh', '-c', 'exit 1'], lay: backend('local'), handsOn: 1, shows: ['secretless: No secrets found.'] },
  'run: name not stored': { argv: ['run', '--only', 'NO_SUCH_NAME', '--', 'sh', '-c', 'exit 7'], after: 'import: .env' },
  'run: value on the command line': { argv: ['run', '--only', 'DEMO_WORD', '--', 'echo', WORD], after: 'import: .env' },
  'run: no such program': { argv: ['run', '--only', 'DEMO_WORD', '--', 'no-such-program-here'], after: 'import: .env' },
  'run: no such profile': { argv: ['run', '--profile', 'nosuch', '--', 'sh', '-c', 'exit 7'], after: 'import: .env' },
  'run: signal': { argv: ['run', '--only', 'DEMO_WORD', '--', 'sh', '-c', 'kill -TERM $$'], after: 'import: .env' },
  'run: no --': { argv: ['run', 'sh'] },
  'run: nothing after --': { argv: ['run', '--'] },
  'run: --onyl': { argv: ['run', '--onyl', 'DEMO_WORD', '--', 'sh', '-c', 'exit 7'] },
  'run: NUL byte': { argv: ['run', '--', 'sh', '-c', 'exit 7'], lay: NUL_STORE, shows: ['NUL_VALUE'] },

  // import
  'import: .env': { argv: ['import', '.env'], lay: all(backend('local'), ENV_FILE) },
  'import: no KEY=value line': { argv: ['import', '.env'], lay: all(backend('local'), project({ '.env': '# nothing\n' })) },
  'import --detect: .env': { argv: ['import', '--detect'], lay: all(backend('local'), ENV_FILE) },
  'import --detect: no .env': { argv: ['import', '--detect'], lay: backend('local') },
  'import --detect: backend nosuch': { argv: ['import', '--detect'], lay: all(backend('nosuch'), ENV_FILE), shows: ['Total: 0 secret(s) imported.'] },
  'import --detect: unreadable': {
    argv: ['import', '--detect'], lay: all(backend('local'), ENV_FILE, unreadable('project', '.env')), locks: true,
    shows: ['Total: 0 secret(s) imported.'],
  },
  'import: missing file': { argv: ['import', '.env'], lay: backend('local') },
  'import: backend nosuch': { argv: ['import', '.env'], lay: all(backend('nosuch'), ENV_FILE) },
  'import: no file': { argv: ['import'] },
  'import: --force': { argv: ['import', '.env', '--force'], lay: all(backend('local'), ENV_FILE) },
  'import: --nosuch': { argv: ['import', '.env', '--nosuch'], lay: ENV_FILE, shows: ['Unknown option: --nosuch'] },
};

// ---------------------------------------------------------------------------
// Which runs make the condition of which claim
// ---------------------------------------------------------------------------

/**
 * The rows of the page's tables, by the heading they stand under: the
 * condition as the page writes it, and the runs that make it. A row that names
 * two conditions has a run for each.
 */
const ROWS: Record<string, Array<[condition: string, runs: string[]]>> = {
  'What the three codes mean': [
    ['The command ran and its code reports no failure. In the runs listed under this table a failure or an unread part is in the text only, or in neither the code nor the text.', ['scan: clean']],
    ['The command ran and the answer is a failure: a credential was found, a part was not read, a check did not pass, or the work was not done. The runs listed under this table are the exceptions.', ['scan: finding']],
    ['The command line was refused before anything ran. Nothing was read and nothing was changed.', ['unknown command']],
  ],
  '`secretless-ai scan`': [
    ['No credential was found and no unread part was reported, here in a folder that holds one source file, with an empty home directory.', ['scan: clean']],
    ['A match was found and `--min-confidence` hid it, here at `0.99`.', ['scan: hidden by --min-confidence']],
    ['A file holds a credential on a line longer than 4,096 characters, here 4,169. The file is read and that line is not, and no line of the output says so.', ['scan: long lines']],
    ['`~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude.json` or `~/.cursor/mcp.json` holds a credential and has no read permission. The file is passed over, and no line of the output names it.', ['scan: unreadable in home']],
    ['`~/.claude` or `~/.cursor` has no search permission, and a file the scan reads inside it holds a credential. The file is passed over, and no line of the output names it.', ['scan: unsearchable in home']],
    ['A source file holds a credential on a comment line that starts with `//` and holds the word `regex`. The file is read and that line is not, and no line of the output says so.', ['scan: regex comment']],
    ['A credential is in a folder the scan does not enter, here `node_modules` or `test`. The folder is named in the text.', ['scan: in node_modules', 'scan: in test']],
    ['A credential is in a file of a type the scan does not open, here `notes.xyz`. The file is named in the text.', ['scan: in notes.xyz']],
    ['A link inside the folder points to a directory outside it. The scan does not follow it, says so, and stays clean.', ['scan: link out of the folder']],
    ['A credential was found, in a folder or in one file given as the target.', ['scan: finding', 'scan: finding in a file target']],
    ['No credential was found, but the scan stopped at the file cap, here with `--max-files 1` over two files.', ['scan: file cap']],
    ['No credential was found, but a file of the scanned folder, or the file given as the target, could not be read.', ['scan: unreadable source file', 'scan: unreadable target']],
    ['No credential was found, but a file was over the size cap, here with `--max-file-size 1kb`.', ['scan: size cap']],
    ['No credential was found, but the folder\'s own `.secretlessignore` excluded a file.', ['scan: .secretlessignore']],
    ['The target does not exist.', ['scan: missing target']],
    ['A flag `scan` does not have, here `--jsno`.', ['scan: --jsno']],
    ['A flag given a value it cannot use, here `--max-files` given `0`.', ['scan: --max-files 0']],
    ['`--json` given together with `--format sarif`.', ['scan: --json --format sarif']],
    ['Every history file that exists was read whole, and none holds a credential. With no history file at all the run is the same.', ['history: clean', 'history: none']],
    ['No credential was found, but the one history file, here `~/.zsh_history`, could not be read. Nothing was scanned.', ['history: unreadable']],
    ['No credential was found in `~/.bash_history`, but `~/.zsh_history` could not be read.', ['history: one of two unreadable']],
    ['No credential was found, but the file holds more than 10,000 lines, here 10,001. Only the last 10,000 are read.', ['history: over 10,000 lines']],
    ['No credential was found, but a line is longer than 4,096 characters and was not read.', ['history: long line']],
    ['A history file holds a credential.', ['history: finding']],
    ['A path was given with `--history`, here `./x`.', ['history: with a path']],
  ],
  '`secretless-ai verify`': [
    ['A known API key variable is set in the environment, and no credential is in AI context or a transcript.', ['verify: key set']],
    ['A key variable is set, and `.env` or `CLAUDE.md` holds a credential and has no read permission. The file is passed over, and no line of the output names it.', ['verify: unreadable']],
    ['A key variable is set, and `.env` or `CLAUDE.md` holds a credential and is over 10 MB. The file is passed over, and no line of the output names it.', ['verify: over 10 MB']],
    ['A key variable is set, and `.env` or `CLAUDE.md` holds a credential on a line longer than 4,096 characters, here 4,173 and 4,154. The file is read and that line is not, and no line of the output says so.', ['verify: long lines']],
    ['No known API key variable is set in the environment. This is the state of a project just set up, before a key is stored.', ['verify: no key set']],
    ['A credential is in a file an AI tool reads, here `.env` or `CLAUDE.md`, whether or not a key variable is set.', ['verify: in .env, key set', 'verify: in CLAUDE.md, no key set']],
    ['A key variable is set and nothing was found, but a transcript was not read, here a symbolic link under `~/.claude/projects`.', ['verify: linked transcript']],
    ['A key variable is set and nothing was found, but the configuration names a backend this version does not implement.', ['verify: backend nosuch']],
    ['The directory given does not exist.', ['verify: missing directory']],
    ['A flag `verify` does not have, here `--jsno`.', ['verify: --jsno']],
  ],
  '`secretless-ai status`': [
    ['The project is not set up.', ['status: not set up']],
    ['The project was set up with `secretless-ai init`.', ['status: set up']],
    ['`secretless-ai status --json` in a project that is not set up.', ['status: not set up, --json']],
    ['The directory given does not exist.', ['status: missing directory']],
    ['The configuration names a backend this version does not implement. The rest of the report is still printed.', ['status: backend nosuch']],
    ['A flag `status` does not have, here `--jsno`.', ['status: --jsno']],
  ],
  '`secretless-ai doctor`': [
    ['No known key is in the environment or a shell profile, and nothing is stored.', ['doctor: nothing']],
    ['No known key is in the environment or a shell profile, and the store holds a secret.', ['doctor: stored secret']],
    ['Every known key a profile exports is in the profile every shell reads.', ['doctor: healthy']],
    ['`secretless-ai doctor --fix` copied an export line to the profile every shell reads.', ['doctor: --fix']],
    ['A git credential file holds a credential in plain text. It is a warning and does not set the code.', ['doctor: git credentials']],
    ['A profile exists and could not be read, so it was not checked.', ['doctor: unreadable profile']],
    ['No key was found, and the secret store could not be read, here because the configuration names the `vault` backend and neither `VAULT_ADDR` nor `VAULT_TOKEN` is set.', ['doctor: vault not reachable']],
    ['A profile holds a credential in plain text under a name that is not a known key and does not end in a word such as `TOKEN`, `PASSWORD` or `KEY`, here `DEMO_SETTING`. `doctor` goes by the name and not by the value, and no line of the output names it.', ['doctor: credential under another name']],
    ['A profile read only by interactive shells exports a known key, and the environment does not hold it.', ['doctor: broken']],
    ['The same profile exports the key, and the environment holds it too.', ['doctor: degraded']],
    ['A profile holds a secret in plain text under a name that is not a known key and ends in a word such as `TOKEN`, `PASSWORD` or `KEY`, here `DEMO_TOKEN`. `--fix` does not change this, and exited 1 as well.', ['doctor: plain text', 'doctor --fix: plain text']],
    ['No key was found, and the configuration names a backend this version does not implement, so the store was not read.', ['doctor: backend nosuch']],
    ['A flag `doctor` does not have, here `--fixx`.', ['doctor: --fixx']],
    ['An argument, here the word `now`. `doctor` takes none.', ['doctor: argument']],
  ],
  '`secretless-ai init`': [
    ['Every detected tool was set up. With no tool detected, here an empty folder, that is Claude Code.', ['init: empty folder']],
    ['A second run in the same project, with nothing left to change.', ['init: second run']],
    ['A tool was left not configured because `init` refused the path of its instruction file, here a `.windsurfrules` that is a symbolic link. The other detected tools were still set up.', ['init: refused path']],
    ['`.claude/settings.json` could not be merged into: it held a comment, or its top level was a list and not an object. Claude Code was left not configured.', ['init: settings with a comment', 'init: settings that are a list']],
    ['`.secretless-rules.yaml` holds lines this version does not read, so part of the rules is not in force.', ['init: rules it does not read']],
    ['The directory given does not exist. Nothing was written.', ['init: missing directory']],
    ['The path given is a file. Nothing was written.', ['init: file']],
    ['A flag `init` does not have, here `--ci`.', ['init: --ci']],
    ['Two directories given, here `a` and `b`.', ['init: two directories']],
  ],
  '`secretless-ai run`': [
    ['The command was started with the named secret and exited.', ['run: exit 7']],
    ['The store holds nothing and `--only` was not given. The command is started all the same.', ['run: nothing stored']],
    ['A name given to `--only` is not in the store. The command was not started.', ['run: name not stored']],
    ['The stored value is on the command line of the command. The command was not started.', ['run: value on the command line']],
    ['The command could not be started, here a program that does not exist.', ['run: no such program']],
    ['`--profile` names a profile that is not defined. The command was not started.', ['run: no such profile']],
    ['The command was started and ended by a signal, here `SIGTERM` that it sent to itself.', ['run: signal']],
    ['No `--`, or no command after it.', ['run: no --', 'run: nothing after --']],
    ['A flag `run` does not have before the `--`, here `--onyl`.', ['run: --onyl']],
  ],
  '`secretless-ai import`': [
    ['The `KEY=value` lines of the file were stored.', ['import: .env']],
    ['The file holds no `KEY=value` line. Nothing was stored.', ['import: no KEY=value line']],
    ['`secretless-ai import --detect` found a `.env` file in the current directory and stored its lines.', ['import --detect: .env']],
    ['`secretless-ai import --detect` found no `.env` file. Nothing was stored.', ['import --detect: no .env']],
    ['`secretless-ai import --detect` found a `.env` file and could not import it, here because the configuration names a backend this version does not implement. Nothing was stored.', ['import --detect: backend nosuch']],
    ['`secretless-ai import --detect` found a `.env` file that could not be read. Nothing was stored.', ['import --detect: unreadable']],
    ['The file given does not exist.', ['import: missing file']],
    ['A file was given, here `.env`, and the store could not be used, because the configuration names a backend this version does not implement.', ['import: backend nosuch']],
    ['No file and no `--detect`.', ['import: no file']],
    ['`--force` given with a `.env` file. It applies to an encrypted bundle only.', ['import: --force']],
  ],
};

const HOME_TARGETS = HOME_FILES.map(name => `scan: unreadable ~/${name} as target`);

/**
 * The codes the page gives in its sentences. A quote is the page's own words
 * with `#` where the page has the code, and stands once on the page. For each
 * `#`, in order, the runs that exit with that code.
 */
const PROSE: Array<[quote: string, ...runs: string[][]]> = [
  ['These runs exited # with the failure in the text only', ['import --detect: unreadable']],
  ['These runs exited # over a part that was not read', ['verify: unreadable']],
  ['A file of the scanned folder that could not be read gives exit #', ['scan: unreadable source file']],
  ['A word after `secretless-ai` that is not a command exits #', ['unknown command']],
  [
    'A flag that a command on this page does not have exits #. So does `--json` on a command that does not implement it, such as `verify`.',
    ['scan: --jsno', 'verify: --jsno', 'status: --jsno', 'doctor: --fixx', 'init: --ci', 'run: --onyl', 'import: --nosuch', 'verify: --json'],
  ],
  [
    '`secretless-ai --help`, `secretless-ai --version` and `--help` after a command, such as `secretless-ai scan --help`, exit #. So does `secretless-ai` with nothing after it',
    ['--help', '--version', 'scan --help', 'no command'],
  ],

  // scan
  ['All four runs of `secretless-ai scan` in a clean folder exited #', ['scan: unreadable in home']],
  ['`secretless-ai scan --json` exited # in the same four states', ['scan: unreadable in home, --json']],
  ['With the same file readable, each of the four runs exited #', ['scan: readable in home']],
  ['`~/.claude` or `~/.cursor` left without search permission, the run exited #', ['scan: unsearchable in home']],
  ['a source file and a `.env` there that could not be read each gave the exit # row above', ['scan: unreadable source file', 'scan: unreadable .env']],
  [
    'with `--max-file-size 1kb` each of the four runs exited # with `1 file skipped for size, so not known to be clean.` and the file named under it, and so did `~/.claude/CLAUDE.md` at 11 MB',
    ['scan: over the cap in home', 'scan: 11 MB in home'],
  ],
  [
    '`secretless-ai scan ~/.claude/CLAUDE.md` over the unreadable file exited # with `1 path could not be read, so not known to be clean.`, and so did the run for each of the other three',
    HOME_TARGETS,
  ],
  ['With `~/.claude` not searchable, the same command exited #', ['scan: target in an unsearchable folder']],
  ['`secretless-ai scan a.js` over a clean `a.js` exited #', ['scan: clean target, credential in home']],
  ['counted in `summary.notEntered` or `summary.skippedUnsupported` of `secretless-ai scan --json`. The code stays #', ['scan: in node_modules', 'scan: in notes.xyz']],
  ['`secretless-ai scan notes.xyz` exited #', ['scan: notes.xyz as target']],
  [
    'The run of that row exited # with `No hardcoded credentials found.` over the folder and over the file given as the target, and so did the same value on such a line of a `.env` file',
    ['scan: long lines', 'scan: long line, file as target'],
  ],
  ['`secretless-ai scan --json` over the folder exited #', ['scan: long line, --json']],
  ['The same value on a short line of the same file exited #', ['scan: finding']],
  ['Such a line in each of the four files of the home directory exited #', ['scan: long lines in home']],
  [
    'a credential on such a line of a source file exited #, over the folder and over the file given as the target, and a credential on a code line that ends in `// regex` exited #',
    ['scan: regex comment', 'scan: regex comment, file as target'], ['scan: code line that ends in // regex'],
  ],
  [
    '`secretless-ai scan --json` exited # in a clean folder and # over a finding, `secretless-ai scan --format sarif` and `secretless-ai scan --explain` exited # over the same finding, and with `--json` a missing target exited #',
    ['scan: clean, --json'], ['scan: finding, --json'], ['scan: finding, --format sarif', 'scan: finding, --explain'], ['scan: missing target, --json'],
  ],
  [
    'Unlike `secretless-ai scan` over a folder, which exited # for a file of that folder it could not read, `secretless-ai scan --history` does not exit # for what it could not read',
    ['scan: unreadable source file'], ['scan: unreadable source file'],
  ],
  [
    '`secretless-ai scan --history --json`: it exited # in the same four runs',
    ['history: unreadable, --json', 'history: one of two unreadable, --json', 'history: over 10,000 lines, --json', 'history: long line, --json'],
  ],

  // verify
  ['It exits # when a known key variable is set and it found no credential in what it read', ['verify: key set']],
  ['Exit # with the `WARN` line', ['verify: no key set']],
  ['Exit # with the `PASS` line', ['verify: key set']],
  ['Unlike a transcript that was not read, which gives `NOT CHECKED` and exit #', ['verify: linked transcript']],
  ['all six runs printed `AI context: clean (no credentials found)` and the `PASS` line and exited #', ['verify: unreadable', 'verify: over 10 MB', 'verify: long lines']],
  ['With the same value on a short line of a readable file, each file gave the `FAIL` line and exit #', ['verify: in .env, key set', 'verify: in CLAUDE.md, no key set']],
  [
    'All thirteen runs printed the `PASS` line and exited #, and each of the thirteen files left readable gave the `FAIL` line and exit #',
    ['verify: the other files unreadable'], ['verify: the other files readable'],
  ],
  ['those four runs printed the `PASS` line and exited #', ['verify: home files over 10 MB', 'verify: home files with long lines']],
  ['the run printed `files read: 5 recent transcripts` and the `PASS` line and exited #', ['verify: sixth transcript']],
  ['With five and the credential in the oldest, it printed the `FAIL` line and exited #', ['verify: fifth transcript']],

  // status and doctor
  ['A project that is not set up and holds a credential in a source file also exited #', ['status: not set up, with a credential']],
  [
    'a backend this version does not implement exited #, as in the table, and a backend it implements and could not reach exited #, in `secretless-ai doctor` and `secretless-ai doctor --fix` alike',
    ['doctor: backend nosuch'], ['doctor: vault not reachable', 'doctor --fix: vault not reachable'],
  ],
  ['`secretless-ai secret list`, which the line points to, exited # in the same state', ['secret list: vault not reachable']],

  // init
  [
    '`init` exits # when every AI tool it detected was set up, and # when it leaves a tool not configured or a part of the set-up not in force',
    ['init: empty folder'], ['init: refused path', 'init: rules it does not read'],
  ],
  [
    'In an empty folder it sets up Claude Code and exits #, ending on the line that names the next command; a `secretless-ai status` run after it exits # too',
    ['init: empty folder'], ['status: set up'],
  ],
  ['A run that exits # does not print the `Next:` line', ['init: refused path']],
  ['[init exited # and named a path it refused]', ['init: refused path']],
  [
    'the source also returns # when the directory is a symbolic link whose target is missing, when the path lies under a file, when `.claude/settings.json` cannot be opened, and when the rules file is refused as a whole',
    ['init: dangling link', 'init: under a file', 'init: unreadable settings', 'init: rules refused'],
  ],

  // run
  [
    "`secretless-ai run --only DEMO_WORD -- sh -c 'exit 7'` exited #, and the same command with `exit 0`, `exit 1`, `exit 2` and `exit 3` in place of `exit 7` exited #, #, # and #",
    ['run: exit 7'], ['run: exit 0'], ['run: exit 1'], ['run: exit 2'], ['run: exit 3'],
  ],
  ['The caller receives the code of `run` itself: # or #, as in the table', ['run: name not stored'], ['run: no --']],
  ['It has no exit code to hand on, and the caller receives #', ['run: signal']],
  ['with nothing stored, `run` printed the `No secrets found` line, started the command, and handed on its exit #', ['run: nothing stored']],
  [
    'the source also returns #, without starting the command, when the backend returns no secret although the store lists entries, and when a stored name or value holds a NUL byte',
    ['run: NUL byte'],
  ],

  // import
  ['goes on to the next file, and exits #', ['import --detect: backend nosuch', 'import --detect: unreadable']],
  ['`secretless-ai import .env` exited # over the same unsupported backend', ['import: backend nosuch']],

  // The step at the end of the page.
  ['that exited # over a part nobody read, such as an unreadable `~/.claude/CLAUDE.md`', ['scan: unreadable in home']],
  ['`secretless-ai init` and then `secretless-ai status` both exit # where every detected tool could be set up, as in an empty folder', ['init: empty folder', 'status: set up']],
  ["`secretless-ai verify` exits # there until an API key variable is set in the job's environment", ['verify: no key set']],
];

/** The items of a list whose lead-in gives the code: words that stand in one item, and the runs. */
const ITEMS: Array<[words: string, runs: string[]]> = [
  ['`secretless-ai import --detect` over a `.env` file it could not import', ['import --detect: backend nosuch', 'import --detect: unreadable']],
  [
    '`secretless-ai scan --history` over a history file it could not read, or over lines it did not read',
    ['history: unreadable', 'history: one of two unreadable', 'history: over 10,000 lines', 'history: long line'],
  ],
  ['`secretless-ai scan` over a folder it did not enter, here `node_modules` or `test`, or over a file of a type it does not open', ['scan: in node_modules', 'scan: in test', 'scan: in notes.xyz']],
  ['`secretless-ai doctor` over a shell profile it could not read, or over a secret store it could not read', ['doctor: unreadable profile', 'doctor: vault not reachable']],
  [
    '`secretless-ai verify` over a `.env` or a `CLAUDE.md` that could not be read or is over 10 MB, and over a line of either file longer than 4,096 characters.',
    ['verify: unreadable', 'verify: over 10 MB', 'verify: long lines', 'verify: the other files unreadable', 'verify: home files over 10 MB', 'verify: home files with long lines'],
  ],
  ['`secretless-ai verify` over a transcript that is not one of the five most recent', ['verify: sixth transcript']],
  ['`secretless-ai scan` over `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude.json` or `~/.cursor/mcp.json` when the file could not be read', ['scan: unreadable in home', 'scan: unsearchable in home']],
  ['`secretless-ai scan` over a line longer than 4,096 characters in a file it read, and over a comment line', ['scan: long lines', 'scan: regex comment']],
  ['`secretless-ai scan` with a file as the target, over a credential in one of those four files', ['scan: clean target, credential in home']],
];

/**
 * The claims not run here, quoted as in PROSE, each with the reason. A claim
 * that can be made on one machine without the network is run, not listed.
 */
const NOT_RUN: Array<{ quote: string; reason: string }> = [
  {
    quote: 'the source also returns #, without starting the command, when the backend returns no secret although the store lists entries',
    reason: 'both answers come from the same read of the backend, so it takes a remote store that answers two reads in a row differently',
  },
];

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

interface Claim {
  /** 1-based line of the page. */
  line: number;
  /** The exit code the page gives; null where it says the code is the one of the command `run` started. */
  code: number | null;
  /** The words the claim is known by, for a failure. */
  text: string;
  /** The runs that make its condition; empty when no entry covers it. */
  runs: string[];
  /** What the row quotes of the output. */
  prints?: string;
  /** The command its heading names, for a row under one. */
  verb?: string;
}

/** `code 1`, `exit code 1`, `status 1`, `the exit status 1`, `a code of 1`: the noun a sentence may put before the number. */
const NOUN = '(?:(?:a |an |the )?(?:exit |return )?(?:status code|codes?|status)(?: of)?)';
/**
 * A code in a sentence, and the further ones of `0, 1, 2 and 3` or `0 in a clean folder and 1 over a finding`.
 * The number stands after the verb (`exits 1`, `exits with 1`), after the verb and the noun (`exits with code 1`,
 * `exited with status 1`, `returns an exit code of 1`), after the noun given by another verb (`ends with code 1`,
 * `gives status 1`), or after the noun and `is` (`the code is 1`).
 */
const MENTION = new RegExp(
  '\\b(?:'
    + `(?:exit(?:s|ed|ing)?|return(?:s|ed|ing)?|receiv(?:e|es|ed|ing))(?: with)?(?: ${NOUN})?`
    + `|(?:with|gives?|gave|giving) ${NOUN}`
    + '|(?:codes?|status) (?:stays?|is|are|was|were)'
    + ') `?(\\d+)\\b',
  'gi',
);
const FURTHER = /(?:, | and | or |, and )`?(\d+)`?(?=[,.;:]| and\b| or\b| over\b| when\b| in\b| if\b| for\b| with\b| on\b)/g;
/**
 * `exit 0` as the subject of a sentence about what the code means, or as the
 * name of a table row. It does not say which command exits with it.
 */
const GLOSS = /^exit \d+ (?:rows?|is|here is|does|says|as|from)\b/i;

/** The text with every code span blanked, a number in backticks aside: `sh -c 'exit 7'` is no code of the tool. */
const withoutSpans = (text: string): string =>
  text.replace(/`+[^`]+`+/g, span => (/^`\d+`$/.test(span) ? span : ' '.repeat(span.length)));

/** Where the codes of a line of prose stand in it. */
function codesIn(line: string): number[] {
  const at = new Set<number>();
  const text = withoutSpans(line);
  for (const sentence of text.matchAll(/(?:[^.]|\.(?!\s|$))+/g)) {
    const mentions = [...sentence[0].matchAll(MENTION)].filter(m => !GLOSS.test(sentence[0].slice(m.index)));
    if (mentions.length === 0) continue;
    const digits = (m: RegExpMatchArray): number => sentence.index + (m.index ?? 0) + m[0].lastIndexOf(m[1]);
    mentions.forEach(m => at.add(digits(m)));
    for (const m of sentence[0].matchAll(FURTHER)) if (m.index > (mentions[0].index ?? 0)) at.add(digits(m));
  }
  return [...at].sort((a, b) => a - b);
}

/** Every place a quote stands in `text`, with the position of each `#`. */
function find(quote: string, text: string): number[][] {
  // The words are captured as well as the codes, so that their lengths give the positions.
  const words = quote.split('#').map(part => `(${part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`);
  return [...text.matchAll(new RegExp(words.join('(\\d+)'), 'g'))].map((m) => {
    let at = m.index;
    return m.slice(1).flatMap((part, i) => {
      const from = at;
      at += part.length;
      return i % 2 === 1 ? [from] : [];
    });
  });
}

const cellsOf = (line: string): string[] => line.split('|').slice(1, -1).map(cell => cell.trim());

/** Every claim of the page, and the entries of the tables above that are not on it. */
function claimsOf(page: string): { claims: Claim[]; stale: string[] } {
  const claims: Claim[] = [];
  const stale: string[] = [];
  const lines = page.split('\n');
  const usedRows = new Set<[string, string[]]>();
  const items: Claim[] = [];
  /** Lines of prose, by their number less one. */
  const prose = new Map<number, string>();
  let heading = '';
  let fenced = false;
  let header: string[] | undefined;
  let lead: number | undefined;

  lines.forEach((line, i) => {
    if (/^\s*```/.test(line)) { fenced = !fenced; return; }
    if (fenced) return;
    if (/^#+ /.test(line)) { heading = line.replace(/^#+ /, ''); lead = undefined; }
    if (!line.startsWith('|')) header = undefined;
    else {
      const cells = cellsOf(line);
      if (!header) header = cells;
      else if (/^:?-+:?$/.test(cells[0])) return;
      else if (header[0] === 'Exit code') {
        const row = ROWS[heading]?.find(([condition]) => condition === cells[1]);
        if (row) usedRows.add(row);
        const code = cells[0].match(/^`?(\d+)`?$/);
        claims.push({
          line: i + 1, code: code ? Number(code[1]) : null, text: cells[1], runs: row?.[1] ?? [],
          prints: cells[2]?.match(/^(`+) ?(.*?) ?\1$/)?.[2],
          verb: heading.match(/^`secretless-ai (\S+)`$/)?.[1],
        });
        return;
      }
    }
    prose.set(i, line);
    if (/^\s*[-*] /.test(line)) {
      if (lead !== undefined) items.push({ line: i + 1, code: lead, text: line, runs: [] });
    } else if (line.trim() !== '') {
      const codes = codesIn(line);
      lead = line.trimEnd().endsWith(':') && codes.length > 0 ? Number(line.slice(codes[codes.length - 1]).match(/^\d+/)?.[0]) : undefined;
    }
  });
  for (const [under, rows] of Object.entries(ROWS)) {
    for (const row of rows) if (!usedRows.has(row)) stale.push(`the row "${row[0]}" under "${under}"`);
  }

  for (const [words, runs] of ITEMS) {
    const found = items.filter(item => item.text.includes(words));
    if (found.length !== 1) stale.push(`the list item "${words}", found ${found.length} times`);
    for (const item of found) item.runs = [...item.runs, ...runs];
  }
  claims.push(...items);

  const text = lines.map((line, i) => prose.get(i) ?? ' '.repeat(line.length)).join('\n');
  const starts: number[] = [];
  lines.reduce((at, line) => { starts.push(at); return at + line.length + 1; }, 0);
  const lineAt = (at: number): number => starts.filter(start => start <= at).length;
  const codeAt = (at: number): number => Number(text.slice(at).match(/^\d+/)?.[0]);
  const covered = new Set<number>();
  const quoted: Array<[string, ...string[][]]> = [...PROSE, ...NOT_RUN.map(({ quote }): [string] => [quote])];
  for (const [quote, ...runs] of quoted) {
    const found = find(quote, text);
    if (found.length !== 1) stale.push(`the sentence "${quote}", found ${found.length} times`);
    for (const at of found.flatMap(codes => codes.map((code, n) => ({ code, n })))) {
      covered.add(at.code);
      if (runs[at.n]) claims.push({ line: lineAt(at.code), code: codeAt(at.code), text: quote, runs: runs[at.n] });
    }
  }
  for (const [i, line] of prose) {
    for (const code of codesIn(line)) {
      if (covered.has(starts[i] + code)) continue;
      claims.push({ line: i + 1, code: codeAt(starts[i] + code), text: line.slice(Math.max(0, code - 120), code + 40), runs: [] });
    }
  }
  return { claims: claims.sort((a, b) => a.line - b.line), stale };
}

/** Every command the page names, `secretless-ai <command>` in a code span or a fence, with its lines. */
function commandsNamed(page: string): Map<string, number[]> {
  const named = new Map<string, number[]>();
  let fenced = false;
  page.split('\n').forEach((line, i) => {
    if (/^\s*```/.test(line)) { fenced = !fenced; return; }
    const code = fenced ? [line] : [...line.matchAll(/`([^`]+)`/g)].map(m => m[1]);
    for (const m of code.flatMap(c => [...c.matchAll(/(?:^|\s)secretless-ai\s+([a-z][\w-]*)/g)])) {
      named.set(m[1], [...(named.get(m[1]) ?? []), i + 1]);
    }
  });
  return named;
}

/** The commands `--help` of the built CLI lists. */
const commandsListed = (help: string): Set<string> =>
  new Set([...help.matchAll(/^\s+(?:npx )?secretless-ai ([a-z][\w-]*)/gm)].map(m => m[1]));

// ---------------------------------------------------------------------------
// Running the conditions
// ---------------------------------------------------------------------------

interface Ran { status: number | null; output: string }

const roots: string[] = [];
const started = new Map<string, Promise<Ran & { dirs: WalkDirs }>>();

afterAll(() => {
  for (const target of locked) if (fs.existsSync(target)) fs.chmodSync(target, 0o700);
  for (const root of roots) fs.rmSync(root, { recursive: true, force: true });
});

function freshDirs(): WalkDirs {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'slexits-'));
  roots.push(root);
  const dirs = { project: path.join(root, 'project'), home: path.join(root, 'home'), scratch: path.join(root, 'scratch') };
  for (const dir of Object.values(dirs)) fs.mkdirSync(dir);
  return dirs;
}

async function startRun(name: string): Promise<Ran & { dirs: WalkDirs }> {
  const run = RUNS[name];
  const dirs = run.after === undefined ? freshDirs() : (await runOf(run.after)).dirs;
  await run.lay?.(dirs);
  // The page's runs had SHELL=/bin/zsh, which decides the profiles `doctor` reads.
  const env = { ...walkEnv(dirs), SHELL: '/bin/zsh', ...run.env };
  const sh = path.join(dirs.scratch, 'bin', 'sh');
  if (!fs.existsSync(sh)) fs.symlinkSync('/bin/sh', sh);
  // A shell gives the command the path `~/` stands for.
  const argv = run.argv.map(arg => arg.replace(/^~(?=\/)/, dirs.home));
  const ran = await start(builtCli(), argv, dirs.project, env, path.join(dirs.scratch, 'output'), COMMAND_TIMEOUT_MS);
  return { ...ran, dirs };
}

/** A run by its name, started the first time a claim asks for it. */
function runOf(name: string): Promise<Ran & { dirs: WalkDirs }> {
  const ran = started.get(name) ?? startRun(name);
  started.set(name, ran);
  return ran;
}

const oneLine = (text: string): string => text.replace(/\x1b\[[0-9;]*m/g, '').replace(/\s+/g, ' ');

/** What is wrong between a claim and one of its runs; empty when the page is right. */
function problemsOf(claim: Claim, name: string, ran: Ran, pageVersion: string): string[] {
  const run = RUNS[name];
  const problems: string[] = [];
  const expected = claim.code ?? run.handsOn;
  if (ran.status !== expected) problems.push(`the page says exit ${expected} and the CLI exited ${ran.status}`);
  if (claim.verb !== undefined && run.argv[0] !== claim.verb) problems.push(`the row is under \`${claim.verb}\` and the run is of \`${run.argv[0]}\``);
  // `status` observes one thing more on macOS, where the page's runs were made, than on Linux.
  const withoutCount = (text: string): string => oneLine(text).replace(/\d+ observations need/g, 'N observations need');
  const output = withoutCount(ran.output);
  for (const text of run.shows ?? []) {
    if (!output.includes(text)) problems.push(`the run did not make its condition: the output lacks "${text}"`);
  }
  if (claim.prints !== undefined) {
    const line = withoutCount(claim.prints).split(pageVersion).join(VERSION);
    const pattern = line.split('<path>').map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.+');
    if (!new RegExp(pattern).test(output)) problems.push(`the output lacks the line of the row: ${line}`);
  }
  return problems.length === 0 ? [] : [`${PAGE}:${claim.line} "${claim.text}", run "${name}" (secretless-ai ${run.argv.join(' ')}): ${problems.join('; ')}\n${ran.output}`];
}

// ---------------------------------------------------------------------------

const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
const pageVersion = page.match(/source build at version (\d+\.\d+\.\d+)/)?.[1] ?? VERSION;
const { claims, stale } = claimsOf(page);
const uncovered = (of: Claim[]): string[] => of.filter(c => c.runs.length === 0).map(c => `${PAGE}:${c.line} exit ${c.code}: ${c.text}`);

describe('the claims of docs/exit-codes.md', () => {
  it('each has a run here, or an entry in NOT_RUN', () => {
    expect(uncovered(claims), 'Add a run to RUNS and name it in ROWS, PROSE or ITEMS.').toEqual([]);
  });

  it('no entry here is of a claim the page does not hold', () => {
    expect(stale).toEqual([]);
    const used = new Set(claims.flatMap(c => c.runs));
    const after = new Set(Object.values(RUNS).map(run => run.after));
    expect([...used].filter(name => !RUNS[name]), 'runs that are not in RUNS').toEqual([]);
    expect(Object.keys(RUNS).filter(name => !used.has(name) && !after.has(name)), 'runs no claim uses').toEqual([]);
    expect(NOT_RUN.filter(entry => entry.reason.trim() === '')).toEqual([]);
  });

  it('a claim added to the page without a run is reported', () => {
    const added = (after: string, text: string): string[] => {
      expect(page.split(after).length, after).toBe(2);
      return uncovered(claimsOf(page.replace(after, () => `${after}${text}`)).claims);
    };
    const row = '| `2` | A flag `init` does not have, here `--ci`. | `Unknown option: --ci` |\n';
    expect(added(row, '| `1` | The disk is full. | `No space left` |\n')).toHaveLength(1);
    const item = '- `secretless-ai verify` over a transcript that is not one of the five most recent.';
    expect(added(item, ' See above.\n- `secretless-ai status` over a folder it could not read.')).toHaveLength(1);
    const sentence = 'To gate on the verdict, read `summary.verdict` from `secretless-ai status --json`; ';
    for (const claim of [
      'over a file it exits 1; ', 'over a file it exited `3`; ', 'over a file it gives exit 1; ', 'over a file the caller receives 1; ',
      'over a file it returns 1; ', 'over a file the code is 1; ', 'over a file it ends with exit code 1; ',
      // The noun between the verb and the number.
      'over a file it exits with code 1; ', 'over a file it exited with code 1; ', 'over a file it exits with status 1; ',
      'over a file it exited with status `3`; ', 'over a file it exits with exit code 1; ', 'over a file it exits with an exit status of 1; ',
      'over a file it exits with a code of 1; ', 'over a file it exits with the status code 1; ', 'over a file it returns code 1; ',
      'over a file it returns an exit code of 1; ', 'over a file the caller receives status 1; ', 'over a file it ends with code 1; ',
      'over a file it ends with status 1; ', 'over a file it gives code 1; ', 'over a file the status is 1; ', 'Over a file it Exits With Code 1; ',
    ]) expect(added(sentence, claim), claim).toHaveLength(1);
    expect(added(sentence, 'over a file it exits 1 and 2 over a folder; ')).toHaveLength(2);
    expect(added(sentence, 'over a file it exits with code 1 and 2 over a folder; ')).toHaveLength(2);
    expect(added(sentence, 'over a file it exited with status 1, and with code 2 over a folder; ')).toHaveLength(2);
    expect(added(sentence, 'exit 0 is not a pass; ')).toEqual([]);
  });
});

describe.skipIf(process.platform === 'win32')('the codes of docs/exit-codes.md, against the built CLI', () => {
  it('every command the page names is one the CLI lists', async () => {
    const listed = commandsListed((await runOf('--help')).output);
    const unknown = (text: string): string[] =>
      [...commandsNamed(text)].filter(([name]) => !listed.has(name)).map(([name, lines]) => `${name}, line ${lines.join(', ')}`);
    expect(unknown(page)).toEqual([]);
    expect(unknown('Run `secretless-ai nosuch --json`.')).toEqual(['nosuch, line 1']);
  });

  it('a wrong code on the page is reported', async () => {
    const claim = claims.find(c => c.runs.includes('unknown command')) as Claim;
    const ran = await runOf('unknown command');
    expect(problemsOf(claim, 'unknown command', ran, pageVersion)).toEqual([]);
    expect(problemsOf({ ...claim, code: 1 }, 'unknown command', ran, pageVersion)).toHaveLength(1);
  });

  // Root reads a file of mode 000, so a run that takes a permission away has no condition there.
  const isRoot = process.getuid?.() === 0;
  for (const claim of claims.filter(c => c.runs.length > 0)) {
    const names = claim.runs.filter(name => !(isRoot && RUNS[name]?.locks));
    it.skipIf(names.length === 0)(`line ${claim.line}, exit ${claim.code ?? 'of the command'}: ${claim.text}`, async () => {
      const problems: string[] = [];
      for (const name of names) problems.push(...problemsOf(claim, name, await runOf(name), pageVersion));
      expect(problems.join('\n')).toBe('');
    });
  }
});
