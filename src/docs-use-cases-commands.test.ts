import { spawn } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterAll, describe, expect, it } from 'vitest';
import { normalize } from './docs-pages.test-support';
import { argvOfCommand, pageCommands } from './readme-walk.test-support';
import { shellWords } from './shell-words.test-support';

/**
 * The README's "Common tasks" list sends a new user to docs/USE-CASES.md and
 * the pages under docs/use-cases/, which are followed step by step. This test
 * runs the commands of those pages, as readme-walk.test.ts runs the README's,
 * and fails when one exits non-zero and the page does not say so.
 *
 * The pages are read from the folder, so a page added later is covered. Of each
 * page it takes the lines of a shell fence that start with the tool
 * (`secretless-ai ...` or `npx secretless-ai ...`), after a `$` prompt or not:
 *
 *   - an indented fence, in a list step, is read like any other;
 *   - an unlabelled fence with `$` prompts is a transcript, and its prompted
 *     lines are read;
 *   - `NAME=value` before the tool goes into the command's environment;
 *   - `printf '...' |` or `echo ... |` before the tool becomes its standard input;
 *   - of `secretless-ai ... | grep ...` the tool's half is run, and its exit read.
 *
 * Each page gets a fresh project and a fresh home directory, and its commands
 * run there in the page's order, against the bin package.json names. The OS
 * keychain and telemetry are off, and the home already selects the local store,
 * the one the tool itself falls back to on a machine with no keychain. No line
 * is given to a shell, and a line that is not the tool (`mv`, `export`, `curl`)
 * is not run. src/scan-egress.preload.cjs refuses every connection that would
 * leave this machine. A `secret set` the page pipes nothing into is given a
 * value made for the run on standard input.
 *
 * It fails when:
 *   1. a command exits non-zero and the page does not name that exit near it
 *      (`statesExit` says what near is), or does not return;
 *   2. a command reaches for a host that is not this machine;
 *   3. a command cannot be run as written and NOT_RUN does not list it;
 *   4. a row of NOT_RUN, or a placeholder below, matches no command of any page.
 *
 * No exit met when this was written looked like a defect of the tool. One that
 * does belongs here as a known exit, with a comment that says so, and not in a
 * page as if it were meant.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const INDEX = 'docs/USE-CASES.md';
const PAGES_DIR = 'docs/use-cases';
const COMMAND_TIMEOUT_MS = 30_000;

interface Row { command: string; reason: string }

const KEEPS_RUNNING = 'It does not return: the broker stays in the foreground until it is stopped.';
const SYNOPSIS = 'It is a synopsis, with options in square brackets, and not a line a reader types.';

/** Commands no test can run, as the page writes them, each with the reason. A row holds on every page. */
const NOT_RUN: Row[] = [
  { command: 'npx secretless-ai broker start', reason: KEEPS_RUNNING },
  { command: 'npx secretless-ai broker start --grant-file <path> --no-resolve', reason: KEEPS_RUNNING },
  { command: 'npx secretless-ai broker start --grant-file <path> --agent-atx <path>', reason: KEEPS_RUNNING },
  {
    command: 'npx secretless-ai run --only SECRETLESS_AIM_TOKEN -- npx secretless-ai broker start --aim-url https://aim.oa2a.org',
    reason: 'It does not return, and it needs an account on the AIM server it names.',
  },
  {
    command: 'npx secretless-ai protect-mcp --backend keychain',
    reason: 'It writes to the OS keychain, which stays off in a test.',
  },
  {
    command: 'npx secretless-ai broker check <id> [--grant <grant://name>] [--path <path>] [--grant-file <path>]',
    reason: SYNOPSIS,
  },
  {
    command: 'npx secretless-ai broker connect <id> --token-endpoint <url> [--client-id <id>] --grant <grant://name> --trust-class <class>'
      + ' [--min-trust-level <n>] [--oasb-level <floor>] --scope <scope> --audience <url> --ttl <seconds> [--grant-file <path>]',
    reason: SYNOPSIS,
  },
];

/** What stands in for a `<placeholder>` a page leaves to the reader. */
const PLACEHOLDERS: Record<string, string> = {
  '<name>': 'local',
  '<command>': 'node --version',
};

// ---------------------------------------------------------------------------
// Reading a page
// ---------------------------------------------------------------------------

interface UseCaseCommand {
  /** The 1-based line of the page. */
  line: number;
  /** The line as the page writes it, without its comment or its prompt. */
  command: string;
  /** What the CLI receives, or undefined when the line cannot be run as written. */
  argv?: string[];
  env: Record<string, string>;
  /** What the page pipes in, or undefined when it pipes nothing. */
  stdin?: string;
}

/** Stands for `~` in an argv until the page's home directory is made. */
const HOME_MARK = '%HOME%';

const FENCE = /^(\s*)```\s*(\S*)/;

/**
 * The page with every shell fence in the form `pageCommands` reads, line for
 * line: an indented fence loses its indent, and an unlabelled fence with `$`
 * prompts becomes a bash fence that holds only its prompted lines.
 */
function withReadableFences(text: string): string {
  const lines = text.split('\n');
  for (let open = 0; open < lines.length; open++) {
    const fence = lines[open].match(FENCE);
    if (!fence) continue;
    let close = open + 1;
    while (close < lines.length && !/^\s*```\s*$/.test(lines[close])) close++;
    const transcript = fence[2] === '' && lines.slice(open + 1, close).some(l => /^\s*\$ /.test(l));
    lines[open] = '```' + (transcript ? 'bash' : fence[2]);
    if (transcript) for (let i = open + 1; i < close; i++) if (!/^\s*\$ /.test(lines[i])) lines[i] = '';
    if (close < lines.length) lines[close] = '```';
    open = close;
  }
  return lines.join('\n');
}

/** `line` cut at each `|` outside quotes. */
function pipeline(line: string): string[] {
  const parts = [''];
  let quote = '';
  for (const c of line) {
    if (quote) { if (c === quote) quote = ''; }
    else if (c === "'" || c === '"') quote = c;
    else if (c === '|') { parts.push(''); continue; }
    parts[parts.length - 1] += c;
  }
  return parts.map(p => p.trim());
}

/** A value for a secret, made when it is needed. */
const madeValue = (): string => ['made', 'for', 'this', 'run', crypto.randomBytes(8).toString('hex')].join('-');

/** The text `printf` or `echo` writes; a made value when only a shell could tell (`printf '%s' "$V"`). */
function fedBy(feeder: string): string {
  const split = shellWords(feeder, 'end');
  return 'words' in split ? split.words.slice(1).join(' ') : madeValue();
}

/** The commands of a page that start with the tool, in the page's order. */
function useCaseCommands(text: string): UseCaseCommand[] {
  const found: UseCaseCommand[] = [];
  for (const { line, command } of pageCommands(withReadableFences(text))) {
    const parts = pipeline(command);
    const feeder = /^(?:printf|echo)\s/.test(parts[0]) ? parts.shift() : undefined;
    let tool = parts[0] ?? '';
    const env: Record<string, string> = {};
    for (let m = tool.match(/^([A-Z_]\w*)=(\w*)\s+/); m; m = tool.match(/^([A-Z_]\w*)=(\w*)\s+/)) {
      env[m[1]] = m[2];
      tool = tool.slice(m[0].length);
    }
    if (!/^(?:npx\s+)?secretless-ai\s/.test(tool)) continue;
    for (const [placeholder, value] of Object.entries(PLACEHOLDERS)) tool = tool.split(placeholder).join(value);
    // A `~/` that starts a word is the home directory; the runner fills it in.
    const argv = argvOfCommand(tool.replace(/(\s)~\//g, `$1${HOME_MARK}/`));
    found.push({ line, command, argv, env, ...(feeder === undefined ? {} : { stdin: fedBy(feeder) }) });
  }
  return found;
}

/** Every page, read from the folder now. */
function pages(): string[] {
  const inFolder = fs.readdirSync(path.join(REPO_ROOT, PAGES_DIR), { recursive: true, encoding: 'utf-8' })
    .filter(name => name.endsWith('.md')).sort();
  return [INDEX, ...inFolder.map(name => `${PAGES_DIR}/${name}`)];
}

const read = (page: string): string => fs.readFileSync(path.join(REPO_ROOT, page), 'utf-8');

// ---------------------------------------------------------------------------
// What the page says of an exit
// ---------------------------------------------------------------------------

/** The words that name a command in a sentence: `init`, `secret set`, `broker check`. */
function nameOf(argv: string[]): string {
  const words = argv.slice(0, 2);
  return /^(?:run|import|init|protect-mcp)$/.test(words[0]) || !/^[a-z][a-z-]*$/.test(words[1] ?? '-') ? words[0] : words.join(' ');
}

/** A paragraph, list item or table that says a command ends with `code`: "exits 1", "exited 1", "exit code 1", "exit code is 1". */
const namesExit = (paragraph: string, code: number): boolean =>
  new RegExp(`\\bexit(?:s|ed)?(?:\\s+(?:with\\s+)?(?:exit\\s+)?(?:code|status)(?:\\s+is)?)?\\s+${code}\\b`, 'i').test(paragraph);

/**
 * True when `text` says near `command` that it exits `code`. Near is the prose
 * between the fences around the command's own that hold a command too, inside
 * the command's section. A paragraph after the fence counts for its one
 * command. A paragraph before it, or beside a fence of several commands, has to
 * name the command in a code span.
 */
function statesExit(text: string, commands: UseCaseCommand[], command: UseCaseCommand, code: number): boolean {
  const lines = withReadableFences(text).split('\n');
  const fences: { open: number; close: number; holds: UseCaseCommand[] }[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].startsWith('```')) continue;
    let close = i + 1;
    while (close < lines.length && !lines[close].startsWith('```')) close++;
    fences.push({ open: i, close, holds: commands.filter(c => c.line - 1 > i && c.line - 1 < close) });
    i = close;
  }
  const own = fences.findIndex(f => f.holds.includes(command));
  const inFence = (i: number): boolean => fences.some(f => i >= f.open && i <= f.close);
  const isHeading = (i: number): boolean => /^#{1,6}\s/.test(lines[i]) && !inFence(i);
  const paragraphs = (from: number, to: number): string[] =>
    lines.slice(from, to).map((l, i) => (inFence(from + i) ? '' : l.trim())).join('\n').split(/\n{2,}/).map(p => p.replace(/\n/g, ' '));

  let from = fences.slice(0, own).filter(f => f.holds.length > 0).pop()?.close ?? -1;
  for (let i = fences[own].open - 1; i > from; i--) if (isHeading(i)) from = i;
  let to = fences.slice(own + 1).find(f => f.holds.length > 0)?.open ?? lines.length;
  for (let i = fences[own].close + 1; i < to; i++) if (isHeading(i)) to = i;

  const name = nameOf(command.argv ?? []);
  const named = (p: string): boolean => [...p.matchAll(/`([^`]+)`/g)].some(([, span]) => ` ${span} `.includes(` ${name} `));
  const alone = fences[own].holds.length === 1;
  return paragraphs(from + 1, fences[own].open).some(p => namesExit(p, code) && named(p))
    || paragraphs(fences[own].close + 1, to).some(p => namesExit(p, code) && (alone || named(p)));
}

// ---------------------------------------------------------------------------
// Running a page
// ---------------------------------------------------------------------------

/** The bin package.json names for the tool, as an absolute path. */
function builtCli(): string {
  const { bin } = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')) as { bin: Record<string, string> };
  const cli = path.resolve(REPO_ROOT, bin['secretless-ai']);
  // A run skipped for want of a build would pass with nothing run.
  if (!fs.existsSync(cli)) throw new Error(`${bin['secretless-ai']} is not built: run \`npm run build\` first`);
  return cli;
}

const made: string[] = [];

afterAll(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function tempDir(name: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `sluse-${name}-`));
  made.push(dir);
  return dir;
}

/**
 * The only directory on PATH: node, the programs the pages hand to `run`, and
 * git. No clipboard tool is in it, so what was last copied on this machine,
 * which may be a credential, is never read, and no vault or cloud CLI.
 */
function makeBin(scratch: string): string {
  const bin = path.join(scratch, 'bin');
  fs.mkdirSync(bin);
  fs.symlinkSync(process.execPath, path.join(bin, 'node'));
  for (const tool of ['sh', 'env', 'git', 'npm']) {
    const found = (process.env.PATH ?? '').split(path.delimiter).map(dir => path.join(dir, tool)).find(file => fs.existsSync(file));
    if (!found) throw new Error(`${tool} is not on PATH, and a command of the use-case pages starts it`);
    fs.writeFileSync(path.join(bin, tool), `#!/bin/sh\nexec '${found.replace(/'/g, "'\\''")}' "$@"\n`, { mode: 0o755 });
  }
  return bin;
}

interface Result {
  /** The exit code, or null when the command ran past the timeout or a signal ended it. */
  status: number | null;
  output: string;
  /** The hosts off this machine it reached for. Each was refused. */
  outside: string[];
}

/** A fresh project and home, and the function that runs one command there. */
function freshProject(): (command: UseCaseCommand & { argv: string[] }) => Promise<Result> {
  const cli = builtCli();
  const [project, home, scratch] = [tempDir('project'), tempDir('home'), tempDir('scratch')];
  const store = path.join(home, '.secretless-ai');
  fs.mkdirSync(store, { mode: 0o700 });
  fs.writeFileSync(path.join(store, 'config.json'), JSON.stringify({ backend: 'local' }), { mode: 0o600 });

  // Built from nothing, so no key variable, vault address or configuration
  // directory of this machine reaches a command.
  const egressLog = path.join(scratch, 'egress.jsonl');
  const base: NodeJS.ProcessEnv = {
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    PATH: makeBin(scratch),
    TMPDIR: scratch,
    NO_COLOR: '1',
    GIT_CONFIG_NOSYSTEM: '1',
    npm_config_offline: 'true',
    npm_config_update_notifier: 'false',
    NODE_OPTIONS: `--require "${path.join(__dirname, 'scan-egress.preload.cjs').replace(/["\\]/g, '\\$&')}"`,
    SCAN_EGRESS_LOG: egressLog,
  };

  return ({ argv, env, stdin }) => new Promise((resolve, reject) => {
    fs.rmSync(egressLog, { force: true });
    const outFile = path.join(scratch, 'output');
    const input = stdin ?? (argv[0] === 'secret' && argv[1] === 'set' && !argv.includes('--from-clipboard') ? madeValue() : '');
    const fd = fs.openSync(outFile, 'w');
    // The child leads its own process group, so it has no terminal to open a
    // prompt on, and at the timeout that group is ended by the pid this call
    // got from `spawn`.
    const child = spawn(process.execPath, [cli, ...argv.map(word => word.replace(HOME_MARK, home))], {
      cwd: project,
      env: { ...base, ...env, OPENA2A_TELEMETRY: 'off', SECRETLESS_OS_KEYCHAIN: 'off' },
      stdio: ['pipe', fd, fd],
      detached: true,
    });
    fs.closeSync(fd);
    // A command that reads no input may exit before the value is written.
    child.stdin!.on('error', () => {});
    child.stdin!.end(input);
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid === undefined) return;
      try { process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); }
    }, COMMAND_TIMEOUT_MS);
    child.once('error', (err) => { clearTimeout(timer); reject(err); });
    child.once('exit', (status) => {
      clearTimeout(timer);
      // Without the log nothing was watching the command's connections.
      if (!fs.existsSync(egressLog)) { reject(new Error(`the egress preload did not load for ${argv.join(' ')}`)); return; }
      const seen = fs.readFileSync(egressLog, 'utf-8').split('\n').filter(Boolean)
        .map(line => JSON.parse(line) as { host?: string; refused?: boolean });
      resolve({
        status: timedOut ? null : status,
        output: normalize(fs.readFileSync(outFile, 'utf-8'), home),
        outside: [...new Set(seen.filter(e => e.refused).map(e => String(e.host)))],
      });
    });
  });
}

/** Run the commands of `text` in the page's order and return everything found wrong with the page. */
async function pageProblems(page: string, text: string, notRun: Row[] = NOT_RUN): Promise<string[]> {
  const commands = useCaseCommands(text);
  if (commands.length === 0) return [];
  const problems: string[] = [];
  const runOne = freshProject();
  for (const command of commands) {
    const at = `${page}:${command.line}: \`${command.command}\``;
    if (notRun.some(row => row.command === command.command)) continue;
    const { argv } = command;
    if (!argv) {
      problems.push(`${at} cannot be run as written and is not in NOT_RUN`);
      continue;
    }
    const { status, output, outside } = await runOne({ ...command, argv });
    if (outside.length > 0) problems.push(`${at} reached for ${outside.join(', ')}, which is not this machine`);
    if (status === null) {
      problems.push(`${at} ran past the timeout or was ended by a signal, and is not in NOT_RUN. It printed:\n${output}`);
    } else if (status !== 0 && !statesExit(text, commands, command, status)) {
      problems.push(`${at} exited ${status} in a fresh project, and the page does not say so near it. It printed:\n${output}`);
    }
  }
  return problems;
}

/** The rows no command of `written` matches, and the rows without a reason. */
function staleRows(written: string[], notRun: Row[], placeholders: string[]): string[] {
  return [
    ...notRun.filter(row => !written.includes(row.command)).map(row => `NOT_RUN lists \`${row.command}\`, and no use-case page holds it`),
    ...notRun.filter(row => row.reason.trim() === '').map(row => `NOT_RUN lists \`${row.command}\` without a reason`),
    ...placeholders.filter(p => !written.some(command => command.includes(p) && !notRun.some(row => row.command === command)))
      .map(p => `PLACEHOLDERS fills in ${p}, and no command that is run holds it`),
  ];
}

const budget = (count: number): number => (count + 1) * COMMAND_TIMEOUT_MS;

/** A page with one bash fence, and `after` below it. */
const bashPage = (lines: string[], after = ''): string => ['# Page', '', '```bash', ...lines, '```', '', after, ''].join('\n');

describe('reading the commands of a use-case page', () => {
  it('takes the lines that start with the tool, from every form of shell fence the pages use', () => {
    const page = [
      '1. Step:',                                                            // 1
      '   ```bash',
      '   npx secretless-ai init   # writes files',                          // 3
      '   ```',
      '```',
      '$ npx secretless-ai backend set <name>',                              // 6
      '  secretless-ai is output here',
      '$ echo placeholder | npx secretless-ai secret set DEMO_NAME',         // 8
      '```',
      '```bash',
      'DO_NOT_TRACK=1 npx secretless-ai scan',                               // 11
      "secretless-ai run -- sh -c 'echo a | cat' | grep a",                  // 12
      'npx secretless-ai broker start --agent-atx ~/x.json',                 // 13
      'mv a b && npx secretless-ai vault init',
      'npm install -g secretless-ai',
      '```',
      '```',
      'secretless-ai scan',
      '```',
    ].join('\n');
    expect(useCaseCommands(page).map(({ line, argv, env, stdin }) => ({ line, argv, env, stdin }))).toEqual([
      { line: 3, argv: ['init'], env: {}, stdin: undefined },
      { line: 6, argv: ['backend', 'set', 'local'], env: {}, stdin: undefined },
      { line: 8, argv: ['secret', 'set', 'DEMO_NAME'], env: {}, stdin: 'placeholder' },
      { line: 11, argv: ['scan'], env: { DO_NOT_TRACK: '1' }, stdin: undefined },
      { line: 12, argv: ['run', '--', 'sh', '-c', 'echo a | cat'], env: {}, stdin: undefined },
      { line: 13, argv: ['broker', 'start', '--agent-atx', `${HOME_MARK}/x.json`], env: {}, stdin: undefined },
    ]);
  });
});

describe('what a page says of an exit', () => {
  const says = (text: string, code = 1, at = 0): boolean => {
    const commands = useCaseCommands(text);
    return statesExit(text, commands, commands[at], code);
  };

  it('accepts the exit after the command, in the forms the pages use, and no other code', () => {
    for (const form of ['It exits 1.', 'It printed this and exited 1:', 'Exit code 1:', 'It ends with exit code 1.', 'The exit code is 1.', 'It fails (exit 1).']) {
      expect(says(bashPage(['npx secretless-ai verify'], form)), form).toBe(true);
      expect(says(bashPage(['npx secretless-ai verify'], form), 2), form).toBe(false);
    }
    expect(says(bashPage(['npx secretless-ai verify'], 'It exits 12.'))).toBe(false);
    expect(says(bashPage(['npx secretless-ai verify'], 'It exits non-zero.'))).toBe(false);
  });

  it('does not accept it from another section or from the far side of another command', () => {
    expect(says(bashPage(['npx secretless-ai verify'], '## Next\n\nIt exits 1.'))).toBe(false);
    const two = bashPage(['npx secretless-ai verify'], '```bash\nnpx secretless-ai status\n```\n\nIt exits 1.');
    expect(says(two)).toBe(false);
    expect(says(two, 1, 1)).toBe(true);
  });

  it('asks for the name of the command before the fence, and beside a fence of several', () => {
    const before = (sentence: string): string => `${sentence}\n\n${bashPage(['npx secretless-ai secret list']).replace('# Page\n\n', '')}`;
    expect(says(before('This exits 1.'))).toBe(false);
    expect(says(before('`secret list` exits 1.'))).toBe(true);
    const several = ['npx secretless-ai init', 'npx secretless-ai verify'];
    expect(says(bashPage(several, 'It exits 1.'), 1, 1)).toBe(false);
    expect(says(bashPage(several, '`verify` exits 1.'), 1, 1)).toBe(true);
    expect(says(bashPage(several, '`verify` exits 1.'), 1, 0)).toBe(false);
  });
});

describe('the table', () => {
  it('fails on a row no page holds, a row without a reason and a placeholder no command uses', () => {
    const rows = [{ command: 'npx secretless-ai watch start', reason: 'It keeps running.' }, { command: 'npx secretless-ai broker start', reason: ' ' }];
    expect(staleRows(['npx secretless-ai broker start', 'npx secretless-ai backend set <name>'], rows, ['<name>', '<gone>'])).toEqual([
      'NOT_RUN lists `npx secretless-ai watch start`, and no use-case page holds it',
      'NOT_RUN lists `npx secretless-ai broker start` without a reason',
      'PLACEHOLDERS fills in <gone>, and no command that is run holds it',
    ]);
  });

  it('holds only commands the use-case pages have', () => {
    const written = pages().flatMap(page => useCaseCommands(read(page)).map(c => c.command));
    expect(staleRows(written, NOT_RUN, Object.keys(PLACEHOLDERS))).toEqual([]);
  });
});

describe.skipIf(process.platform === 'win32')('the commands of the use-case pages in a fresh project', () => {
  it('reads the index, the pages of the folder and their commands', () => {
    // Guards the runs below against passing because nothing was read.
    expect(pages()).toContain(INDEX);
    expect(pages()).toContain(`${PAGES_DIR}/run-broker.md`);
    expect(useCaseCommands(read(`${PAGES_DIR}/run-broker.md`)).length).toBeGreaterThan(0);
  });

  it('fails, naming the page, the line and the exit, until the page says so', async () => {
    const lines = ['npx secretless-ai no-such-command'];
    const problems = await pageProblems('page.md', bashPage(lines));
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('page.md:4: `npx secretless-ai no-such-command` exited 2 in a fresh project, and the page does not say so near it.');
    expect(await pageProblems('page.md', bashPage(lines, 'It exits 2.'))).toEqual([]);
  }, budget(2));

  it('fails on a command that cannot be run as written and is not in the table', async () => {
    const lines = ['npx secretless-ai broker check <id>'];
    expect(await pageProblems('page.md', bashPage(lines))).toEqual([
      'page.md:4: `npx secretless-ai broker check <id>` cannot be run as written and is not in NOT_RUN',
    ]);
    expect(await pageProblems('page.md', bashPage(lines), [{ command: lines[0], reason: 'A placeholder.' }])).toEqual([]);
  }, budget(2));

  it('fails on a command that reaches for another machine, and lets none do so', async () => {
    const lines = ["npx secretless-ai run -- node -e 'require(\"net\").connect(443, \"example.com\").on(\"error\", () => {})'"];
    expect(await pageProblems('page.md', bashPage(lines))).toEqual([
      `page.md:4: \`${lines[0]}\` reached for example.com, which is not this machine`,
    ]);
  }, budget(1));

  for (const page of pages()) {
    const text = read(page);
    it(`${page}: every command exits 0, or the page says how it exits`, async () => {
      expect(await pageProblems(page, text)).toEqual([]);
    }, budget(useCaseCommands(text).length));
  }
});
