import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks, normalize } from './docs-pages.test-support';
import { builtCli, start, unreadFences, walkEnv } from './readme-walk.test-support';
import type { Run } from './readme-walk.test-support';
import { shellWords, withoutComment } from './shell-words.test-support';

/**
 * The pages under docs/testing are what a person follows to check a release by
 * hand. A command there that starts exiting non-zero stops a tester, who cannot
 * tell a fault of the product from a fault of the page.
 *
 * This test reads every page under docs/testing as it is on the branch and
 * takes every command of a shell fence that starts the tool: `secretless-ai
 * ...`, `npx secretless-ai ...`, `node dist/cli.js ...`, or a variable the page
 * itself sets to the built CLI (`SL="node /path/to/secretless-ai/dist/cli.js"`,
 * then `$SL ...`). The commands of a page run in the page's order against the
 * built CLI, in one new project under a new HOME, as a tester who follows the
 * page runs them. The CLI is started by `start` of readme-walk.test-support.ts
 * with the environment of `walkEnv`: built from nothing, the OS keychain and
 * telemetry off, and no terminal. PATH holds node and, because the commands
 * of a page that read a repository start it by name, git. Before the first
 * command of a page the walk runs `backend set local` in its HOME, so the
 * store the page's commands write to is a file under that HOME on every
 * platform and never the keychain of this machine.
 *
 * No line is given to a shell, and nothing is started but the CLI and, for the
 * lines of the page that make and change a repository, git. What a line holds
 * beside the tool is carried out here, or left out:
 *   - a line ending in `\` is read with the line after it;
 *   - `for NAME in WORDS; do COMMAND; done` is one command for each word;
 *   - `echo WORDS | COMMAND`: the words and a newline are standard input;
 *   - `COMMAND | FILTER`, `COMMAND; echo "exit=$?"`, `COMMAND && OTHER`: the
 *     tool's part is run and the rest is not. The exit held is the tool's own,
 *     which is stricter than the shell's for a pipe: a shell gives the filter's;
 *   - `2>&1`, `< /dev/null` and `> /dev/null` are dropped: a run has no
 *     standard input and its output is kept whole;
 *   - `cd` is not followed: a command runs in the one project, unless its own
 *     line changes to a directory of OTHER_DIRS before it (`cd / && COMMAND`).
 *     Then it runs in the directory OTHER_DIRS makes for that one;
 *   - a directory the page makes with shell lines (`"$TMP"`, `/tmp/sl-clean`)
 *     is one SCENES makes here, under the temporary root, and the lines of the
 *     page that change files between two commands are the ones STEPS carries out.
 *
 * A command must exit 0, unless the page states another exit beside it: in the
 * comment of its line, or in the comment lines directly under it, as `exit 2`
 * or `exits 2`. Then it must exit with exactly that code. The test fails when:
 *   1. a command exits with another code than the page states beside it, or
 *      non-zero where the page states none, or runs past its timeout;
 *   2. a command cannot be run as written and NOT_RUN does not list it;
 *   3. a line starts the tool in a form this test does not read, or in a
 *      fence that is not a shell fence;
 *   4. an entry of NOT_RUN, SCENES, OTHER_DIRS or STEPS matches nothing on any
 *      page;
 *   5. no page, or no command at all, is found.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGES_DIR = 'docs/testing';
const COMMAND_TIMEOUT_MS = 30_000;

/**
 * The commands a walk cannot run, as the page writes the tool's part of the
 * line, each with one line on why.
 */
const NOT_RUN: { command: string; reason: string }[] = [];

/**
 * A value an Anthropic key pattern matches, joined here at run time: no file
 * of the tree holds it whole, and it is the key of no account.
 */
const plantedValue = (): string => [['sk', 'ant', 'api03'].join('-'), 'aB3dE5gH7jK9mN1pQ'.repeat(5), 'AA'].join('-');

/** Write `files`, given by path under `root`, with the directories they need. */
function write(root: string, files: Record<string, string>): void {
  fs.mkdirSync(root, { recursive: true });
  for (const [file, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), content);
  }
}

/**
 * The directories the page's commands name and its shell lines make. `written`
 * is how a command names one, `is` what the page's own lines put there, and
 * `make` does the same under the temporary root. `$TMP` is the project the
 * commands run in and `$H` the HOME of the walk.
 */
const SCENES: { written: string; is: string; make: (dir: string) => void }[] = [
  {
    written: '$TMP',
    is: 'A new directory with config.js, which holds a planted Anthropic key.',
    make: dir => write(dir, { 'config.js': `const k = "${plantedValue()}";\n` }),
  },
  { written: '$H', is: 'A new, empty HOME.', make: dir => write(dir, {}) },
  { written: '/tmp/sl-clean', is: 'A tree with one empty source file and no credential.', make: dir => write(dir, { 'app.ts': '' }) },
  {
    written: '/path/with/duplicated-key',
    is: 'A project whose .claude/settings.json holds the permissions key twice.',
    make: dir => write(dir, { '.claude/settings.json': '{\n  "permissions": { "deny": ["Read(.env)"] },\n  "permissions": { "deny": [] }\n}\n' }),
  },
  { written: '$ADV', is: 'A new directory with .windsurf in it.', make: dir => write(dir, { '.windsurf/.keep': '' }) },
  { written: '$AID', is: 'A new directory with an empty .aider.conf.yml.', make: dir => write(dir, { '.aider.conf.yml': '' }) },
  { written: '$UNW', is: 'A new directory with .claude in it.', make: dir => write(dir, { '.claude/.keep': '' }) },
];

/**
 * The directories a line of the page changes to before the tool, as
 * `cd DIR && COMMAND` writes DIR. `is` is what the page takes that directory
 * for, and `make` makes one that is the same to the command under the
 * temporary root: the walk does not go to the directory of this machine. git
 * does not look above the temporary root for a repository, so a directory made
 * here is in none, wherever the temporary root is.
 */
const OTHER_DIRS: { written: string; is: string; make: (dir: string) => void }[] = [
  { written: '/', is: 'A directory that is in no git repository.', make: dir => write(dir, {}) },
];

/** Where each scene of a walk is, by the way the page writes it. */
type Places = Record<string, string>;

/** Runs git with `args` in the project of the walk, under its HOME. */
type Git = (...args: string[]) => void;

/**
 * The lines of the page that change files between two commands. `line` reads
 * the line without its comment, and `run` does with fs calls what the line
 * does in a shell. A value the line holds is taken from the page, not written
 * here.
 */
const STEPS: { line: RegExp; does: string; run: (at: Places, match: RegExpMatchArray, git: Git) => void }[] = [
  {
    line: /^echo '\{\}' > "\$UNW\/\.claude\/settings\.json" && rm "\$UNW\/CLAUDE\.md"$/,
    does: 'Leaves the guard script on disk with no settings file that runs it.',
    run: (at) => {
      fs.writeFileSync(path.join(at.$UNW, '.claude', 'settings.json'), '{}\n');
      fs.rmSync(path.join(at.$UNW, 'CLAUDE.md'));
    },
  },
  {
    line: /^echo '(SMOKE_IMPORT_KEY_DELETEME=[\w-]+)' > "\$TMP\/\.env\.smoke"$/,
    does: 'Writes the file `import` reads.',
    run: (at, match) => fs.writeFileSync(path.join(at.$TMP, '.env.smoke'), `${match[1]}\n`),
  },
  {
    line: /^printf '(SMOKE_TEST_KEY_DELETEME)\\n' > \.secretless$/,
    does: 'Writes a manifest that requires a secret the store no longer holds.',
    run: (at, match) => fs.writeFileSync(path.join(at.$TMP, '.secretless'), `${match[1]}\n`),
  },
  {
    line: /^cd "\$TMP" && git init -q$/,
    does: 'Makes the project a git repository, with no commit.',
    run: (_at, _match, git) => git('init', '-q'),
  },
  {
    line: /^echo "const s = \\"\$PLANT\\";" > staged\.js && git add staged\.js$/,
    does: 'Stages a file that holds the planted key.',
    run: (at, _match, git) => {
      fs.writeFileSync(path.join(at.$TMP, 'staged.js'), `const s = "${plantedValue()}";\n`);
      git('add', 'staged.js');
    },
  },
  {
    line: /^git rm --cached staged\.js -q && rm staged\.js$/,
    does: 'Takes that file out of the index and off the disk.',
    run: (at, _match, git) => {
      git('rm', '--cached', 'staged.js', '-q');
      fs.rmSync(path.join(at.$TMP, 'staged.js'));
    },
  },
  {
    line: /^H="\$\(mktemp -d\)"; cd "\$\(mktemp -d\)"$/,
    does: 'Writes the .mcp.json the page asks for: two servers with one secret each.',
    run: (at) => {
      const server = (name: string): object => ({ command: 'node', args: ['server.js'], env: { [name]: plantedValue() } });
      fs.writeFileSync(
        path.join(at.$TMP, '.mcp.json'),
        `${JSON.stringify({ mcpServers: { one: server('ANTHROPIC_API_KEY'), two: server('SMOKE_API_KEY') } }, null, 2)}\n`,
      );
    },
  },
];

// ---------------------------------------------------------------------------
// Reading a page
// ---------------------------------------------------------------------------

const SHELL_FENCES = new Set(['bash', 'sh', 'shell', 'zsh']);

/** The assignments a line may put before the tool: the walk already runs with each. */
const ASSIGNED = new Set(['SECRETLESS_OS_KEYCHAIN=off', 'HOME="$H"']);

/** A command of a page that starts the tool. */
interface SmokeCommand {
  /** The 1-based line of the page the command starts on. */
  line: number;
  /** The tool's part of the line, as the page writes it. */
  command: string;
  /** What follows the tool's name, before a scene is put in place of its name. */
  rest: string;
  /** The directory of OTHER_DIRS the command's line changes to before it, as the page writes it. */
  cwd?: string;
  /** Why the command cannot be run as written, when it cannot. */
  refused?: string;
  /** What `echo` gives the command behind a pipe. */
  stdin?: string;
  /** The comment of the command's line and the comment lines directly under it. */
  beside: string;
}

/** A line of a page that STEPS carries out. */
interface StepAt { line: number; step: number; match: RegExpMatchArray }

/** `text` with the fences indented under a list item moved to the margin, where `fencedBlocks` reads them. Lines keep their numbers. */
const atMargin = (text: string): string => text.replace(/^[ \t]+(?=```)/gm, '');

/** The names a page sets to the built CLI: `SL` for `SL="node /path/to/secretless-ai/dist/cli.js"`. */
function aliasesOf(text: string): string[] {
  return [...text.matchAll(/^\s*([A-Za-z_]\w*)="node \S*dist\/cli\.js"\s*$/gm)].map(m => m[1]);
}

/** A source that matches the tool where a command begins, for the aliases of a page. */
function toolSource(aliases: string[]): string {
  const names = aliases.map(a => `\\$${a}`);
  return `(?:${[...names, 'node dist/cli\\.js', '(?:npx\\s+(?:-\\S+\\s+)*)?secretless-ai(?:@\\S+)?'].join('|')})(?=\\s|$)`;
}

/** The parts of a command line between `&&`, `||`, `;` and `|` outside quotes, each with the operator before it. */
function parts(command: string): { text: string; after: string }[] {
  const found: { text: string; after: string }[] = [];
  let quote = '';
  let from = 0;
  let after = '';
  for (let i = 0; i < command.length; i++) {
    const c = command[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = '';
    } else if (c === '\\') {
      i++;
    } else if (c === "'" || c === '"') {
      quote = c;
    } else if (c === ';' || c === '|' || (c === '&' && command[i + 1] === '&')) {
      const operator = command[i + 1] === c ? c + c : c;
      found.push({ text: command.slice(from, i).trim(), after });
      after = operator;
      i += operator.length - 1;
      from = i + 1;
    }
  }
  found.push({ text: command.slice(from).trim(), after });
  return found;
}

/** The lines of a fence as a shell reads them: a line ending in `\` joined with the next, without comments. */
function logicalLines(body: string[], first: number): { line: number; command: string; beside: string }[] {
  const found: { line: number; command: string; beside: string }[] = [];
  for (let i = 0; i < body.length; i++) {
    const line = first + i;
    let written = body[i];
    while (/\\\s*$/.test(written) && i + 1 < body.length) written = written.replace(/\\\s*$/, '') + body[++i];
    const command = withoutComment(written);
    let beside = written.slice(command.length);
    // A comment line under a command belongs to it.
    if (command.trim() !== '') {
      for (let j = i + 1; j < body.length && /^\s*#/.test(body[j]); j++) beside += `\n${body[j]}`;
    }
    found.push({ line, command: command.trim().replace(/^\$\s+/, ''), beside });
  }
  return found;
}

/** The commands of a page that start the tool, the lines STEPS carries out, and the lines that start the tool in a form not read. */
function readPage(text: string): { commands: SmokeCommand[]; steps: StepAt[]; unread: { line: number; command: string; how: string }[] } {
  const aliases = aliasesOf(text);
  const tool = toolSource(aliases);
  const starts = new RegExp(`^((?:time\\s+)?(?:[A-Za-z_]\\w*=\\S*\\s+)*)${tool}`);
  // The tool where a shell reads a command, or the built CLI anywhere on the line.
  const names = new RegExp(
    `(?:^|[|&;(])\\s*(?:time\\s+)?(?:[A-Za-z_]\\w*=\\S*\\s+)*${tool}|${[...aliases.map(a => `\\$${a}\\b`), 'dist/cli\\.js'].join('|')}`,
  );
  const commands: SmokeCommand[] = [];
  const steps: StepAt[] = [];
  const unread: { line: number; command: string; how: string }[] = [];
  const asCommand = new RegExp(`${starts.source}\\s+-{0,2}[a-z]`);

  for (const block of fencedBlocks(atMargin(text)).blocks) {
    if (!SHELL_FENCES.has(block.language)) {
      // A fence of another language shows output: `secretless-ai 0.x.x`. The tool with a command or a flag after it is a command.
      block.body.forEach((written, i) => {
        const command = withoutComment(written).trim().replace(/^\$\s+/, '');
        if (asCommand.test(command)) unread.push({ line: block.start + 2 + i, command, how: 'in a fence that is not a shell fence' });
      });
      continue;
    }
    for (const { line, command, beside } of logicalLines(block.body, block.start + 2)) {
      STEPS.forEach(({ line: reads }, step) => {
        const match = command.match(reads);
        if (match) steps.push({ line, step, match });
      });
      // `for NAME in WORDS; do COMMAND; done` is COMMAND once for each word.
      const loop = command.match(/^for\s+(\w+)\s+in\s+([^;]+);\s*do\s+(.+);\s*done$/);
      const each = loop ? loop[2].trim().split(/\s+/).map(word => loop[3].split(`$${loop[1]}`).join(word)) : [command];
      const before = commands.length;
      for (const one of each) {
        const pieces = parts(one);
        pieces.forEach((piece, i) => {
          const begins = piece.text.match(starts);
          if (!begins) return;
          const found: SmokeCommand = { line, command: piece.text, rest: piece.text.slice(begins[0].length), beside };
          found.rest = found.rest.replace(/\s+(?:2>&1|[<>]\s*\/dev\/null)(?=\s|$)/g, '').trim();
          const set = begins[1].replace(/^time\s+/, '').split(/\s+/).filter(word => word !== '' && !ASSIGNED.has(word));
          const cd = pieces.slice(0, i).map(p => p.text.match(/^cd\s+(.+)$/)).find(m => m && m[1] !== '"$TMP"');
          if (set.length > 0) found.refused = `the line sets ${set.join(' ')}, which the walk does not`;
          else if (cd && OTHER_DIRS.some(dir => dir.written === cd[1])) found.cwd = cd[1];
          else if (cd) found.refused = `the line changes directory to ${cd[1]}, and OTHER_DIRS holds no such directory`;
          const fed = pieces[i - 1];
          if (piece.after === '|' && fed && !found.refused) {
            const echoed = fed.text.match(/^echo\s+(.*)$/);
            const words = echoed ? shellWords(echoed[1], 'end') : { refused: 'the line pipes into the tool from a command that is not `echo`' };
            if ('refused' in words) found.refused = words.refused;
            else found.stdin = `${words.words.join(' ')}\n`;
          }
          commands.push(found);
        });
      }
      const defines = aliases.some(alias => command.startsWith(`${alias}=`));
      if (commands.length === before && !defines && names.test(command)) unread.push({ line, command, how: 'in a form the test does not read' });
    }
  }
  return { commands, steps, unread };
}

/** The words the CLI receives for `command`, with each scene's directory in place of its name, or why it cannot be run. */
function argvOf(command: SmokeCommand, at: Places): { argv: string[] } | { refused: string } {
  if (command.refused) return { refused: command.refused };
  const rest = Object.entries(at).reduce((text, [written, dir]) => text.split(written).join(dir), command.rest);
  const split = shellWords(rest, 'end');
  return 'refused' in split ? split : { argv: split.words };
}

/** The exit the words beside a command state: the first `exit N` or `exits N` of them. */
function statedExit(beside: string): number | undefined {
  const stated = beside.match(/\bexits? (\d+)\b/i);
  return stated ? Number(stated[1]) : undefined;
}

/** A scene's name stands for a directory no walk has made: enough to tell whether a command can be run as written. */
const NOWHERE: Places = Object.fromEntries(SCENES.map(scene => [scene.written, '/nowhere']));

// ---------------------------------------------------------------------------
// Holding the runs to a page
// ---------------------------------------------------------------------------

type NotRun = { command: string; reason: string }[];

/** Everything the runs and the page disagree on. `runs` holds one entry for each command of the page, undefined for one not run. */
function problemsOf(page: string, text: string, runs: (Run | undefined)[], notRun: NotRun = NOT_RUN): string[] {
  const { commands, unread } = readPage(text);
  const problems = unread.map(({ line, command, how }) => `${page}:${line}: \`${command}\` starts the tool ${how}`);
  commands.forEach((command, i) => {
    const at = `${page}:${command.line}: \`${command.command}\``;
    const run = runs[i];
    if (notRun.some(e => e.command === command.command)) return;
    if (!run) {
      const split = argvOf(command, NOWHERE);
      problems.push(`${at} was not run${'refused' in split ? ` (${split.refused})` : ''} and is not in NOT_RUN`);
      return;
    }
    const stated = statedExit(command.beside);
    const printed = `It printed:\n${run.output}`;
    if (run.status === null) problems.push(`${at} ran past the timeout or was ended by a signal. ${printed}`);
    else if (stated === undefined && run.status !== 0) problems.push(`${at} exited ${run.status}, and the page states no exit beside it. ${printed}`);
    else if (stated !== undefined && run.status !== stated) problems.push(`${at} exited ${run.status}, and the page states exit ${stated} beside it. ${printed}`);
  });
  return problems;
}

/** The entries of the tables that match nothing on any of `pages`, or give no reason. */
function staleEntries(pages: Record<string, string>, notRun: NotRun = NOT_RUN): string[] {
  const read = Object.values(pages).map(readPage);
  const commands = read.flatMap(r => r.commands);
  const problems: string[] = [];
  for (const { command, reason } of notRun) {
    if (!commands.some(c => c.command === command)) problems.push(`NOT_RUN names \`${command}\`, and it is a command of no page under ${PAGES_DIR}`);
    if (reason.trim() === '') problems.push(`NOT_RUN names \`${command}\` without a reason`);
  }
  for (const { written } of SCENES) {
    if (!commands.some(c => c.command.includes(written))) problems.push(`SCENES holds ${written}, and no command of a page under ${PAGES_DIR} names it`);
  }
  for (const { written } of OTHER_DIRS) {
    if (!commands.some(c => c.cwd === written)) problems.push(`OTHER_DIRS holds ${written}, and no line of a page under ${PAGES_DIR} changes to it before a command`);
  }
  STEPS.forEach(({ line }, step) => {
    if (!read.some(r => r.steps.some(s => s.step === step))) problems.push(`STEPS holds ${line}, and no line of a page under ${PAGES_DIR} matches it`);
  });
  return problems;
}

// ---------------------------------------------------------------------------
// The runs
// ---------------------------------------------------------------------------

const made: string[] = [];
afterAll(() => { for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true }); });

/** Run the commands of `text` that are not in NOT_RUN, in order, in one new project under a new HOME. */
async function runAll(text: string, notRun: NotRun = NOT_RUN): Promise<(Run | undefined)[]> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'docs-testing-exits-'));
  made.push(root);
  const at: Places = {};
  SCENES.forEach(({ written, make }, i) => {
    at[written] = path.join(root, `scene-${i}`);
    make(at[written]);
  });
  const other: Places = {};
  OTHER_DIRS.forEach(({ written, make }, i) => {
    other[written] = path.join(root, `other-${i}`);
    make(other[written]);
  });
  const dirs = { project: at.$TMP, home: at.$H, scratch: path.join(root, 'scratch') };
  fs.mkdirSync(dirs.scratch);
  // git stops at the temporary root when it looks for a repository, so a directory of OTHER_DIRS is in none.
  const env = { ...walkEnv(dirs), GIT_CONFIG_NOSYSTEM: '1', GIT_CEILING_DIRECTORIES: fs.realpathSync(root) };
  // The commands that read a repository start git by name. It is the one program beside node on their PATH.
  const gitPath = (process.env.PATH ?? '').split(path.delimiter).map(dir => path.join(dir, 'git')).find(file => fs.existsSync(file));
  if (!gitPath) throw new Error('git is not on PATH, and the pages under docs/testing make a repository');
  fs.symlinkSync(gitPath, path.join(dirs.scratch, 'bin', 'git'));
  const git: Git = (...args) => { execFileSync(gitPath, args, { cwd: dirs.project, env, stdio: 'ignore' }); };
  const cli = builtCli();
  const { commands, steps } = readPage(text);
  const runs: (Run | undefined)[] = [];
  const output = path.join(dirs.scratch, 'output');
  const store = await start(cli, ['backend', 'set', 'local'], dirs.project, env, output, COMMAND_TIMEOUT_MS);
  if (store.status !== 0) throw new Error(`\`backend set local\` exited ${store.status} in the HOME of the walk. It printed:\n${store.output}`);
  for (const command of commands) {
    while (steps.length > 0 && steps[0].line < command.line) {
      const { step, match } = steps.shift() as StepAt;
      STEPS[step].run(at, match, git);
    }
    const split = argvOf(command, at);
    if ('refused' in split || notRun.some(e => e.command === command.command)) {
      runs.push(undefined);
      continue;
    }
    let stdinFile: string | undefined;
    if (command.stdin !== undefined) {
      stdinFile = path.join(dirs.scratch, 'input');
      fs.writeFileSync(stdinFile, command.stdin);
    }
    const cwd = command.cwd === undefined ? dirs.project : other[command.cwd];
    const run = await start(cli, split.argv, cwd, env, output, COMMAND_TIMEOUT_MS, undefined, stdinFile);
    runs.push({ status: run.status, output: normalize(run.output, dirs.home) });
  }
  return runs;
}

/** Every Markdown page under docs/testing, by its path from the root of the repository. */
function pagesOf(): Record<string, string> {
  const pages: Record<string, string> = {};
  const read = (dir: string): void => {
    for (const entry of fs.readdirSync(path.join(REPO_ROOT, dir), { withFileTypes: true })) {
      const file = `${dir}/${entry.name}`;
      if (entry.isDirectory()) read(file);
      else if (entry.name.endsWith('.md')) pages[file] = fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8');
    }
  };
  read(PAGES_DIR);
  return pages;
}

const pages = pagesOf();
const fence = (...lines: string[]): string => ['```bash', ...lines, '```', ''].join('\n');

describe('what the test reads from a page under docs/testing', () => {
  it('takes the tool where a line starts it, under each name the page gives it, in order', () => {
    const text = fence(
      'SL="node /path/to/secretless-ai/dist/cli.js"',                        // 2
      '$SL scan .          # one finding; exit 1',                             // 3
      'node dist/cli.js --version',                                           // 4
      '$SL verify --json; echo "exit=$?"      # REFUSED, exit 2 (before: exit 0)', // 5
      'echo "a value" | $SL secret set NAME',                                 // 6
      '$SL run --only NAME -- node -e \\',                                    // 7
      '  "console.log(1 | 2)"   # prints 3',                                  // 8
      '$SL secret get NAME | cat; echo "exit=$?"',                            // 9
      '# BLOCKED, exit 1',                                                    // 10
      'for c in rules scope; do $SL $c; done',                                // 11
      'UNW=$(mktemp -d) && $SL init "$UNW" && npx secretless-ai@latest status --json "$UNW" | jq .a', // 12
      'time SECRETLESS_OS_KEYCHAIN=off HOME="$H" $SL protect-mcp < /dev/null', // 13
      'cd secretless-ai && npm install -g secretless-ai',                     // 14
      'cd / && $SL diff 2>&1 | head -3   # not a repository; exit 2, which head hides', // 15
    );
    const { commands, unread } = readPage(text);
    expect(unread).toEqual([]);
    expect(commands.map(c => [c.line, c.command, argvOf(c, { $UNW: '/u' }), statedExit(c.beside)])).toEqual([
      [3, '$SL scan .', { argv: ['scan', '.'] }, 1],
      [4, 'node dist/cli.js --version', { argv: ['--version'] }, undefined],
      [5, '$SL verify --json', { argv: ['verify', '--json'] }, 2],
      [6, '$SL secret set NAME', { argv: ['secret', 'set', 'NAME'] }, undefined],
      [7, '$SL run --only NAME -- node -e   "console.log(1 | 2)"', { argv: ['run', '--only', 'NAME', '--', 'node', '-e', 'console.log(1 | 2)'] }, undefined],
      [9, '$SL secret get NAME', { argv: ['secret', 'get', 'NAME'] }, 1],
      [11, '$SL rules', { argv: ['rules'] }, undefined],
      [11, '$SL scope', { argv: ['scope'] }, undefined],
      [12, '$SL init "$UNW"', { argv: ['init', '/u'] }, undefined],
      [12, 'npx secretless-ai@latest status --json "$UNW"', { argv: ['status', '--json', '/u'] }, undefined],
      [13, 'time SECRETLESS_OS_KEYCHAIN=off HOME="$H" $SL protect-mcp < /dev/null', { argv: ['protect-mcp'] }, undefined],
      [15, '$SL diff 2>&1', { argv: ['diff'] }, 2],
    ]);
    expect(commands[3].stdin).toBe('a value\n');
    // The last command runs in the directory OTHER_DIRS makes for `/`, and every other one in the project.
    expect(commands.map(c => c.cwd)).toEqual([...commands.slice(1).map(() => undefined), '/']);
  });

  it('refuses a line it cannot run as written, and names a line that starts the tool in a form it does not read', () => {
    const text = fence(
      'SL="node dist/cli.js"',
      'cd /srv && $SL diff',
      'OPENA2A_TELEMETRY=on $SL status',
      '$SL status "$ELSEWHERE"',
      'cat key.txt | $SL secret set NAME',
      'if $SL status; then echo ok; fi',
    );
    expect(readPage(text).commands.map(c => argvOf(c, NOWHERE))).toEqual([
      { refused: 'the line changes directory to /srv, and OTHER_DIRS holds no such directory' },
      { refused: 'the line sets OPENA2A_TELEMETRY=on, which the walk does not' },
      { refused: 'a shell expands "$" inside double quotes' },
      { refused: 'the line pipes into the tool from a command that is not `echo`' },
    ]);
    const problems = problemsOf('page.md', text, [undefined, undefined, undefined, undefined], []);
    expect(problems).toHaveLength(5);
    expect(problems[0]).toBe('page.md:7: `if $SL status; then echo ok; fi` starts the tool in a form the test does not read');
    expect(problems[1]).toBe(
      'page.md:3: `$SL diff` was not run (the line changes directory to /srv, and OTHER_DIRS holds no such directory) and is not in NOT_RUN',
    );
    // A fence with no language shows output, and a command put in one is named.
    expect(problemsOf('page.md', '```\nsecretless-ai 0.x.x\nsecretless-ai status\n$ npx secretless-ai --version\n```\n', [], [])).toEqual([
      'page.md:3: `secretless-ai status` starts the tool in a fence that is not a shell fence',
      'page.md:4: `npx secretless-ai --version` starts the tool in a fence that is not a shell fence',
    ]);
  });
});

describe('holding a run to the page', () => {
  const text = fence('secretless-ai verify --json   # refused, exit 2', 'secretless-ai status');
  const ended = (...statuses: (number | null)[]): Run[] => statuses.map(status => ({ status, output: 'said' }));

  it('passes on exit 0 where the page states none, and on the exit the page states', () => {
    expect(problemsOf('page.md', text, ended(2, 0), [])).toEqual([]);
  });

  it('fails on another exit than the stated one, on an exit the page omits and on a timeout', () => {
    expect(problemsOf('page.md', text, ended(0, 1), [])).toEqual([
      'page.md:2: `secretless-ai verify --json` exited 0, and the page states exit 2 beside it. It printed:\nsaid',
      'page.md:3: `secretless-ai status` exited 1, and the page states no exit beside it. It printed:\nsaid',
    ]);
    expect(problemsOf('page.md', text, ended(1, null), [])).toEqual([
      'page.md:2: `secretless-ai verify --json` exited 1, and the page states exit 2 beside it. It printed:\nsaid',
      'page.md:3: `secretless-ai status` ran past the timeout or was ended by a signal. It printed:\nsaid',
    ]);
  });

  it('fails on a NOT_RUN entry that is a command of no page, or has no reason', () => {
    const listed = [{ command: 'secretless-ai status', reason: 'It needs an account.' }];
    expect(problemsOf('page.md', text, [{ status: 2, output: '' }, undefined], listed)).toEqual([]);
    expect(staleEntries(pages, [...NOT_RUN, { command: 'secretless-ai warm', reason: ' ' }])).toEqual([
      `NOT_RUN names \`secretless-ai warm\`, and it is a command of no page under ${PAGES_DIR}`,
      'NOT_RUN names `secretless-ai warm` without a reason',
    ]);
  });
});

describe.skipIf(process.platform === 'win32')('running each secretless-ai command of the docs/testing pages in a fresh project', () => {
  const runs: Record<string, (Run | undefined)[]> = {};
  const count = Object.values(pages).reduce((sum, text) => sum + readPage(text).commands.length, 0);
  beforeAll(async () => {
    for (const [page, text] of Object.entries(pages)) runs[page] = await runAll(text);
  }, (count + 2) * COMMAND_TIMEOUT_MS);

  it('finds pages, commands on them, and nothing in a table that no page bears out', () => {
    // Guards against passing because nothing was read or run.
    expect(Object.keys(pages).length).toBeGreaterThan(0);
    expect(Object.values(runs).flat().filter(run => run !== undefined).length).toBeGreaterThan(0);
    expect(staleEntries(pages)).toEqual([]);
    for (const [page, text] of Object.entries(pages)) {
      expect(unreadFences(atMargin(text)), `${page}: lines that open or close a fence the test does not read`).toEqual([]);
    }
  });

  for (const [page, text] of Object.entries(pages)) {
    it(`${page}: each command exits 0 or with the exit the page states beside it`, () => {
      expect(problemsOf(page, text, runs[page])).toEqual([]);
    });

    it(`${page}: fails for each command whose stated exit is taken out of the page`, () => {
      const commands = readPage(text).commands;
      const lines = text.split('\n');
      let held = 0;
      for (const [i, { line, command, beside }] of commands.entries()) {
        const run = runs[page][i];
        if (!run || run.status === 0) continue;
        held++;
        // The words beside the command, where they are on the page: at or after the start of its line.
        const from = text.indexOf(beside, lines.slice(0, line - 1).join('\n').length);
        const without = text.slice(0, from) + beside.replace(/\bexits? \d+\b/gi, 'ends') + text.slice(from + beside.length);
        const problems = problemsOf(page, without, runs[page]).filter(p => p.startsWith(`${page}:${line}: \`${command}\` exited ${run.status}, and the page states no exit`));
        expect(problems, `${page}:${line}: ${command}`).toHaveLength(1);
      }
      expect(held, 'commands of the page that exit non-zero').toBeGreaterThan(0);
    });
  }

  it('fails on a command the tool refuses', async () => {
    const text = fence('npx secretless-ai no-such-command');
    expect(problemsOf('page.md', text, await runAll(text), [])[0]).toContain('page.md:2: `npx secretless-ai no-such-command` exited 2');
  }, 3 * COMMAND_TIMEOUT_MS);

  it('runs `diff` behind `cd /` outside the repository of the project, and fails when the page states no exit for it', async () => {
    const outside = 'cd / && npx secretless-ai diff 2>&1 | head -3';
    // The project is a repository here, as it is on the page when the line is reached.
    const text = fence('cd "$TMP" && git init -q', `${outside}   # "Not a git repository"; exit 2, which head hides`);
    const runs = await runAll(text, []);
    expect(runs).toHaveLength(1);
    expect(runs[0]?.status).toBe(2);
    expect(runs[0]?.output).toContain('Not a git repository');
    expect(problemsOf('page.md', text, runs, [])).toEqual([]);
    const omitted = problemsOf('page.md', fence('cd "$TMP" && git init -q', outside), runs, []);
    expect(omitted).toHaveLength(1);
    expect(omitted[0]).toContain('page.md:3: `npx secretless-ai diff 2>&1` exited 2, and the page states no exit beside it.');
  }, 3 * COMMAND_TIMEOUT_MS);
});
