import { afterAll, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks } from './docs-pages.test-support';
import { pageCommands, unreadFences, walk } from './readme-walk.test-support';
import type { Run } from './readme-walk.test-support';
import { withoutComment } from './shell-words.test-support';

/**
 * docs/install.md is the page a new user reads straight after the README.
 * This test runs the commands it gives, read from the page as it is on the
 * branch, and fails when one exits non-zero and the page does not say so.
 *
 * Every line of a bash fence is a command. One that starts the tool, as
 * `secretless-ai ...`, `npx secretless-ai ...` or, in a checkout,
 * `node dist/cli.js ...`, is run against the built CLI by `walk` of
 * readme-walk.test-support.ts: started with node and without a shell, in a new
 * empty project under a new HOME, with the OS keychain and telemetry off,
 * nothing on PATH but node, and no terminal. A version after the name
 * (`@latest`) is not fetched: the build stands in for it. The words after a
 * `#` are a comment and are not run.
 *
 * It fails when:
 *   1. a command exits non-zero and EXITS_STATED does not name the sentence
 *      of the command's own section that states that exit;
 *   2. a command is neither run nor in NOT_RUN;
 *   3. a line of any other fence invokes the tool and OUTPUT does not say what
 *      it is, so a command put in an unlabelled fence is not passed over;
 *   4. a table holds an entry the page or the build no longer bears out.
 *
 * Moving a hook an older version wrote, which needs a git repository, is
 * followed by install-upgrade-hook-pin.test.ts.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/install.md';
/** When a command is ended, and the budget of the test that starts it, which leaves room to report that. */
const COMMAND_TIMEOUT_MS = 90_000;
const TEST_TIMEOUT_MS = 120_000;

// ---------------------------------------------------------------------------
// The tables
// ---------------------------------------------------------------------------

/** The commands the test does not start, as the page writes them without their comment. */
const NOT_RUN: { command: string; reason: string }[] = [
  { command: 'npm install -g secretless-ai', reason: 'A global install: it needs the network and writes outside the project.' },
  { command: 'brew install opena2a-org/tap/secretless-ai', reason: 'A Homebrew install: it needs the network and writes outside the project.' },
  { command: 'git clone https://github.com/opena2a-org/secretless-ai.git', reason: 'A clone: it needs the network.' },
  { command: 'cd secretless-ai', reason: 'It enters the clone, which is not made here.' },
  { command: 'npm install', reason: 'It installs the packages of the clone and needs the network.' },
  { command: 'npm run build && npm test', reason: 'A build from source and the whole test suite, which this test is part of.' },
  { command: 'npm install -g secretless-ai@latest', reason: 'A global install: it needs the network and writes outside the project.' },
  { command: 'brew upgrade opena2a-org/tap/secretless-ai', reason: 'A Homebrew upgrade: it needs the network and writes outside the project.' },
  { command: 'tail -n 1 .git/hooks/pre-commit', reason: 'It is not the tool, and it reads a hook a fresh project does not have.' },
  { command: 'npm uninstall -g secretless-ai', reason: 'It removes a global install of this machine.' },
  { command: 'brew uninstall secretless-ai', reason: 'It removes a Homebrew install of this machine.' },
  { command: 'npm view secretless-ai dist.attestations --json', reason: 'It asks the npm registry, which needs the network.' },
];

/** The commands that exit non-zero in a fresh project, each with the page's own sentence that says so. */
const EXITS_STATED: { command: string; exit: number; stated: string }[] = [
  {
    command: 'node dist/cli.js verify',
    exit: 1,
    stated: 'In a shell where no known API key variable is set, `node dist/cli.js verify` exits 1',
  },
  {
    command: 'secretless-ai hook install',
    exit: 1,
    stated: 'In a folder with no `.git`, a subfolder of the repository included, `hook install` exits 1',
  },
];

/** The lines outside the bash fences that read as the tool being invoked, and what they are. */
const OUTPUT: { line: RegExp; reason: string }[] = [
  { line: /^secretless-ai \d+\.\d+\.\d+$/, reason: 'The first line `--version` prints.' },
  { line: /^npm_config_offline=true npx --yes secretless-ai@\S+ scan-staged$/, reason: 'The last line of a pre-commit hook, which git runs.' },
];

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

const SHELL_FENCES = new Set(['bash', 'sh', 'shell', 'zsh']);

/** `text` with the fences indented under a list item moved to the margin, where `fencedBlocks` reads them. Lines keep their numbers. */
const atMargin = (text: string): string => text.replace(/^[ \t]+(?=```)/gm, '');

/** A line of a fence. `argv` is what the CLI receives; absent when the line is not the tool and its arguments alone. */
interface Line { line: number; command: string; argv?: string[] }

/** The lines of the page's bash fences, and the lines of its other fences that invoke the tool. */
function fenceLines(text: string): { commands: Line[]; elsewhere: Line[] } {
  const page = atMargin(text);
  const { lines, blocks } = fencedBlocks(page);
  // `pageCommands` says which lines invoke the tool. It reads bash fences and
  // the tool's own name, so it is given every fence as one, and the build of a
  // checkout by that name.
  const asBash = [...lines];
  for (const { start } of blocks) asBash[start] = '```bash';
  const invocations = new Map(
    pageCommands(asBash.map(l => l.replace(/^node dist\/cli\.js(?=\s|$)/, 'secretless-ai')).join('\n')).map(c => [c.line, c]),
  );

  const commands: Line[] = [];
  const elsewhere: Line[] = [];
  for (const block of blocks) {
    const shell = SHELL_FENCES.has(block.language);
    block.body.forEach((written, i) => {
      const command = withoutComment(written).trim().replace(/^\$\s+/, '');
      const line = block.start + 2 + i;
      const invocation = invocations.get(line);
      if (command === '' || (!shell && !invocation)) return;
      (shell ? commands : elsewhere).push({ line, command, ...(invocation?.argv && { argv: invocation.argv }) });
    });
  }
  return { commands, elsewhere };
}

/** The prose of the section that holds the 1-based `line`: from the heading above it to the next one, without the fences. */
function sectionProse(text: string, line: number): string {
  const { lines, blocks } = fencedBlocks(atMargin(text));
  const prose = [...lines];
  for (const { start, body } of blocks) prose.fill('', start, start + body.length + 2);
  const headings = prose.flatMap((l, i) => (/^#{1,6}\s/.test(l) ? [i] : []));
  const from = headings.filter(i => i < line).pop() ?? 0;
  return prose.slice(from, headings.find(i => i >= line)).join('\n');
}

// ---------------------------------------------------------------------------
// Comparing the page with a run
// ---------------------------------------------------------------------------

/** What is wrong with how `command` ended, or null when it exited 0 or the page states the exit it gave. */
function exitProblem(text: string, { line, command }: Line, run: Run, table = EXITS_STATED): string | null {
  const at = `${PAGE}:${line}: \`${command}\``;
  const entry = table.find(e => e.command === command);
  if (run.status === 0) return entry ? `${at} exits 0, and EXITS_STATED lists it: take the entry out and mend the page` : null;
  const printed = `It printed:\n${run.output}`;
  if (run.status === null) return `${at} ran past its timeout or was ended by a signal. ${printed}`;
  if (!entry) return `${at} exited ${run.status}, and EXITS_STATED names no sentence of the page that says so. ${printed}`;
  if (run.status !== entry.exit) return `${at} exited ${run.status}, and the page states ${entry.exit}. ${printed}`;
  if (!new RegExp(`\\bexits ${entry.exit}\\b`).test(entry.stated)) return `${at}: its sentence in EXITS_STATED does not say "exits ${entry.exit}"`;
  if (!sectionProse(text, line).includes(entry.stated)) return `${at} exited ${run.status}, and its section does not say: ${entry.stated}`;
  return null;
}

/** The commands of the page that are neither run nor in NOT_RUN, the tool's lines of other fences OUTPUT does not explain, and stale entries. */
function coverageProblems(text: string): string[] {
  const { commands, elsewhere } = fenceLines(text);
  const listed = new Set(NOT_RUN.map(e => e.command));
  const onPage = new Set(commands.map(c => c.command));
  return [
    ...commands.filter(c => !c.argv && !listed.has(c.command)).map(c => `${PAGE}:${c.line}: \`${c.command}\` is neither run nor in NOT_RUN`),
    ...commands.filter(c => c.argv && listed.has(c.command)).map(c => `${PAGE}:${c.line}: \`${c.command}\` is run and in NOT_RUN`),
    ...elsewhere.filter(l => !OUTPUT.some(o => o.line.test(l.command)))
      .map(l => `${PAGE}:${l.line}: \`${l.command}\` invokes the tool outside a bash fence and is not in OUTPUT`),
    ...[...NOT_RUN, ...EXITS_STATED].filter(e => !onPage.has(e.command)).map(e => `\`${e.command}\` is in a table and no longer a command of ${PAGE}`),
    ...OUTPUT.filter(o => !elsewhere.some(l => o.line.test(l.command))).map(o => `OUTPUT holds ${o.line}, and no line of ${PAGE} matches it`),
  ];
}

// ---------------------------------------------------------------------------
// The runs
// ---------------------------------------------------------------------------

const made: string[] = [];

afterAll(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function tempDir(name: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `slinstall-${name}-`));
  made.push(dir);
  return dir;
}

/** Start the built CLI once, for one command, in a project and under a HOME made for it. */
async function runFresh(command: Line): Promise<Run> {
  const cli = path.join(REPO_ROOT, 'dist', 'cli.js');
  // A skip for want of a build would pass with nothing run.
  if (!fs.existsSync(cli)) throw new Error('dist/cli.js is not built: run `npm run build` first');
  const dirs = { project: tempDir('project'), home: tempDir('home'), scratch: tempDir('scratch') };
  const runs = await walk([command], { 'not run': [], 'exits non-zero': [] }, cli, dirs, COMMAND_TIMEOUT_MS);
  const run = runs.get(command.line);
  if (!run) throw new Error(`${PAGE}:${command.line}: \`${command.command}\` was not started`);
  return run;
}

const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
/** The page with one more line in its first bash fence, and that line's number. */
const withCommand = (command: string): string => page.replace('```bash\n', () => `\`\`\`bash\n${command}\n`);

describe('reading the commands of docs/install.md', () => {
  it('every command is run or in a table, and the tables hold nothing else', () => {
    expect(coverageProblems(page)).toEqual([]);
    // Guards the runs below against passing because nothing was read.
    expect(fenceLines(page).commands.filter(c => c.argv).length).toBeGreaterThan(0);
    expect(unreadFences(atMargin(page)), 'lines that open or close a fence the test does not read').toEqual([]);
  });

  it('fails on a command added to the page that it cannot run and no table lists', () => {
    const line = page.split('\n').indexOf('```bash') + 2;
    for (const command of ['secretless-ai scan > findings.txt', 'pnpm add -g secretless-ai']) {
      expect(coverageProblems(withCommand(command))).toEqual([`${PAGE}:${line}: \`${command}\` is neither run nor in NOT_RUN`]);
    }
    expect(fenceLines(withCommand('npx secretless-ai@latest status  # a note')).commands[0])
      .toEqual({ line, command: 'npx secretless-ai@latest status', argv: ['status'] });
  });

  it('fails on a command added in an unlabelled or an indented fence', () => {
    const lines = page.split('\n').length;
    expect(coverageProblems(`${page}\n\`\`\`\nsecretless-ai status\n\`\`\`\n`)).toEqual([
      `${PAGE}:${lines + 2}: \`secretless-ai status\` invokes the tool outside a bash fence and is not in OUTPUT`,
    ]);
    expect(fenceLines(`${page}\n- A step:\n\n  \`\`\`bash\n  secretless-ai status\n  \`\`\`\n`).commands.pop())
      .toEqual({ line: lines + 4, command: 'secretless-ai status', argv: ['status'] });
  });
});

describe('holding an exit to what the page states', () => {
  const text = '# Page\n\n## One\n\n```bash\n# a comment\nsecretless-ai verify\n```\n\nHere `verify` exits 1.\n\n## Two\n\nHere `scan` exits 1.\n';
  const command: Line = { line: 7, command: 'secretless-ai verify', argv: ['verify'] };
  const ended = (status: number | null): Run => ({ status, output: 'said' });
  const entry = { command: command.command, exit: 1, stated: 'Here `verify` exits 1' };

  it('passes on exit 0 with no entry, and on an exit the section of the command states', () => {
    expect(exitProblem(text, command, ended(0), [])).toBeNull();
    expect(exitProblem(text, command, ended(1), [entry])).toBeNull();
  });

  it('fails on an exit the page does not state, and on an entry the run does not bear out', () => {
    expect(exitProblem(text, command, ended(1), [])).toContain('exited 1, and EXITS_STATED names no sentence');
    expect(exitProblem(text, command, ended(2), [entry])).toContain('exited 2, and the page states 1');
    expect(exitProblem(text, command, ended(null), [entry])).toContain('ran past its timeout');
    expect(exitProblem(text, command, ended(0), [entry])).toContain('exits 0, and EXITS_STATED lists it');
    // A sentence of another section, one the page does not hold, and one that names no exit.
    expect(exitProblem(text, command, ended(1), [{ ...entry, stated: 'Here `scan` exits 1' }])).toContain('its section does not say');
    expect(exitProblem(text.replace('exits 1', 'fails'), command, ended(1), [entry])).toContain('its section does not say');
    expect(exitProblem(text, command, ended(1), [{ ...entry, stated: 'Here `verify`' }])).toContain('does not say "exits 1"');
  });
});

describe.skipIf(process.platform === 'win32')('running each secretless-ai command of docs/install.md in a fresh project', () => {
  for (const command of fenceLines(page).commands.filter(c => c.argv)) {
    it(`line ${command.line}: ${command.command}`, async () => {
      expect(exitProblem(page, command, await runFresh(command))).toBeNull();
    }, TEST_TIMEOUT_MS);
  }

  it('fails on a command the tool refuses', async () => {
    const [command] = fenceLines(withCommand('secretless-ai no-such-command')).commands;
    expect(exitProblem(page, command, await runFresh(command))).toContain('`secretless-ai no-such-command` exited 2');
  }, TEST_TIMEOUT_MS);
});
