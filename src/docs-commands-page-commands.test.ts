import { afterAll, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks } from './docs-pages.test-support';
import { argvOfCommand, builtCli, pageCommands, unreadFences, walk } from './readme-walk.test-support';
import type { PageCommand, Run, WalkDirs } from './readme-walk.test-support';

/**
 * docs/commands.md is the command reference README.md sends a reader to. A
 * reader who copied `diff main` or `run --only NAME -- cmd` from it met an
 * exit 2 or an exit 1 the page did not mention.
 *
 * This test takes every line of the page's bash fences that invokes the tool
 * and runs each one against the built CLI, in a fresh project with a fresh
 * HOME of its own, so no command sees what another left. The page is read and
 * the CLI is started by readme-walk.test-support.ts, as for README.md: the
 * environment is built from nothing, the OS keychain and telemetry are off,
 * and PATH holds node alone, so no `op` or `git` of this machine is started.
 *
 * Every command is in one of two lists: PAGE_EXITS, with the exit code the
 * page states for it in such a project, or NOT_RUN, with the reason. It fails
 * when:
 *   1. a command of the page is in neither list, or in both;
 *   2. a command exits with another code than its entry gives;
 *   3. an entry gives a non-zero exit and the page does not hold the sentence
 *      the entry quotes for it, or that sentence does not name the code;
 *   4. a list names a command the page no longer holds.
 *
 * That each command and flag is one the CLI has is held by
 * docs-commands.test.ts for every page, and is not repeated here.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/commands.md';
const COMMAND_TIMEOUT_MS = 30_000;

interface PageExit {
  /** The command as the page writes it, without its comment. */
  command: string;
  /** The exit code the page states for it in a fresh project; 0 where the page says nothing. */
  exit: number;
  /** For a non-zero exit, the words of the page that state it. */
  stated?: string;
}

interface NotRun { command: string; reason: string }

const PAGE_EXITS: PageExit[] = [
  { command: 'npx secretless-ai scan', exit: 0 },
  { command: 'npx secretless-ai protect-mcp', exit: 0 },
  {
    // No `op` is on the walk's PATH, so no 1Password account is asked.
    command: 'npx secretless-ai protect-mcp --backend 1password',
    exit: 1,
    stated: 'With `--backend 1password` it exits 1 while the 1Password CLI (`op`) is not installed or not signed in.',
  },
  { command: 'npx secretless-ai mcp-status', exit: 0 },
  { command: 'npx secretless-ai mcp-status --history', exit: 0 },
  {
    // The fresh home holds no config, so no server has the name.
    command: 'npx secretless-ai mcp-pin cursor/weather',
    exit: 1,
    stated: '`mcp-pin` exits 1 when no server in the configs `protect-mcp` rewrites has the name.',
  },
  { command: 'npx secretless-ai mcp-unprotect', exit: 0 },
  { command: 'npx secretless-ai inventory', exit: 0 },
  { command: 'npx secretless-ai inventory --json', exit: 0 },
  { command: 'npx secretless-ai scan --min-confidence 0.85', exit: 0 },
  { command: 'npx secretless-ai scan --max-files 20000', exit: 0 },
  { command: 'npx secretless-ai ignore scripts/seed.js', exit: 0 },
  { command: "npx secretless-ai ignore --pattern 'seed/**/*.ts'", exit: 0 },
  {
    command: 'npx secretless-ai diff main',
    exit: 2,
    stated: 'It exits 2 when it has nothing to compare with: outside a git repository,',
  },
  { command: 'npx secretless-ai scan --json', exit: 0 },
  { command: 'npx secretless-ai scan --format sarif > secretless.sarif', exit: 0 },
  // The project holds no credential, so there is none to send to an issuer.
  { command: 'npx secretless-ai scan --check-validity', exit: 0 },
  { command: 'npx secretless-ai status --json', exit: 0 },
  {
    command: 'npx secretless-ai run --only NAME -- cmd',
    exit: 1,
    stated: 'When `NAME` is not in the store, `run` exits 1 and does not start `cmd`.',
  },
];

/**
 * The commands the check cannot run: they need the network, a cloud account, a
 * real keychain, a running daemon or a terminal prompt. Each has a one-line
 * reason. The page holds none today.
 */
const NOT_RUN: NotRun[] = [];

/**
 * The command with the words the CLI receives when the line sends standard
 * output to a file, which `pageCommands` refuses because a shell opens the
 * file. The walk writes the output to a file of its own, and a redirection
 * leaves the exit code the command's.
 */
function withoutRedirection(command: PageCommand): PageCommand {
  const redirected = command.argv ? null : command.command.match(/^([^>]*\S)\s+>\s*[\w./-]+$/);
  const argv = redirected ? argvOfCommand(redirected[1]) : undefined;
  return argv ? { line: command.line, command: command.command, argv } : command;
}

/** The commands of the page, each with the argv it is run with. */
function commandsOf(text: string): PageCommand[] {
  return pageCommands(text).map(withoutRedirection);
}

/** The 1-based lines that begin with the tool in a fence `pageCommands` does not take commands from, such as one with no language. */
function commandsOutsideShellFences(text: string): number[] {
  const read = new Set(pageCommands(text).map(c => c.line));
  return fencedBlocks(text).blocks.flatMap(block => block.body.flatMap((line, i) => {
    const at = block.start + 2 + i;
    return /^\s*(?:[$>]\s+)?(?:npx\s+(?:-\S+\s+)*)?secretless-ai(?:@\S+)?\s+\S/.test(line) && !read.has(at) ? [at] : [];
  }));
}

const made: string[] = [];

afterAll(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function freshDirs(): WalkDirs {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'slcommands-'));
  made.push(root);
  const dirs = { project: path.join(root, 'project'), home: path.join(root, 'home'), scratch: path.join(root, 'scratch') };
  for (const dir of Object.values(dirs)) fs.mkdirSync(dir);
  return dirs;
}

/** Run each command that is not in `notRun`, each in a project and a HOME of its own. */
async function runEach(commands: PageCommand[], notRun: NotRun[]): Promise<Map<number, Run>> {
  const runs = new Map<number, Run>();
  const table = { 'not run': notRun, 'exits non-zero': [] };
  for (const command of commands) {
    const ran = await walk([command], table, builtCli(), freshDirs(), COMMAND_TIMEOUT_MS);
    for (const [line, run] of ran) runs.set(line, run);
  }
  return runs;
}

/** Everything the runs and the page disagree on; empty when the page states every exit. */
function problemsOf(text: string, runs: Map<number, Run>, exits: PageExit[], notRun: NotRun[]): string[] {
  const problems: string[] = [];
  const commands = commandsOf(text);

  for (const { line, command, refused } of commands) {
    const where = `${PAGE}:${line}: \`${command}\``;
    const entry = exits.find(e => e.command === command);
    const skipped = notRun.some(e => e.command === command);
    if (entry && skipped) problems.push(`${where} is in both lists`);
    else if (!entry && !skipped) problems.push(`${where} is in neither PAGE_EXITS nor NOT_RUN`);
    if (!entry || skipped) continue;
    const run = runs.get(line);
    if (!run) {
      problems.push(`${where} is in PAGE_EXITS and was not run${refused ? ` (${refused})` : ''}`);
    } else if (run.status !== entry.exit) {
      const ended = run.status === null ? 'ran past the timeout or was ended by a signal' : `exited ${run.status}`;
      problems.push(`${where} ${ended}, and the page states exit ${entry.exit}. It printed:\n${run.output}`);
    }
  }

  const onPage = new Set(commands.map(c => c.command));
  for (const { command } of [...exits, ...notRun]) {
    if (!onPage.has(command)) problems.push(`\`${command}\` is in a list and is no longer a command of ${PAGE}`);
  }
  for (const { command, exit, stated } of exits) {
    if (exit === 0) continue;
    if (!stated || !new RegExp(`\\bexits ${exit}\\b`).test(stated)) problems.push(`the entry of \`${command}\` quotes no words that say "exits ${exit}"`);
    else if (!text.includes(stated)) problems.push(`${PAGE} no longer states the exit ${exit} of \`${command}\`: "${stated}"`);
  }
  for (const { command, reason } of notRun) {
    if (reason.trim() === '' || reason.includes('\n')) problems.push(`the entry of \`${command}\` in NOT_RUN needs a one-line reason`);
  }
  return problems;
}

/** A budget for a test that runs `count` commands, each to its timeout at worst. */
const budget = (count: number): number => (count + 1) * COMMAND_TIMEOUT_MS;

describe('holding the runs to what the page states', () => {
  const stated = 'Without a store it exits 1.';
  const page = ['# Page', '', '```bash', 'npx secretless-ai scan', 'npx secretless-ai run -- cmd   # comment', '```', '', stated].join('\n');
  const exits: PageExit[] = [
    { command: 'npx secretless-ai scan', exit: 0 },
    { command: 'npx secretless-ai run -- cmd', exit: 1, stated },
  ];
  const runs = (scan: number | null, run: number | null): Map<number, Run> =>
    new Map([[4, { status: scan, output: 'scan said' }], [5, { status: run, output: 'run said' }]]);

  it('passes when each command exits with the code the page states', () => {
    expect(problemsOf(page, runs(0, 1), exits, [])).toEqual([]);
  });

  it('fails on another exit code, a non-zero one in place of another included', () => {
    expect(problemsOf(page, runs(1, 2), exits, [])).toEqual([
      'docs/commands.md:4: `npx secretless-ai scan` exited 1, and the page states exit 0. It printed:\nscan said',
      'docs/commands.md:5: `npx secretless-ai run -- cmd` exited 2, and the page states exit 1. It printed:\nrun said',
    ]);
    expect(problemsOf(page, runs(null, 1), exits, [])[0]).toContain('ran past the timeout or was ended by a signal');
  });

  it('fails on a command in neither list, in both, or no longer on the page', () => {
    expect(problemsOf(page, runs(0, 1), exits.slice(1), [])).toEqual([
      'docs/commands.md:4: `npx secretless-ai scan` is in neither PAGE_EXITS nor NOT_RUN',
    ]);
    expect(problemsOf(page, runs(0, 1), exits, [{ command: 'npx secretless-ai scan', reason: 'It is slow.' }])).toEqual([
      'docs/commands.md:4: `npx secretless-ai scan` is in both lists',
    ]);
    expect(problemsOf(page, runs(0, 1), exits, [{ command: 'npx secretless-ai warm', reason: 'It asks at a prompt.' }])).toEqual([
      '`npx secretless-ai warm` is in a list and is no longer a command of docs/commands.md',
    ]);
  });

  it('accepts a command that is not run only with a reason', () => {
    const notRun = (reason: string): NotRun[] => [{ command: 'npx secretless-ai scan', reason }];
    expect(problemsOf(page, runs(0, 1), exits.slice(1), notRun('It needs the network.'))).toEqual([]);
    expect(problemsOf(page, runs(0, 1), exits.slice(1), notRun(' '))).toEqual([
      'the entry of `npx secretless-ai scan` in NOT_RUN needs a one-line reason',
    ]);
  });

  it('fails when the page does not state a non-zero exit the list gives', () => {
    expect(problemsOf(page.replace(stated, ''), runs(0, 1), exits, [])).toEqual([
      'docs/commands.md no longer states the exit 1 of `npx secretless-ai run -- cmd`: "Without a store it exits 1."',
    ]);
    expect(problemsOf(page, runs(0, 1), [exits[0], { ...exits[1], stated: 'Without a store' }], [])).toEqual([
      'the entry of `npx secretless-ai run -- cmd` quotes no words that say "exits 1"',
    ]);
  });

  it('reads a line that sends its output to a file, and no other line a shell must read', () => {
    const bash = (line: string): string => ['```bash', line, '```'].join('\n');
    expect(commandsOf(bash('secretless-ai scan --format sarif > out.sarif   # comment'))).toEqual([
      { line: 2, command: 'secretless-ai scan --format sarif > out.sarif', argv: ['scan', '--format', 'sarif'] },
    ]);
    for (const line of ['secretless-ai scan | tee out', 'secretless-ai scan > out && secretless-ai status', 'secretless-ai scan > "$OUT"']) {
      expect(commandsOf(bash(line))[0].argv, line).toBeUndefined();
    }
  });

  it('finds a command in a fence that is not a shell one', () => {
    expect(commandsOutsideShellFences(['```', '$ npx secretless-ai scan', '  Run `npx secretless-ai status` next.', '```'].join('\n'))).toEqual([2]);
    expect(commandsOutsideShellFences(page)).toEqual([]);
  });
});

describe.skipIf(process.platform === 'win32')('running the commands of docs/commands.md', () => {
  const text = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
  const commands = commandsOf(text);

  it('reads every fence that holds a command', () => {
    expect(commands.length).toBeGreaterThan(0);
    expect(unreadFences(text), `${PAGE} lines that open or close a fence the walk does not read`).toEqual([]);
    expect(commandsOutsideShellFences(text), `${PAGE} lines that hold a command in a fence not marked bash`).toEqual([]);
  });

  it('each command exits with the code the page states, or is listed as not run', async () => {
    expect(problemsOf(text, await runEach(commands, NOT_RUN), PAGE_EXITS, NOT_RUN)).toEqual([]);
  }, budget(commands.length));
});
