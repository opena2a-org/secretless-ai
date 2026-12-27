import { afterAll, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks } from './docs-pages.test-support';
import { argvOfCommand, pageCommands, unreadFences, walk } from './readme-walk.test-support';
import type { PageCommand, Run, WalkDirs } from './readme-walk.test-support';
import { withoutComment } from './shell-words.test-support';

/**
 * docs/how-it-works.md is where the README's "Common tasks" list sends a
 * reader who switches storage backend, and its "Storage backends" section was
 * walked against the built tool once, by hand. Nothing ran the page's commands
 * after that walk: readme-walk.test.ts holds README.md alone.
 *
 * This test reads docs/how-it-works.md as it is on the branch and takes every
 * line of a fenced block that invokes the tool (`npx secretless-ai ...` or
 * `secretless-ai ...`), without a `$` prompt and without its `#` comment. Each
 * command is run against the built CLI, the bin package.json names started
 * with node, in a fresh empty project of its own. HOME and the configuration
 * directory are a second temporary directory made for that one run,
 * SECRETLESS_OS_KEYCHAIN and telemetry are off, standard input is not a
 * terminal, and each command has a timeout. The reading of a page and the
 * start of the CLI are those of readme-walk.test-support.ts.
 *
 * Nothing is sent over the network: no line is given to a shell and nothing
 * but the CLI is started, its environment is built from nothing, so it holds
 * no address and no credential of any service, and its PATH is one directory
 * that holds node alone, so no `op`, `vault`, `gcloud` or `curl` is found. A
 * command that would call a service all the same is in NOT_RUN.
 *
 * A command passes when it exits 0, unless the page states another exit next
 * to it; then it passes when it exits with exactly that code. The page states
 * an exit next to a command in one of two places:
 *   - the command's own `#` comment, as `exits N`;
 *   - the paragraph directly under the command's fence, as the command in a
 *     code span followed by `exits N`.
 *
 * It fails when:
 *   1. a command exits with another code than 0 or the one the page states;
 *   2. a command is neither run nor in NOT_RUN;
 *   3. NOT_RUN names a command the page no longer holds, or gives no reason;
 *   4. the page states two different exits for one command.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/how-it-works.md';
const COMMAND_TIMEOUT_MS = 30_000;

/** A command the test does not start, and why in one sentence. */
interface NotRun { command: string; reason: string }

/**
 * The commands of the page that cannot be run on this machine. An entry is the
 * command as the page writes it, without its comment. The reasons that count:
 * it needs an outside service or an account, a program the machine may lack,
 * a terminal for hidden input, or a process that does not end.
 *
 * The four lines that name `1password` are not here. Each is run as far as
 * the tool's refusal, which the page states with its exit.
 */
const NOT_RUN: NotRun[] = [
  {
    command: `npx secretless-ai vault exec github -- sh -c 'printf "Authorization: Bearer %s\\n" "$GITHUB" | curl -s -H @- https://api.github.com/user'`,
    reason: 'It sends a request to api.github.com with the token of a GitHub account, an outside service and an account, and starts sh and curl to do it.',
  },
  {
    command: `npx secretless-ai run --only GITHUB_TOKEN -- sh -c 'printf "Authorization: Bearer %s\\n" "$GITHUB_TOKEN" | curl -s -H @- https://api.github.com/user'`,
    reason: 'It sends a request to api.github.com with the token of a GitHub account, an outside service and an account, and starts sh and curl to do it.',
  },
  {
    command: 'npx secretless-ai broker start',
    reason: 'It starts the broker in the foreground, a process that does not end until it is stopped.',
  },
];

/**
 * What stands in for a placeholder of a command, by the placeholder as the
 * page writes it. `NAME` and `<name>` are how the page writes a secret's name.
 * No fenced command of the page holds one today. The value is a name, never a
 * stored value.
 */
const PLACEHOLDERS: Record<string, string> = {
  NAME: 'DOCS_EXAMPLE_NAME',
  '<name>': 'DOCS_EXAMPLE_NAME',
};

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

/** A command of the page with the exits the page states next to it: none, one, or more when the page contradicts itself. */
interface Stated extends PageCommand { stated: number[] }

/** `text` with every fence opened as a shell fence, line for line, so the page reader takes the commands of a fence of any language. */
function asShellFences(text: string): string {
  let open = false;
  return text.split('\n').map((line) => {
    if (!/^```/.test(line)) return line;
    open = !open;
    return open ? '```bash' : line;
  }).join('\n');
}

const escaped = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** `command` with each placeholder of `placeholders` that stands as a word of its own replaced. */
function filled(command: string, placeholders: Record<string, string>): string {
  let text = command;
  for (const [placeholder, value] of Object.entries(placeholders)) {
    text = text.replace(new RegExp(`(?<![\\w<])${escaped(placeholder)}(?![\\w>])`, 'g'), () => value);
  }
  return text;
}

const spaced = (text: string): string => text.trim().replace(/\s+/g, ' ');

/** The paragraph directly under the fence that closes on the 0-based line `close`, as one line. */
function paragraphUnder(lines: string[], close: number): string {
  let at = close + 1;
  while (at < lines.length && lines[at].trim() === '') at++;
  const paragraph: string[] = [];
  for (; at < lines.length && lines[at].trim() !== '' && !/^```/.test(lines[at]); at++) paragraph.push(lines[at]);
  return paragraph.join(' ');
}

/**
 * Every command of `text`, in the page's order, with what the CLI receives
 * once its placeholders are filled and the exits the page states next to it.
 */
function statedCommands(text: string, placeholders: Record<string, string> = PLACEHOLDERS): Stated[] {
  const { lines, blocks } = fencedBlocks(text);
  return pageCommands(asShellFences(text)).map((read) => {
    const whole = filled(read.command, placeholders);
    const argv = whole === read.command ? read.argv : argvOfCommand(whole);
    const command: PageCommand = argv
      ? { line: read.line, command: read.command, argv }
      : { line: read.line, command: read.command, refused: read.refused ?? 'it is not the tool and its arguments alone once its placeholders are filled' };

    const stated = new Set<number>();
    const written = lines[read.line - 1];
    const comment = written.slice(withoutComment(written).length);
    for (const [, code] of comment.matchAll(/\bexits (\d+)\b/g)) stated.add(Number(code));
    const block = blocks.find(b => read.line - 1 > b.start && read.line - 1 <= b.start + b.body.length);
    if (block) {
      for (const [, span, code] of paragraphUnder(lines, block.start + block.body.length + 1).matchAll(/`([^`]+)`\s+exits\s+(\d+)\b/g)) {
        if (spaced(span) === spaced(read.command)) stated.add(Number(code));
      }
    }
    return { ...command, stated: [...stated] };
  });
}

// ---------------------------------------------------------------------------
// Running the commands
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `slhow-${name}-`));
  made.push(dir);
  return dir;
}

/** A fresh empty project, a second directory for HOME, and one for the run's own files. */
function freshDirs(): WalkDirs {
  return { project: tempDir('project'), home: tempDir('home'), scratch: tempDir('scratch') };
}

/**
 * Run each command that can be started and that `notRun` does not name, each
 * in a fresh project and a fresh HOME of its own, by the line of the page.
 */
async function runsOf(commands: Stated[], notRun: NotRun[], cliPath: string): Promise<Map<number, Run>> {
  const named = new Set(notRun.map(e => e.command));
  const runs = new Map<number, Run>();
  for (const command of commands) {
    if (!command.argv || named.has(command.command)) continue;
    const run = (await walk([command], { 'not run': [], 'exits non-zero': [] }, cliPath, freshDirs(), COMMAND_TIMEOUT_MS)).get(command.line);
    if (run) runs.set(command.line, run);
  }
  return runs;
}

// ---------------------------------------------------------------------------
// Judging the runs
// ---------------------------------------------------------------------------

/** Everything wrong between the commands of a page, their runs and the table; empty when the page states what the tool does. */
function problemsOf(file: string, commands: Stated[], runs: Map<number, Run>, notRun: NotRun[]): string[] {
  const problems: string[] = [];
  const named = new Set(notRun.map(e => e.command));

  for (const { line, command, refused, stated } of commands) {
    if (named.has(command)) continue;
    if (stated.length > 1) {
      problems.push(`${file}:${line}: the page states more than one exit next to \`${command}\`: ${stated.join(' and ')}`);
      continue;
    }
    const run = runs.get(line);
    if (!run) {
      problems.push(
        `${file}:${line}: \`${command}\` was not run${refused ? ` (${refused})` : ''} and is not in NOT_RUN:`
        + ' name it there with its reason, or name its placeholder in PLACEHOLDERS',
      );
      continue;
    }
    const expected = stated[0] ?? 0;
    if (run.status === expected) continue;
    const ended = run.status === null ? 'ran past the timeout or was ended by a signal' : `exited ${run.status}`;
    problems.push(
      stated.length === 0
        ? `${file}:${line}: \`${command}\` ${ended} in a fresh project, and the page does not state that exit next to it. It printed:\n${run.output}`
        : `${file}:${line}: the page states that \`${command}\` exits ${expected}, and in a fresh project it ${ended}. It printed:\n${run.output}`,
    );
  }

  const onPage = new Set(commands.map(c => c.command));
  for (const { command, reason } of notRun) {
    if (!onPage.has(command)) problems.push(`NOT_RUN names \`${command}\`, and it is no longer a command of ${file}`);
    if (!/^\S[^\n]*\.$/.test(reason)) problems.push(`NOT_RUN names \`${command}\` without a reason in one sentence`);
  }
  return problems;
}

/** Read the commands of `text`, run them and return what was found wrong. */
async function judged(text: string, notRun: NotRun[], placeholders: Record<string, string> = PLACEHOLDERS): Promise<string[]> {
  const commands = statedCommands(text, placeholders);
  return problemsOf(PAGE, commands, await runsOf(commands, notRun, builtCli()), notRun);
}

/** A page whose one bash fence holds `lines`, with `under` as the paragraph directly under it. */
const pageOf = (lines: string[], under = 'What follows the fence.'): string => ['# Page', '', '```bash', ...lines, '```', '', under, ''].join('\n');

/** A budget for a test that runs `count` commands, each to its timeout at worst. */
const budget = (count: number): number => (count + 1) * COMMAND_TIMEOUT_MS;

describe('reading the commands of a page and the exits it states', () => {
  it('takes each line of a fence that starts with the tool, without its prompt or its comment, whatever the language of the fence', () => {
    const page = [
      '# Page',                                        // 1
      '',
      '```bash',
      'npx secretless-ai backend   # where secrets go', // 4
      'npm install @nanomind/guard  # optional',
      '# secretless-ai scan',
      '```',
      '',
      '```console',
      '$ secretless-ai secret list',                    // 10
      '```',
      '',
      '`npx secretless-ai status` in a sentence is not a fenced command.',
    ].join('\n');
    expect(statedCommands(page)).toEqual([
      { line: 4, command: 'npx secretless-ai backend', argv: ['backend'], stated: [] },
      { line: 10, command: 'secretless-ai secret list', argv: ['secret', 'list'], stated: [] },
    ]);
  });

  it('reads an exit from the comment of the command and from the paragraph directly under its fence, and from nowhere else', () => {
    const page = [
      '`npx secretless-ai backend` exits 9 is above the fence.',
      '',
      '```bash',
      'npx secretless-ai setup --check       # exits 1 with no manifest in the folder', // 4
      'npx secretless-ai backend set   vault  # switch backend',                        // 5
      'npx secretless-ai backend',                                                      // 6
      '```',
      '',
      'With neither variable set, `npx secretless-ai backend set vault` exits 1,',
      'and `backend set` exits 7 names no command of the fence.',
      '',
      '`npx secretless-ai backend` exits 3 is a paragraph further down.',
    ].join('\n');
    expect(statedCommands(page).map(c => [c.line, c.stated])).toEqual([[4, [1]], [5, [1]], [6, []]]);
  });

  it('keeps both exits when the comment and the paragraph disagree, and reports them', () => {
    const page = pageOf(['npx secretless-ai setup --check  # exits 1'], '`npx secretless-ai setup --check` exits 2 here.');
    const commands = statedCommands(page);
    expect(commands[0].stated).toEqual([1, 2]);
    expect(problemsOf(PAGE, commands, new Map([[4, { status: 1, output: '' }]]), [])).toEqual([
      `${PAGE}:4: the page states more than one exit next to \`npx secretless-ai setup --check\`: 1 and 2`,
    ]);
  });

  it('fills a placeholder from the table before the line is split into words', () => {
    const page = pageOf(['npx secretless-ai secret show NAME', 'npx secretless-ai secret show <name>', 'npx secretless-ai secret show <other>']);
    const [word, angled, unknown] = statedCommands(page, { NAME: 'FILLED_NAME', '<name>': 'FILLED_NAME' });
    expect(word).toMatchObject({ command: 'npx secretless-ai secret show NAME', argv: ['secret', 'show', 'FILLED_NAME'] });
    expect(angled).toMatchObject({ command: 'npx secretless-ai secret show <name>', argv: ['secret', 'show', 'FILLED_NAME'] });
    // A placeholder the table does not hold leaves a line only a shell could read, which is run by nothing.
    expect(unknown.argv).toBeUndefined();
    expect(unknown.refused).toBeTruthy();
    // A longer name that holds the placeholder is left as it is.
    expect(statedCommands(pageOf(['npx secretless-ai secret show MY_NAME']), { NAME: 'FILLED_NAME' })[0].argv).toEqual(['secret', 'show', 'MY_NAME']);
  });
});

describe('judging the runs against the page and the table', () => {
  const page = pageOf(
    ['npx secretless-ai backend', 'npx secretless-ai setup --check  # exits 1 with no manifest', 'npx secretless-ai broker start'],
  );
  const commands = statedCommands(page);
  const table: NotRun[] = [{ command: 'npx secretless-ai broker start', reason: 'It does not end.' }];
  const runs = (backend: number | null, check: number | null): Map<number, Run> => new Map([
    [4, { status: backend, output: 'backend said' }],
    [5, { status: check, output: 'check said' }],
  ]);

  it('passes when each command exits 0 or the code the page states, and the rest are in the table', () => {
    expect(problemsOf(PAGE, commands, runs(0, 1), table)).toEqual([]);
  });

  it('fails when a command exits non-zero and the page does not say so', () => {
    expect(problemsOf(PAGE, commands, runs(2, 1), table)).toEqual([
      `${PAGE}:4: \`npx secretless-ai backend\` exited 2 in a fresh project, and the page does not state that exit next to it. It printed:\nbackend said`,
    ]);
    expect(problemsOf(PAGE, commands, runs(null, 1), table)[0]).toContain('`npx secretless-ai backend` ran past the timeout or was ended by a signal');
  });

  it('fails when a command exits with another code than the one the page states, 0 included', () => {
    expect(problemsOf(PAGE, commands, runs(0, 2), table)).toEqual([
      `${PAGE}:5: the page states that \`npx secretless-ai setup --check\` exits 1, and in a fresh project it exited 2. It printed:\ncheck said`,
    ]);
    expect(problemsOf(PAGE, commands, runs(0, 0), table)).toEqual([
      `${PAGE}:5: the page states that \`npx secretless-ai setup --check\` exits 1, and in a fresh project it exited 0. It printed:\ncheck said`,
    ]);
  });

  it('fails when a command is neither run nor in the table', () => {
    expect(problemsOf(PAGE, commands, runs(0, 1), [])).toEqual([
      `${PAGE}:6: \`npx secretless-ai broker start\` was not run and is not in NOT_RUN: name it there with its reason, or name its placeholder in PLACEHOLDERS`,
    ]);
    const piped = statedCommands(pageOf(['secretless-ai scan --json | jq .summary']));
    expect(problemsOf(PAGE, piped, new Map(), [])[0]).toContain('was not run (a shell reads "|" as an operator) and is not in NOT_RUN');
  });

  it('fails when the table names a command the page no longer has, or gives no reason in a sentence', () => {
    const stale: NotRun[] = [...table, { command: 'npx secretless-ai watch start', reason: 'It does not end.' }];
    expect(problemsOf(PAGE, commands, runs(0, 1), stale)).toEqual([
      `NOT_RUN names \`npx secretless-ai watch start\`, and it is no longer a command of ${PAGE}`,
    ]);
    for (const reason of ['', ' ', 'no full stop', 'Two\nlines.']) {
      expect(problemsOf(PAGE, commands, runs(0, 1), [{ command: 'npx secretless-ai broker start', reason }]), JSON.stringify(reason)).toEqual([
        'NOT_RUN names `npx secretless-ai broker start` without a reason in one sentence',
      ]);
    }
  });
});

describe.skipIf(process.platform === 'win32')('running the commands of docs/how-it-works.md, each in a fresh project', () => {
  const text = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
  const commands = statedCommands(text);

  it('finds commands to run, in fences it can read', () => {
    // Guards the run below against passing because nothing was read, or because the table took everything.
    expect(unreadFences(text), `${PAGE} lines that open or close a fence the test does not read`).toEqual([]);
    const named = new Set(NOT_RUN.map(e => e.command));
    expect(commands.filter(c => c.argv && !named.has(c.command)).length).toBeGreaterThan(0);
  });

  it('every command exits 0 or the code the page states next to it, and NOT_RUN names the rest and nothing else', async () => {
    expect(await judged(text, NOT_RUN)).toEqual([]);
  }, budget(commands.length));

  it('starts a command in an empty project, with a HOME of its own, telemetry and the OS keychain off, and no other program on PATH', async () => {
    // A stand-in for the CLI that records where it was started and with what, in a file: the run's output shows HOME under another name.
    const records = tempDir('stand-in');
    const standIn = path.join(records, 'cli.js');
    fs.writeFileSync(standIn, [
      "const fs = require('fs');",
      "const path = require('path');",
      "fs.writeFileSync(path.join(__dirname, process.argv.slice(2).join('-') + '.json'), JSON.stringify({",
      '  argv: process.argv.slice(2), cwd: fs.realpathSync(process.cwd()), files: fs.readdirSync(process.cwd()),',
      "  env: process.env, onPath: (process.env.PATH || '').split(':').flatMap(dir => fs.readdirSync(dir)), stdinIsTerminal: Boolean(process.stdin.isTTY),",
      '}));',
    ].join('\n'));
    const twice = statedCommands(pageOf(['npx secretless-ai backend set local', 'npx secretless-ai backend']));
    const runs = await runsOf(twice, [], standIn);
    expect([4, 5].map(line => runs.get(line)?.status)).toEqual([0, 0]);
    const seen = ['backend-set-local', 'backend'].map(name => JSON.parse(fs.readFileSync(path.join(records, `${name}.json`), 'utf-8')) as {
      argv: string[]; cwd: string; files: string[]; env: Record<string, string>; onPath: string[]; stdinIsTerminal: boolean;
    });
    expect(seen.map(s => s.argv)).toEqual([['backend', 'set', 'local'], ['backend']]);
    for (const { cwd, files, env, onPath, stdinIsTerminal } of seen) {
      expect(files).toEqual([]);
      expect(made.map(dir => fs.realpathSync(dir))).toContain(cwd);
      expect(made).toContain(env.HOME);
      expect(env.HOME).not.toBe(os.homedir());
      expect(env.XDG_CONFIG_HOME).toBe(path.join(env.HOME, '.config'));
      expect(env.OPENA2A_TELEMETRY).toBe('off');
      expect(env.SECRETLESS_OS_KEYCHAIN).toBe('off');
      expect(onPath).toEqual(['node']);
      expect(stdinIsTerminal).toBe(false);
      // Nothing of this machine's environment reaches the command: no address, proxy or credential of a service.
      expect(Object.keys(env).filter(name => !name.startsWith('__')).sort()).toEqual(
        ['HOME', 'NO_COLOR', 'OPENA2A_TELEMETRY', 'PATH', 'SECRETLESS_OS_KEYCHAIN', 'TMPDIR', 'XDG_CONFIG_HOME'],
      );
    }
    // The second command did not get the first one's project or HOME.
    expect(seen[1].cwd).not.toBe(seen[0].cwd);
    expect(seen[1].env.HOME).not.toBe(seen[0].env.HOME);
  }, budget(2));

  describe('the test can fail', () => {
    const madeUp = (under?: string): string => pageOf(['secretless-ai no-such-command   # a command the tool refuses'], under);

    it('reports a made-up page whose command exits non-zero without the page saying so', async () => {
      const problems = await judged(madeUp(), []);
      expect(problems).toHaveLength(1);
      expect(problems[0]).toContain(
        `${PAGE}:4: \`secretless-ai no-such-command\` exited 2 in a fresh project, and the page does not state that exit next to it.`,
      );
      expect(problems[0]).toContain('Unknown command: no-such-command');
    }, budget(1));

    it('passes the same page once it states that exit, and reports it again when it states another', async () => {
      expect(await judged(madeUp('The tool has no such command: `secretless-ai no-such-command` exits 2.'), [])).toEqual([]);
      const [problem, ...rest] = await judged(madeUp('`secretless-ai no-such-command` exits 1.'), []);
      expect(rest).toEqual([]);
      expect(problem).toContain(`${PAGE}:4: the page states that \`secretless-ai no-such-command\` exits 1, and in a fresh project it exited 2.`);
    }, budget(2));
  });
});
