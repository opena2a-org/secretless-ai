import { afterAll, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { pageCommands, unreadFences, walk, walkProblems } from './readme-walk.test-support';
import type { Run, Table, WalkDirs } from './readme-walk.test-support';

/**
 * A new user follows README.md from the top. A walk of the published 0.23.0
 * failed on 17 of its commands, three of them with exits 127, 2 and 254, and
 * nothing in the repository's check ran the README's commands, so a README
 * that cannot be followed reached a release.
 *
 * This test reads README.md as it is on the branch and takes every line of a
 * bash fence that invokes the tool (`npx secretless-ai ...` or
 * `secretless-ai ...`), without its `#` comment. It runs them in the README's
 * order against the built CLI, the bin package.json names started with node,
 * in one fresh project. HOME and the configuration directory are a second
 * temporary directory, SECRETLESS_OS_KEYCHAIN and telemetry are off, standard
 * input is not a terminal, and each command has a timeout. A command passes
 * when it exits 0.
 *
 * A line that does not invoke the tool (`npm install -g`, `brew install`,
 * `git`) is never executed, and no line is given to a shell.
 *
 * It fails when:
 *   1. a README command exits non-zero and TABLE does not list it;
 *   2. TABLE lists a command the README no longer holds;
 *   3. an 'exits non-zero' entry of TABLE now exits 0.
 * So TABLE can only shrink as the README and the tool are mended.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const README = 'README.md';
const COMMAND_TIMEOUT_MS = 30_000;

/**
 * The README commands a walk cannot run, or cannot run to exit 0. An entry is
 * the command as the README writes it, without its comment.
 *
 * 'not run' holds a command that would open a network connection, need an
 * account or keep running (a broker, a watcher), or that the walk cannot start
 * without a shell. The README holds none today.
 *
 * 'exits non-zero' holds a command that runs and cannot exit 0 in such a walk,
 * with the exit code a real run of the walk gave when the entry was written.
 * The walk holds an entry to a non-zero exit, not to that code.
 */
const TABLE: Table = {
  'not run': [],
  'exits non-zero': [
    {
      command: 'npx secretless-ai secret set STRIPE_SECRET_KEY --from-clipboard',
      exit: 1,
      reason: 'It needs a clipboard, and the walk keeps every clipboard tool off PATH so that nothing copied on this machine is read.',
    },
    {
      command: 'npx secretless-ai secret set STRIPE_SECRET_KEY',
      exit: 1,
      reason: 'It asks for the value at a hidden prompt, and with standard input not a terminal and nothing piped in it has no value to store.',
    },
    {
      command: 'npx secretless-ai import .env',
      exit: 1,
      reason: 'It reads a .env file, and no step of the README creates one in a fresh project.',
    },
    {
      command: 'npx secretless-ai run --only STRIPE_SECRET_KEY -- node charge.js',
      exit: 1,
      reason: 'It needs STRIPE_SECRET_KEY in the store and a charge.js to start, and in a walk neither step that stores the secret succeeds and no step creates the file.',
    },
  ],
};

/** The bin package.json names for the tool, as an absolute path. */
function builtCli(): string {
  const { bin } = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')) as { bin: Record<string, string> };
  const cli = path.resolve(REPO_ROOT, bin['secretless-ai']);
  // A walk skipped for want of a build would pass with nothing run.
  if (!fs.existsSync(cli)) throw new Error(`${bin['secretless-ai']} is not built: run \`npm run build\` first`);
  return cli;
}

const made: string[] = [];

afterAll(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function tempDir(name: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `slwalk-${name}-`));
  made.push(dir);
  return dir;
}

/** A fresh project, a second directory for HOME, and one for the walk's own files. */
function freshDirs(): WalkDirs {
  return { project: tempDir('project'), home: tempDir('home'), scratch: tempDir('scratch') };
}

/** Read the commands of `text`, run them and return what the walk found wrong. */
async function walkOf(text: string, table: Table): Promise<string[]> {
  const commands = pageCommands(text);
  const runs = await walk(commands, table, builtCli(), freshDirs(), COMMAND_TIMEOUT_MS);
  return walkProblems(README, commands, runs, table);
}

/** A page whose one bash fence holds `lines`. */
const bashFence = (...lines: string[]): string => ['# Page', '', '```bash', ...lines, '```', ''].join('\n');

/** A budget for a test that runs `count` commands, each to its timeout at worst. */
const budget = (count: number): number => (count + 1) * COMMAND_TIMEOUT_MS;

describe('reading the commands of a page', () => {
  it('takes each line of a bash fence that invokes the tool, without its comment', () => {
    const page = [
      '# Page',
      '',
      '```bash',
      'npx secretless-ai init',
      'secretless-ai secret list   # names only',
      '$ npx secretless-ai secret set NAME   --from-clipboard',
      "secretless-ai run -- node -e 'console.log(1) # not a comment'",
      'npx secretless-ai@latest status',
      '```',
    ].join('\n');
    expect(pageCommands(page)).toEqual([
      { line: 4, command: 'npx secretless-ai init', argv: ['init'] },
      { line: 5, command: 'secretless-ai secret list', argv: ['secret', 'list'] },
      { line: 6, command: 'npx secretless-ai secret set NAME   --from-clipboard', argv: ['secret', 'set', 'NAME', '--from-clipboard'] },
      {
        line: 7,
        command: "secretless-ai run -- node -e 'console.log(1) # not a comment'",
        argv: ['run', '--', 'node', '-e', 'console.log(1) # not a comment'],
      },
      { line: 8, command: 'npx secretless-ai@latest status', argv: ['status'] },
    ]);
  });

  it('takes no line that does not invoke the tool, and no line outside a bash fence', () => {
    const page = [
      '`npx secretless-ai status` prints `Protected`.',
      '',
      '```bash',
      'npm install -g secretless-ai',
      'brew install opena2a-org/tap/secretless-ai',
      'git add .secretless',
      '# secretless-ai scan',
      '```',
      '',
      '```',
      '    Verify: secretless-ai verify',
      'secretless-ai scan',
      '```',
    ].join('\n');
    expect(pageCommands(page)).toEqual([]);
  });

  it('gives no argv for a line only a shell could run, so the walk starts nothing for it', () => {
    const commands = pageCommands(bashFence(
      'cat token.txt | secretless-ai secret set NAME',
      'OPENA2A_TELEMETRY=off secretless-ai scan',
      'secretless-ai scan > findings.txt',
      'npm install -g secretless-ai && secretless-ai init',
    ));
    expect(commands.map(c => c.line)).toEqual([4, 5, 6, 7]);
    for (const command of commands) {
      expect(command.argv, command.command).toBeUndefined();
      expect(command.refused, command.command).toBeTruthy();
    }
  });
});

describe('holding the runs to the table', () => {
  const page = bashFence('npx secretless-ai init', 'npx secretless-ai import .env', 'npx secretless-ai broker start');
  const commands = pageCommands(page);
  const table: Table = {
    'not run': [{ command: 'npx secretless-ai broker start', reason: 'It keeps running.' }],
    'exits non-zero': [{ command: 'npx secretless-ai import .env', exit: 1, reason: 'The page creates no .env.' }],
  };
  const runs = (init: number | null, imported: number | null): Map<number, Run> => new Map([
    [4, { status: init, output: 'init said' }],
    [5, { status: imported, output: 'import said' }],
  ]);

  it('passes when every command exits 0 or is listed', () => {
    expect(walkProblems(README, commands, runs(0, 1), table)).toEqual([]);
  });

  it('fails when a command exits non-zero and is not listed', () => {
    expect(walkProblems(README, commands, runs(2, 1), table)).toEqual([
      'README.md:4: `npx secretless-ai init` exited 2 and is not in the table. It printed:\ninit said',
    ]);
    const [timedOut] = walkProblems(README, commands, runs(null, 1), table);
    expect(timedOut).toContain('`npx secretless-ai init` ran past the timeout or was ended by a signal and is not in the table');
  });

  it('fails when a command was not run and is not listed', () => {
    const unlisted = { ...table, 'not run': [] };
    expect(walkProblems(README, commands, runs(0, 1), unlisted)).toEqual([
      "README.md:6: `npx secretless-ai broker start` was not run and is not in the table under 'not run'",
    ]);
    const piped = pageCommands(bashFence('cat token.txt | secretless-ai secret set NAME'));
    expect(walkProblems(README, piped, new Map(), { 'not run': [], 'exits non-zero': [] })).toEqual([
      'README.md:4: `cat token.txt | secretless-ai secret set NAME` was not run (a shell reads "|" as an operator)'
      + " and is not in the table under 'not run'",
    ]);
  });

  it('fails when the table lists a command the page no longer holds', () => {
    const stale: Table = {
      'not run': [...table['not run'], { command: 'npx secretless-ai watch start', reason: 'It keeps running.' }],
      'exits non-zero': [...table['exits non-zero'], { command: 'npx secretless-ai secret show NAME', exit: 1, reason: 'Nothing is stored.' }],
    };
    expect(walkProblems(README, commands, runs(0, 1), stale)).toEqual([
      "the table lists `npx secretless-ai watch start` under 'not run', and it is no longer a command of README.md",
      "the table lists `npx secretless-ai secret show NAME` under 'exits non-zero', and it is no longer a command of README.md",
    ]);
  });

  it("fails when an 'exits non-zero' entry now exits 0", () => {
    expect(walkProblems(README, commands, runs(0, 0), table)).toEqual([
      "README.md:5: `npx secretless-ai import .env` is in the table under 'exits non-zero' and now exits 0: take it out of the table",
    ]);
  });

  it('fails when an entry gives no reason', () => {
    const silent = { ...table, 'not run': [{ command: 'npx secretless-ai broker start', reason: ' ' }] };
    expect(walkProblems(README, commands, runs(0, 1), silent)).toEqual([
      "the table lists `npx secretless-ai broker start` under 'not run' without a reason",
    ]);
  });
});

describe.skipIf(process.platform === 'win32')('walking README.md in a fresh project', () => {
  const readme = fs.readFileSync(path.join(REPO_ROOT, README), 'utf-8');
  const commands = pageCommands(readme);

  it('finds commands to walk, in fences it can read', () => {
    // Guards the walk below against passing because nothing was read.
    expect(commands.length).toBeGreaterThan(0);
    expect(unreadFences(readme), 'README.md lines that open or close a fence the walk does not read').toEqual([]);
  });

  it('every README command exits 0 or is in the table, and the table holds nothing else', async () => {
    expect(await walkOf(readme, TABLE)).toEqual([]);
  }, budget(commands.length));

  it('fails on a command the tool refuses', async () => {
    const problems = await walkOf(bashFence('secretless-ai no-such-command'), { 'not run': [], 'exits non-zero': [] });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('README.md:4: `secretless-ai no-such-command` exited 2 and is not in the table.');
  }, budget(1));
});
