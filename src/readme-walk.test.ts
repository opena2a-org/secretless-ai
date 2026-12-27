import { afterAll, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  argvOfCommand, closingCommand, firstScreenCommands, firstScreenEnd, firstScreenProblems, pageCommands, runnableAfter, unreadFences, walk,
  walkProblems,
} from './readme-walk.test-support';
import type { FirstScreenRecording, FirstScreenRun, PageCommand, Run, Table, WalkDirs } from './readme-walk.test-support';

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
 *
 * The first screen, everything above the first heading after the first
 * command, is held more tightly, because TABLE accepts a failure the page
 * owns up to and a new user still meets it. Its commands, the fenced ones and
 * the ones a sentence names in a code span, are run in an empty folder with
 * no table, and it fails when:
 *   4. one of them does not exit 0;
 *   5. the first command's last line is not `Next: <command>`, or the command
 *      that line names does not exit 0 in the same folder;
 *   6. a picture or a recording shown there has a command ending non-zero;
 *   7. the first command runs the tool through `npx` and the command its last
 *      line names does not, so a reader with no global install cannot run it.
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

/**
 * The recordings the page shows above `end`: every image of a file of this
 * repository, whatever stands around it, with the commands and the exits its
 * record holds. The record is the `.json` beside the image. An image without
 * one fails, since nothing says how the commands it shows ended.
 */
function recordingsAbove(text: string, end: number): FirstScreenRecording[] {
  return text.split('\n').slice(0, Math.max(end - 1, 0)).flatMap((line, i) =>
    [...line.matchAll(/!\[[^\]]*\]\(([^)\s]+)\)/g)].filter(([, target]) => !/^https?:/.test(target)).map(([, target]) => {
      const record = path.join(REPO_ROOT, target.replace(/\.\w+$/, '.json'));
      if (!fs.existsSync(record)) throw new Error(`${README}:${i + 1}: ${target} is on the first screen and has no record beside it`);
      const { commands, exitCodes } = JSON.parse(fs.readFileSync(record, 'utf-8')) as { commands: string[]; exitCodes: number[] };
      return { line: i + 1, commands, exitCodes };
    }));
}

/**
 * Run the first screen of `text` in an empty folder, then the command the
 * first one's last line names, and return what is wrong. `cliPath` is the
 * built CLI unless a test names a stand-in.
 */
async function firstScreenOf(text: string, cliPath = builtCli()): Promise<string[]> {
  const dirs = freshDirs();
  // The folder a new user starts in holds nothing: no assistant's directory, no package.json.
  expect(fs.readdirSync(dirs.project)).toEqual([]);
  const none: Table = { 'not run': [], 'exits non-zero': [] };
  const runOne = async (command: PageCommand): Promise<Run | undefined> =>
    (await walk([command], none, cliPath, dirs, COMMAND_TIMEOUT_MS)).get(command.line);

  const runs: FirstScreenRun[] = [];
  for (const command of firstScreenCommands(text)) runs.push({ ...command, run: await runOne(command) });

  const next = runs[0]?.run ? closingCommand(runs[0].run.output) : null;
  const nextArgv = next === null ? undefined : argvOfCommand(next);
  const nextRun = next !== null && nextArgv ? await runOne({ line: 0, command: next, argv: nextArgv }) : undefined;
  return firstScreenProblems(README, runs, nextRun, recordingsAbove(text, firstScreenEnd(text)));
}

describe('reading the first screen of a page', () => {
  const page = [
    '# Tool',                                             // 1
    '',
    '## Quick start',                                     // 3
    '',
    '```bash',
    'npx secretless-ai init',                             // 6
    '```',
    '',
    'Then `npx secretless-ai status` prints `Protected`; `init` exits 0, and `secretless-ai init` again changes nothing.', // 9
    '',
    '### Recording',                                      // 11
    '',
    '`npx secretless-ai verify` exits 1 with no key.',    // 13
    '',
    '```bash',
    'npx secretless-ai import .env',                      // 16
    '```',
  ].join('\n');

  it('ends at the first heading after the first command, not at a heading before it', () => {
    expect(firstScreenEnd(page)).toBe(11);
    expect(firstScreenEnd('# Tool\n\n```bash\nsecretless-ai init\n```\n')).toBe(7);
    expect(firstScreenEnd('# Tool\n\nNo command here.\n')).toBe(0);
    // A `#` line inside a fence is a comment, not a heading.
    expect(firstScreenEnd('```bash\nsecretless-ai init\n# then\nsecretless-ai status\n```\n\n## Next\n')).toBe(7);
  });

  it('takes the fenced commands and the ones a sentence names in a code span, each once, and nothing below the heading', () => {
    expect(firstScreenCommands(page)).toEqual([
      { line: 6, command: 'npx secretless-ai init', argv: ['init'] },
      { line: 9, command: 'npx secretless-ai status', argv: ['status'] },
      { line: 9, command: 'secretless-ai init', argv: ['init'] },
    ]);
    expect(firstScreenCommands('# Tool\n\nNo command here.\n')).toEqual([]);
  });

  it('reads the next command from the last line that is not blank, and from no other line', () => {
    expect(closingCommand('  Next steps:\n    Status: secretless-ai status\n\n  Next: secretless-ai status\n\n')).toBe('secretless-ai status');
    expect(closingCommand('  Next: secretless-ai status\n    Install it then: secretless-ai watch install\n')).toBeNull();
    expect(closingCommand('')).toBeNull();
  });
});

describe('holding the first screen to exit 0 and a closing line', () => {
  const init: PageCommand = { line: 17, command: 'npx secretless-ai init', argv: ['init'] };
  const status: PageCommand = { line: 40, command: 'npx secretless-ai status', argv: ['status'] };
  const ok = (output: string): Run => ({ status: 0, output });
  const closed = ok('  Configured: Claude Code\n\n  Next: npx secretless-ai status\n');

  it('passes when every command exits 0, the first ends on a next command and that command exits 0', () => {
    expect(firstScreenProblems(README, [{ ...init, run: closed }, { ...status, run: ok('Protected') }], ok('Protected'))).toEqual([]);
  });

  it('fails on a first-screen command that exits non-zero, with no table to list it in', () => {
    const run: Run = { status: 1, output: '  Configured: none' };
    expect(firstScreenProblems(README, [{ ...init, run }], undefined)).toEqual([
      'README.md:17: `npx secretless-ai init` is on the first screen and exited 1 in an empty folder; the only exit accepted there is 0.'
      + ' It printed:\n  Configured: none',
    ]);
    const [timedOut] = firstScreenProblems(README, [{ ...init, run: { status: null, output: '' } }], undefined);
    expect(timedOut).toContain('`npx secretless-ai init` is on the first screen and ran past the timeout or was ended by a signal');
  });

  it('fails on a first-screen command only a shell could run', () => {
    const [piped] = pageCommands(bashFence('cat token.txt | secretless-ai secret set NAME'));
    expect(firstScreenProblems(README, [piped], undefined)).toEqual([
      'README.md:4: `cat token.txt | secretless-ai secret set NAME` is on the first screen and cannot be run as written (a shell reads "|" as an operator)',
    ]);
  });

  it('fails when the first command exits 0 and its last line names no next command', () => {
    const run = ok('  Next steps:\n    Verify: secretless-ai verify\n\n    Install it then: secretless-ai watch install\n');
    expect(firstScreenProblems(README, [{ ...init, run }], undefined)).toEqual([
      'README.md:17: `npx secretless-ai init` is the first command and its last line names no next command:'
      + ' expected "Next: <command>", got "Install it then: secretless-ai watch install"',
    ]);
  });

  it('fails when the command the closing line names does not exit 0, or is not the tool', () => {
    const toVerify = ok('  Next: npx secretless-ai verify\n');
    expect(firstScreenProblems(README, [{ ...init, run: toVerify }], { status: 1, output: 'WARN No API keys found' })).toEqual([
      'README.md:17: `npx secretless-ai init` ends on "Next: npx secretless-ai verify", and that command exited 1 in the same folder.'
      + ' It printed:\nWARN No API keys found',
    ]);
    expect(firstScreenProblems(README, [{ ...init, run: ok('  Next: read the docs\n') }], undefined)).toEqual([
      'README.md:17: `npx secretless-ai init` ends on "Next: read the docs", which is not the tool and its arguments, so it was not run',
    ]);
  });

  it('fails when the first command runs through npx and the closing line names the tool without it', () => {
    // The run of the named command exits 0 here, as it does in the test of
    // README.md: the built CLI is started with the command's arguments
    // whatever the line calls the tool. A reader's shell is not so forgiving.
    const bare = ok('  Configured: Claude Code\n\n  Next: secretless-ai status\n');
    expect(firstScreenProblems(README, [{ ...init, run: bare }], ok('Protected'))).toEqual([
      'README.md:17: `npx secretless-ai init` runs the tool through npx and ends on "Next: secretless-ai status", which names it without npx:'
      + ' where the package is not installed globally that command is not found',
    ]);
    // A page that installs the tool first and runs it bare may be answered either way.
    const installed: PageCommand = { line: 17, command: 'secretless-ai init', argv: ['init'] };
    expect(firstScreenProblems(README, [{ ...installed, run: bare }], ok('Protected'))).toEqual([]);
    expect(firstScreenProblems(README, [{ ...installed, run: closed }], ok('Protected'))).toEqual([]);
  });

  it('tells a next command a reader of the first one can run from one they cannot', () => {
    expect(runnableAfter('npx secretless-ai init', 'npx secretless-ai status')).toBe(true);
    expect(runnableAfter('npx -y secretless-ai@latest init', 'npx secretless-ai status')).toBe(true);
    expect(runnableAfter('npx secretless-ai init', 'secretless-ai status')).toBe(false);
    expect(runnableAfter('npx -y secretless-ai@latest init', 'secretless-ai status')).toBe(false);
    expect(runnableAfter('secretless-ai init', 'secretless-ai status')).toBe(true);
    expect(runnableAfter('secretless-ai init', 'npx secretless-ai status')).toBe(true);
    // Not the tool: the rule that it "was not run" answers for it.
    expect(runnableAfter('npx secretless-ai init', 'read the docs')).toBe(true);
  });

  it('fails on a recording embedded there that shows a command ending non-zero', () => {
    const recording = { line: 44, commands: ['npx secretless-ai init', 'npx secretless-ai verify'], exitCodes: [0, 1] };
    expect(firstScreenProblems(README, [{ ...init, run: closed }], ok('Protected'), [recording])).toEqual([
      'README.md:44: the recording on the first screen shows `npx secretless-ai verify` ending with exit 1; the only exit accepted there is 0',
    ]);
    expect(firstScreenProblems(README, [{ ...init, run: closed }], ok('Protected'), [{ ...recording, exitCodes: [0, 0] }])).toEqual([]);
  });
});

describe.skipIf(process.platform === 'win32')('the first screen of README.md in an empty folder', () => {
  const readme = fs.readFileSync(path.join(REPO_ROOT, README), 'utf-8');
  const commands = firstScreenCommands(readme);

  it('holds the first command of the page, and ends before the page does', () => {
    // Guards the run below against passing because nothing was read.
    expect(commands[0]).toEqual({ line: pageCommands(readme)[0].line, command: 'npx secretless-ai init', argv: ['init'] });
    expect(firstScreenEnd(readme)).toBeLessThan(readme.split('\n').length);
    // Nothing the table excuses is on the first screen.
    const excused = [...TABLE['not run'], ...TABLE['exits non-zero']].map(e => e.command);
    expect(commands.map(c => c.command).filter(c => excused.includes(c))).toEqual([]);
  });

  it('shows one picture, whose record holds the first command and the one its last line names, both ending with exit 0', () => {
    expect(recordingsAbove(readme, firstScreenEnd(readme)).map(({ commands: ran, exitCodes }) => ({ ran, exitCodes }))).toEqual([
      { ran: ['npx secretless-ai init', 'npx secretless-ai status'], exitCodes: [0, 0] },
    ]);
  });

  it('fails when the page shows the recording whose second command exits 1 on its first screen', async () => {
    const page = `${bashFence('npx secretless-ai init')}\n![a recording](docs/vhs/init.gif)\n`;
    expect(await firstScreenOf(page)).toEqual([
      'README.md:7: the recording on the first screen shows `npx secretless-ai verify` ending with exit 1; the only exit accepted there is 0',
    ]);
    expect(() => recordingsAbove('![no record](docs/secretless-ai-demo.gif)', 2)).toThrow('has no record beside it');
  }, budget(2));

  it('every first-screen command exits 0, and the first ends on a next command that exits 0', async () => {
    expect(await firstScreenOf(readme)).toEqual([]);
  }, budget(commands.length + 1));

  it('fails, naming the command, when the first command exits 1 in an empty folder', async () => {
    // A stand-in for the CLI that prints a result and exits 1, as `init` would
    // if it again treated a folder with no assistant in it as a failure.
    const scratch = tempDir('standin');
    const standIn = path.join(scratch, 'cli.js');
    fs.writeFileSync(standIn, "console.log('  Configured: none'); process.exit(1);\n");
    const problems = await firstScreenOf(bashFence('npx secretless-ai init'), standIn);
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('README.md:4: `npx secretless-ai init` is on the first screen and exited 1 in an empty folder; the only exit accepted there is 0.');
  }, budget(1));

  it('fails, naming both commands, when the first command ends on a next command a reader who used npx cannot run', async () => {
    // A stand-in that exits 0 for every command and ends on the tool's bare
    // name, as `init` did: the named command runs and exits 0 here, and the
    // page's reader, who has no global install, is told "command not found".
    const scratch = tempDir('standin');
    const standIn = path.join(scratch, 'cli.js');
    fs.writeFileSync(standIn, "console.log('  Configured: Claude Code\\n\\n  Next: secretless-ai status\\n');\n");
    expect(await firstScreenOf(bashFence('npx secretless-ai init'), standIn)).toEqual([
      'README.md:4: `npx secretless-ai init` runs the tool through npx and ends on "Next: secretless-ai status", which names it without npx:'
      + ' where the package is not installed globally that command is not found',
    ]);
  }, budget(2));
});
