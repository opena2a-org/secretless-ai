import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { argvOfCommand, builtCli, pageCommands, spanCommands, walk } from './readme-walk.test-support';
import type { PageCommand, Run, WalkDirs } from './readme-walk.test-support';
import { withoutComment } from './shell-words.test-support';

/**
 * llm-instructions.md at the root gives a coding assistant the commands it runs
 * for a user. An assistant follows it literally: when a command ends non-zero
 * in a fresh project and the file does not say so, it reports the tool as
 * broken or runs the command again.
 *
 * This test reads the file and runs every `secretless-ai` command it writes,
 * in a fence or in a code span of its prose, against the built CLI. All run in
 * the file's order in one new project under a new HOME, as an assistant that
 * follows the file would run them. The CLI is started by `walk` of
 * readme-walk.test-support.ts: the environment is built from nothing, the OS
 * keychain and telemetry are off, and PATH holds node alone. There is no
 * terminal, as there is none in an assistant's shell, so `secret set NAME` is
 * run and the exit it gives there is one the file has to state.
 *
 * No exit is listed here. The file states one beside the command, in the
 * comment of its line, as "exits 1 when ..."; for a command in a sentence, in
 * the words after it. The test fails when:
 *   1. a command exits non-zero and the words beside it do not state that exit
 *      and when it happens;
 *   2. a command in a fence states an exit it gave, and no list item of the
 *      file that begins with the command says what to do then;
 *   3. a command cannot be run as written and NOT_RUN does not list it;
 *   4. NOT_RUN names a command the file no longer has, or gives no reason.
 *
 * Asserted elsewhere, and not repeated here:
 *   - that each command and flag is one the CLI has: src/llm-instructions-commands.test.ts;
 *   - the paths and npm scripts the file names: src/llm-instructions-drift.test.ts.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const GUIDE = 'llm-instructions.md';
const COMMAND_TIMEOUT_MS = 30_000;

interface NotRun { command: string; reason: string }

/** The commands a test cannot run, as the file writes them without their comment. */
const NOT_RUN: NotRun[] = [
  {
    command: 'npx secretless-ai secret set NAME --from-clipboard',
    reason: 'It reads and then clears the clipboard, and what was last copied on this machine may be a credential.',
  },
];

/** What stands in for a `<placeholder>` the file leaves to the reader. */
const PLACEHOLDERS: Record<string, string> = { '<command>': 'node --version' };

// ---------------------------------------------------------------------------
// Reading the file
// ---------------------------------------------------------------------------

/** A command of the file, with the words the file puts beside it. */
interface GuideCommand extends PageCommand { beside: string; inFence: boolean }

/** `text` with every fence, indented, of tildes or of any language, in the form `pageCommands` reads. Lines keep their numbers. */
function everyFenceAsBash(text: string): string {
  let inFence = false;
  return text.split('\n').map((line) => {
    if (!/^\s*(?:```|~~~)/.test(line)) return line;
    inFence = !inFence;
    return inFence ? '```bash' : '```';
  }).join('\n');
}

/** Every command of the file that invokes the tool, in the file's order. */
function commandsOf(text: string): GuideCommand[] {
  const page = everyFenceAsBash(text);
  const lines = page.split('\n');
  const spans = spanCommands(page);
  const found = [
    ...pageCommands(page).map(c => ({
      ...c, inFence: true, beside: lines[c.line - 1].slice(withoutComment(lines[c.line - 1]).length),
    })),
    // The words after a span, up to the next command of the same line.
    ...spans.map((c, i) => {
      const at = (command: string, from = 0): number => lines[c.line - 1].indexOf(command, from);
      const earlier = spans.slice(0, i).filter(o => o.line === c.line);
      const start = [...earlier, c].reduce((from, o) => at(o.command, from) + o.command.length, 0);
      const next = spans[i + 1]?.line === c.line ? at(spans[i + 1].command, start) : undefined;
      return { ...c, inFence: false, beside: lines[c.line - 1].slice(start, next) };
    }),
  ];
  return found
    // `secretless-ai <command>` stands for any command and names none.
    .filter(c => !/secretless-ai(?:@\S+)?\s+<[^<>]+>$/.test(c.command))
    .sort((a, b) => a.line - b.line)
    .map(({ argv: _argv, refused, ...c }) => {
      const filled = Object.entries(PLACEHOLDERS).reduce((s, [name, value]) => s.split(name).join(value), c.command);
      const argv = argvOfCommand(filled);
      return argv ? { ...c, argv } : { ...c, refused };
    });
}

/** The exits the words beside a command state with their meaning: "exits 1 when NAME is not stored". */
function statedExits(beside: string): number[] {
  return [...beside.matchAll(/\bexits (\d+) (?:when|while|until|unless|if)\s+\w/g)].map(m => Number(m[1]));
}

/** True when a list item of the file begins with the command, named without the tool, and goes on to say something. */
function saysWhatToDo(text: string, command: string): boolean {
  const name = command.replace(/^(?:npx\s+)?secretless-ai(?:@\S+)?\s+/, '');
  return text.split('\n').some(line => line.startsWith(`- \`${name}\`: `) && /\w/.test(line.slice(name.length + 6)));
}

// ---------------------------------------------------------------------------
// Holding the runs to the file
// ---------------------------------------------------------------------------

/** Everything the runs and the file disagree on. `runs` holds one entry for each command of the file, undefined for one not run. */
function problemsOf(text: string, runs: (Run | undefined)[], notRun: NotRun[] = NOT_RUN): string[] {
  const commands = commandsOf(text);
  const problems = commands.flatMap(({ line, command, refused, beside, inFence }, i) => {
    if (notRun.some(e => e.command === command)) return [];
    const at = `${GUIDE}:${line}: \`${command}\``;
    const run = runs[i];
    if (!run) return [`${at} was not run${refused ? ` (${refused})` : ''} and is not in NOT_RUN`];
    if (run.status === 0) return [];
    if (run.status === null) return [`${at} ran past the timeout or was ended by a signal. It printed:\n${run.output}`];
    if (!statedExits(beside).includes(run.status)) {
      return [`${at} exited ${run.status}, and the file does not state beside it "exits ${run.status} when ...". It printed:\n${run.output}`];
    }
    if (inFence && !saysWhatToDo(text, command)) {
      return [`${at} exited ${run.status}, and no list item of the file that begins with the command says what to do then`];
    }
    return [];
  });
  for (const { command, reason } of notRun) {
    if (!commands.some(c => c.command === command)) problems.push(`NOT_RUN names \`${command}\`, and it is no longer a command of ${GUIDE}`);
    if (reason.trim() === '') problems.push(`NOT_RUN names \`${command}\` without a reason`);
  }
  return problems;
}

const made: string[] = [];
afterAll(() => { for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true }); });

/** Run the commands of `text` that are not in NOT_RUN, in order, in one new project under a new HOME. */
async function runAll(text: string): Promise<(Run | undefined)[]> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'llm-instructions-walk-'));
  made.push(root);
  const dirs: WalkDirs = { project: path.join(root, 'project'), home: path.join(root, 'home'), scratch: path.join(root, 'scratch') };
  for (const dir of Object.values(dirs)) fs.mkdirSync(dir);
  const runs: (Run | undefined)[] = [];
  // One call for each, because `walk` keeps one run for a line and a sentence can hold two commands.
  for (const command of commandsOf(text)) {
    const ran = await walk([command], { 'not run': NOT_RUN, 'exits non-zero': [] }, builtCli(), dirs, COMMAND_TIMEOUT_MS);
    runs.push(ran.get(command.line));
  }
  return runs;
}

const guide = fs.readFileSync(path.join(REPO_ROOT, GUIDE), 'utf-8');
const budget = (text: string): number => (commandsOf(text).length + 1) * COMMAND_TIMEOUT_MS;

describe('what the walk reads from the file', () => {
  it('takes the commands of every fence and of the prose, in order, with the words beside each', () => {
    const text = [
      'Run `npx secretless-ai scan` (exits 1 when it finds one), then `secretless-ai status`, never `init`.', // 1
      '  ~~~',                                                                                                 // 2
      '  $ npx secretless-ai run --only NAME -- <command>   # exits 1 when NAME is not stored',                // 3
      '  npm install -g secretless-ai',                                                                        // 4
      '  ~~~',                                                                                                 // 5
      '`secretless-ai <command>` names none.',                                                                 // 6
      '```bash',                                                                                               // 7
      'secretless-ai scan | tee out',                                                                          // 8
      '```',                                                                                                   // 9
    ].join('\n');
    expect(commandsOf(text).map(c => [c.line, c.command, c.argv, statedExits(c.beside)])).toEqual([
      [1, 'npx secretless-ai scan', ['scan'], [1]],
      [1, 'secretless-ai status', ['status'], []],
      [3, 'npx secretless-ai run --only NAME -- <command>', ['run', '--only', 'NAME', '--', 'node', '--version'], [1]],
      [8, 'secretless-ai scan | tee out', undefined, []],
    ]);
  });

  it('takes an exit as stated only with its code and when it happens', () => {
    expect(statedExits('# a note; exits 1 when no key is set, exits 3 if there is no disk')).toEqual([1, 3]);
    for (const beside of ['', '# a note', '# exits 1', '# exits 1 when', '# exits when no key is set']) {
      expect(statedExits(beside), beside).toEqual([]);
    }
  });
});

describe('holding a run to the file', () => {
  const text = '```bash\nsecretless-ai verify   # check; exits 1 when no key is set\n```\n\n- `verify`: store a key.\n';
  const ended = (status: number | null): Run[] => [{ status, output: 'said' }];

  it('passes on exit 0 and on the exit the file states', () => {
    expect(problemsOf(text, ended(0), [])).toEqual([]);
    expect(problemsOf(text, ended(1), [])).toEqual([]);
  });

  it('fails on another exit, on a timeout and on an exit with nothing said to do, naming the command and the line', () => {
    const at = `${GUIDE}:2: \`secretless-ai verify\``;
    expect(problemsOf(text, ended(2), [])).toEqual([`${at} exited 2, and the file does not state beside it "exits 2 when ...". It printed:\nsaid`]);
    expect(problemsOf(text, ended(null), [])).toEqual([`${at} ran past the timeout or was ended by a signal. It printed:\nsaid`]);
    expect(problemsOf(text.replace('store a key.', ''), ended(1), [])).toEqual([
      `${at} exited 1, and no list item of the file that begins with the command says what to do then`,
    ]);
  });

  it('fails on a command not run that is not listed, and on a listed one that is gone or has no reason', () => {
    expect(problemsOf('`secretless-ai scan | tee out`', [undefined], [])).toEqual([
      `${GUIDE}:1: \`secretless-ai scan | tee out\` was not run (a shell reads "|" as an operator) and is not in NOT_RUN`,
    ]);
    expect(problemsOf(text, [undefined], [{ command: 'secretless-ai verify', reason: 'It needs an account.' }])).toEqual([]);
    expect(problemsOf(text, ended(0), [{ command: 'secretless-ai warm', reason: ' ' }])).toEqual([
      `NOT_RUN names \`secretless-ai warm\`, and it is no longer a command of ${GUIDE}`,
      'NOT_RUN names `secretless-ai warm` without a reason',
    ]);
  });
});

describe.skipIf(process.platform === 'win32')('running the commands of llm-instructions.md in a fresh project', () => {
  let runs: (Run | undefined)[] = [];
  beforeAll(async () => { runs = await runAll(guide); }, budget(guide));

  it('each command exits 0 or with an exit the file states beside it', () => {
    // Guards against passing because nothing was read or run.
    expect(runs.filter(run => run !== undefined).length).toBeGreaterThan(0);
    expect(problemsOf(guide, runs)).toEqual([]);
  });

  it('fails for each command whose stated exit is taken out of the file', () => {
    const nonZero = commandsOf(guide).filter((_, i) => runs[i] !== undefined && runs[i]?.status !== 0);
    expect(nonZero.length).toBeGreaterThan(0);
    for (const { line, command, beside } of nonZero) {
      const lines = guide.split('\n');
      lines[line - 1] = lines[line - 1].replace(beside, beside.replace(/\bexits \d+ /g, ''));
      const problems = problemsOf(lines.join('\n'), runs);
      expect(problems, command).toHaveLength(1);
      expect(problems[0]).toContain(`${GUIDE}:${line}: \`${command}\` exited `);
    }
  });

  it('fails on a command the tool refuses', async () => {
    const text = '```bash\nnpx secretless-ai no-such-command\n```\n';
    expect(problemsOf(text, await runAll(text), [])[0]).toContain(`${GUIDE}:2: \`npx secretless-ai no-such-command\` exited 2`);
  }, 2 * COMMAND_TIMEOUT_MS);
});
