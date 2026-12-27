import { afterAll, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks, normalize } from './docs-pages.test-support';
import { argvOf, pageCommands, start, unreadFences, walkEnv, walkProblems } from './readme-walk.test-support';
import type { PageCommand, Run, Table, WalkDirs } from './readme-walk.test-support';

/**
 * docs/scanning.md is where the README sends a reader for what `scan` covers
 * and what its exits mean, and nothing ran the commands the page shows:
 * readme-walk.test.ts holds README.md alone.
 *
 * This test reads docs/scanning.md as it is on the branch and takes every line
 * of a shell fence that invokes the tool (`npx secretless-ai ...` or
 * `secretless-ai ...`), without its `#` comment. Each command is run against
 * the built CLI, the bin package.json names started with node, twice: in an
 * empty project and in a project that holds a planted credential. Every run
 * has a project, a HOME and a configuration directory of its own, made for it
 * and removed after, with SECRETLESS_OS_KEYCHAIN and telemetry off, standard
 * input not a terminal, and a timeout. The reading of the page and the start
 * of the CLI are those of readme-walk.test-support.ts.
 *
 * No line is given to a shell, and nothing but the CLI is started. Two shell
 * forms the page uses are carried out by the test itself:
 *   - `COMMAND > FILE`: standard output is written to FILE in the project;
 *   - `COMMAND | jq '.a.b'`: standard output is read as JSON and the path taken.
 * The exit held is the tool's own, which is stricter than the shell's for a
 * pipe: a shell gives jq's.
 *
 * A command passes when it exits 0. It fails when:
 *   1. a command exits non-zero, or is not run, and the tables do not list it;
 *   2. a table lists a command the page no longer holds;
 *   3. an entry of EXITS exits 0, or with another code than the one it gives.
 * So the tables can only shrink as the page and the tool are mended.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/scanning.md';
const COMMAND_TIMEOUT_MS = 30_000;

/** The project a command is run in. */
type Scene = 'empty' | 'planted';
const SCENES: Scene[] = ['empty', 'planted'];

/**
 * The commands of the page that are never started: one that would open a
 * network connection, need an account or a hosted service, or keep running,
 * or that only a shell could run. An entry is the command as the page writes
 * it, without its comment. The page holds none today.
 */
const NOT_RUN: { command: string; reason: string }[] = [];

/**
 * The commands of the page that do not exit 0 in one of the two projects,
 * with the exit the page states for that case. An entry is the command as the
 * page writes it, without its comment, and its reason is one line.
 */
const EXITS: { command: string; project: Scene; exit: number; reason: string }[] = [
  {
    command: 'npx secretless-ai clean --dry-run --path ./transcripts',
    project: 'empty',
    exit: 1,
    reason: 'An empty project has no ./transcripts, and the page gives exit 1 for a --path that is not there.',
  },
  {
    command: "npx secretless-ai scan --json | jq '.summary'",
    project: 'planted',
    exit: 1,
    reason: 'The planted project holds a credential in .env, and the page gives exit 1 for a scan that finds one.',
  },
  {
    command: 'npx secretless-ai scan --format sarif > secretless.sarif',
    project: 'planted',
    exit: 1,
    reason: 'The planted project holds a credential in .env, and the page says the SARIF exit is the one --json gives.',
  },
];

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `slscan-${name}-`));
  made.push(dir);
  return dir;
}

// ---------------------------------------------------------------------------
// The two projects
// ---------------------------------------------------------------------------

/**
 * A value an Anthropic key pattern matches, joined here at run time: no file
 * of the tree holds it whole, and it is the key of no account.
 */
const plantedValue = (): string => [['sk', 'ant', 'api03'].join('-'), 'aB3dE5gH7jK9mN1pQ'.repeat(5), 'AA'].join('-');

/** The files of the planted project, by path: what `scan` reads and what `clean --path ./transcripts` reads. */
function plantedFiles(): Record<string, string> {
  const value = plantedValue();
  return {
    '.env': `ANTHROPIC_API_KEY=${value}\n`,
    'transcripts/session.jsonl': `${JSON.stringify({ type: 'user', message: { role: 'user', content: `the key is ${value}` } })}\n`,
  };
}

/** A fresh project of `scene`, a second directory for HOME, and one for the run's own files. */
function freshDirs(scene: Scene): WalkDirs {
  const dirs = { project: tempDir('project'), home: tempDir('home'), scratch: tempDir('scratch') };
  if (scene === 'planted') {
    for (const [file, content] of Object.entries(plantedFiles())) {
      fs.mkdirSync(path.dirname(path.join(dirs.project, file)), { recursive: true });
      fs.writeFileSync(path.join(dirs.project, file), content);
    }
  }
  return dirs;
}

// ---------------------------------------------------------------------------
// The shell forms the test carries out itself
// ---------------------------------------------------------------------------

/** A command of the page with what the CLI receives and where a shell would send its standard output. */
interface Runnable extends PageCommand {
  argv: string[];
  /** For `> FILE`: the file, relative to the project. */
  stdoutTo?: string;
  /** For `| jq '.a.b'`: the keys of the path. */
  jqPath?: string[];
}

const TO_FILE = /^(.+?)\s*>\s*([A-Za-z0-9_][A-Za-z0-9_.-]*)$/;
const TO_JQ = /^(.+?)\s*\|\s*jq\s+'((?:\.[A-Za-z_]\w*)+)'$/;

/**
 * The command when the test can run it: the tool and its arguments alone, or
 * that followed by `> FILE` for a file name in the project or by `| jq` with a
 * path of keys. Any other line is left as the page reader found it, with the
 * reason a shell is needed, and is run by nothing.
 */
function runnable(command: PageCommand): Runnable | undefined {
  if (command.argv) return { ...command, argv: command.argv };
  const toFile = TO_FILE.exec(command.command);
  const toJq = TO_JQ.exec(command.command);
  const head = argvOf((toFile ?? toJq)?.[1] ?? '');
  if (!('argv' in head)) return undefined;
  if (toFile) return { ...command, argv: head.argv, stdoutTo: toFile[2] };
  if (toJq) return { ...command, argv: head.argv, jqPath: toJq[2].split('.').slice(1) };
  return undefined;
}

/** The value at `keys` of `value`, as jq's `.a.b` gives it; undefined where jq would give null for a missing key. */
function atPath(value: unknown, keys: string[]): unknown {
  let at = value;
  for (const key of keys) {
    if (typeof at !== 'object' || at === null || Array.isArray(at)) return undefined;
    at = (at as Record<string, unknown>)[key];
  }
  return at;
}

// ---------------------------------------------------------------------------
// Running the commands
// ---------------------------------------------------------------------------

/** One run of one command. `stdout` is what a shell would have sent on, when the line sends it anywhere. */
interface Outcome extends Run { stdout?: string; changed: string[] }

/** Run `command` in a fresh project of `scene`. */
async function runIn(scene: Scene, command: Runnable): Promise<Outcome> {
  const dirs = freshDirs(scene);
  const stdoutFile = command.stdoutTo !== undefined
    ? path.join(dirs.project, command.stdoutTo)
    : command.jqPath ? path.join(dirs.scratch, 'stdout') : undefined;
  const { status, output } = await start(
    builtCli(), command.argv, dirs.project, walkEnv(dirs), path.join(dirs.scratch, 'output'), COMMAND_TIMEOUT_MS, stdoutFile,
  );
  const changed = scene === 'planted'
    ? Object.entries(plantedFiles()).flatMap(([file, content]) => (
      fs.existsSync(path.join(dirs.project, file)) && fs.readFileSync(path.join(dirs.project, file), 'utf-8') === content ? [] : [file]
    ))
    : [];
  return {
    status,
    output: normalize(output, dirs.home),
    stdout: stdoutFile === undefined ? undefined : fs.readFileSync(stdoutFile, 'utf-8'),
    changed,
  };
}

/** Each of `commands` the test can run and NOT_RUN does not list, run in a fresh project of `scene` of its own, by line. */
async function runsIn(scene: Scene, commands: PageCommand[]): Promise<Map<number, Outcome>> {
  const notRun = new Set(NOT_RUN.map(e => e.command));
  const runs = new Map<number, Outcome>();
  for (const command of commands) {
    const able = runnable(command);
    if (!able || notRun.has(command.command)) continue;
    runs.set(command.line, await runIn(scene, able));
  }
  return runs;
}

type Exits = typeof EXITS;

/** What `walkProblems` holds the runs of `scene` to. */
const tableOf = (scene: Scene, exits: Exits): Table => ({
  'not run': NOT_RUN,
  'exits non-zero': exits.filter(e => e.project === scene),
});

/** What is wrong with the tables themselves, whatever the page holds. */
function tableProblems(exits: Exits): string[] {
  const problems: string[] = [];
  for (const { command, project, exit, reason } of exits) {
    if (!Number.isInteger(exit) || exit === 0) problems.push(`EXITS lists \`${command}\` in the ${project} project with exit ${exit}: an entry is for an exit other than 0`);
    if (reason.includes('\n')) problems.push(`EXITS lists \`${command}\` in the ${project} project with a reason of more than one line`);
  }
  for (const { command, reason } of NOT_RUN) {
    if (reason.includes('\n')) problems.push(`NOT_RUN lists \`${command}\` with a reason of more than one line`);
  }
  return problems;
}

/** Everything wrong between the commands of `text`, their runs in `scene` and the tables; empty when the page can be followed. */
function sceneProblems(scene: Scene, commands: PageCommand[], runs: Map<number, Run>, exits: Exits): string[] {
  const problems = walkProblems(PAGE, commands, runs, tableOf(scene, exits));
  for (const { command, exit } of exits.filter(e => e.project === scene)) {
    for (const { line } of commands.filter(c => c.command === command)) {
      const status = runs.get(line)?.status;
      if (status === undefined || status === 0 || status === exit) continue;
      const ended = status === null ? 'ran past the timeout or was ended by a signal' : `exited ${status}`;
      problems.push(`${PAGE}:${line}: \`${command}\` is in the table with exit ${exit} and ${ended}. It printed:\n${runs.get(line)?.output}`);
    }
  }
  return problems.map(problem => `in the ${scene} project: ${problem}`);
}

/** Read the commands of `text`, run them in both projects and return what was found wrong. */
async function problemsOf(text: string, exits: Exits): Promise<string[]> {
  const commands = pageCommands(text);
  const problems = tableProblems(exits);
  for (const scene of SCENES) problems.push(...sceneProblems(scene, commands, await runsIn(scene, commands), exits));
  return problems;
}

/** A page whose one bash fence holds `lines`. */
const bashFence = (...lines: string[]): string => ['# Page', '', '```bash', ...lines, '```', ''].join('\n');

/** A budget for a test that runs `count` commands in both projects, each to its timeout at worst. */
const budget = (count: number): number => (SCENES.length * count + 1) * COMMAND_TIMEOUT_MS;

describe('the shell forms the test carries out itself', () => {
  const only = (line: string): PageCommand => pageCommands(bashFence(line))[0];

  it('runs a line that is the tool and its arguments as it is', () => {
    expect(runnable(only('npx secretless-ai scan --json   # comment'))).toMatchObject({ argv: ['scan', '--json'] });
    expect(runnable(only('secretless-ai scan'))?.stdoutTo).toBeUndefined();
  });

  it('reads `> FILE` and `| jq` with a path of keys', () => {
    expect(runnable(only('npx secretless-ai scan --format sarif > out.sarif'))).toMatchObject({
      argv: ['scan', '--format', 'sarif'], stdoutTo: 'out.sarif',
    });
    expect(runnable(only("npx secretless-ai scan --json | jq '.summary.total'"))).toMatchObject({
      argv: ['scan', '--json'], jqPath: ['summary', 'total'],
    });
  });

  it('runs no other line: a file outside the project, another program, a second operator', () => {
    for (const line of [
      'npx secretless-ai scan --json > ../out.json',
      'npx secretless-ai scan --json > /tmp/out.json',
      'npx secretless-ai scan --json >> out.json',
      'npx secretless-ai scan --json | tee out.json',
      "npx secretless-ai scan --json | jq -e '.summary.total == 0'",
      "npx secretless-ai scan --json | jq '.summary' > out.json",
      'cat names.txt | secretless-ai scan',
      'npx secretless-ai scan && npx secretless-ai status',
    ]) {
      expect(runnable(only(line)), line).toBeUndefined();
    }
  });

  it('a line it does not run is a problem until NOT_RUN lists it', () => {
    const commands = pageCommands(bashFence('npx secretless-ai scan --json | tee out.json'));
    expect(sceneProblems('empty', commands, new Map(), [])).toEqual([
      `in the empty project: ${PAGE}:4: \`npx secretless-ai scan --json | tee out.json\` was not run (a shell reads "|" as an operator)`
      + " and is not in the table under 'not run'",
    ]);
  });
});

describe('holding the runs to the tables', () => {
  const commands = pageCommands(bashFence('npx secretless-ai scan', 'npx secretless-ai clean --dry-run --path ./transcripts'));
  const exits: Exits = [
    { command: 'npx secretless-ai clean --dry-run --path ./transcripts', project: 'empty', exit: 1, reason: 'No ./transcripts.' },
  ];
  const runs = (scan: number | null, clean: number | null): Map<number, Run> => new Map([
    [4, { status: scan, output: 'scan said' }],
    [5, { status: clean, output: 'clean said' }],
  ]);

  it('passes when every command exits 0 or with the exit its entry gives', () => {
    expect(sceneProblems('empty', commands, runs(0, 1), exits)).toEqual([]);
    expect(sceneProblems('planted', commands, runs(0, 0), exits)).toEqual([]);
  });

  it('fails when a command exits non-zero in a project it is not listed for', () => {
    expect(sceneProblems('planted', commands, runs(0, 1), exits)).toEqual([
      `in the planted project: ${PAGE}:5: \`npx secretless-ai clean --dry-run --path ./transcripts\` exited 1 and is not in the table. It printed:\nclean said`,
    ]);
    expect(sceneProblems('empty', commands, runs(1, 1), exits)).toEqual([
      `in the empty project: ${PAGE}:4: \`npx secretless-ai scan\` exited 1 and is not in the table. It printed:\nscan said`,
    ]);
  });

  it('fails when a listed command exits with another code than its entry gives, or 0', () => {
    expect(sceneProblems('empty', commands, runs(0, 2), exits)).toEqual([
      `in the empty project: ${PAGE}:5: \`npx secretless-ai clean --dry-run --path ./transcripts\` is in the table with exit 1 and exited 2. It printed:\nclean said`,
    ]);
    expect(sceneProblems('empty', commands, runs(0, 0), exits)).toEqual([
      `in the empty project: ${PAGE}:5: \`npx secretless-ai clean --dry-run --path ./transcripts\` is in the table under 'exits non-zero' and now exits 0: take it out of the table`,
    ]);
  });

  it('fails when a table lists a command the page no longer holds', () => {
    const stale: Exits = [...exits, { command: 'npx secretless-ai scan --no-such', project: 'empty', exit: 2, reason: 'Gone.' }];
    expect(sceneProblems('empty', commands, runs(0, 1), stale)).toEqual([
      `in the empty project: the table lists \`npx secretless-ai scan --no-such\` under 'exits non-zero', and it is no longer a command of ${PAGE}`,
    ]);
  });

  it('fails when an entry gives no reason, a reason of two lines, or exit 0', () => {
    expect(sceneProblems('empty', commands, runs(0, 1), [{ ...exits[0], reason: ' ' }])).toEqual([
      "in the empty project: the table lists `npx secretless-ai clean --dry-run --path ./transcripts` under 'exits non-zero' without a reason",
    ]);
    expect(tableProblems([{ ...exits[0], reason: 'One.\nTwo.' }])).toHaveLength(1);
    expect(tableProblems([{ ...exits[0], exit: 0 }])).toHaveLength(1);
    expect(tableProblems(exits)).toEqual([]);
  });
});

describe.skipIf(process.platform === 'win32')('running the commands of docs/scanning.md in fresh projects', () => {
  const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
  const commands = pageCommands(page);

  it('finds commands to run, in fences it can read', () => {
    // Guards the runs below against passing because nothing was read.
    expect(commands.length).toBeGreaterThan(0);
    expect(unreadFences(page), `${PAGE} lines that open or close a fence the test does not read`).toEqual([]);
  });

  it('a `run:` step of a workflow the page shows is one of the commands it runs', () => {
    const steps = fencedBlocks(page).blocks
      .filter(block => block.language === 'yaml' || block.language === 'yml')
      .flatMap(block => block.body)
      .flatMap(line => /^\s*-?\s*run:\s*(.*\bsecretless-ai\b.*)$/.exec(line)?.[1].trim() ?? []);
    const ran = commands.filter(c => runnable(c) && !NOT_RUN.some(e => e.command === c.command)).map(c => c.command);
    for (const step of steps) expect(ran, `the workflow step \`${step}\` of ${PAGE}`).toContain(step);
  });

  it('every command exits 0 or with the exit EXITS gives for it, and the tables hold nothing else', async () => {
    expect(await problemsOf(page, EXITS)).toEqual([]);
  }, budget(commands.length));

  it('a command sends on what the page says it does, and prints no planted value', async () => {
    const value = plantedValue();
    for (const scene of SCENES) {
      const runs = await runsIn(scene, commands);
      for (const command of commands) {
        const run = runs.get(command.line);
        const able = runnable(command);
        if (!run || !able) continue;
        const where = `${PAGE}:${command.line}: \`${command.command}\` in the ${scene} project`;
        expect(run.output, where).not.toContain(value);
        expect(run.stdout ?? '', where).not.toContain(value);
        // `--dry-run` redacts nothing, and no command of the page writes to a file a user keeps.
        expect(run.changed, `${where} changed a planted file`).toEqual([]);
        if (able.stdoutTo !== undefined || able.jqPath) {
          // What the line sends to a file or to jq is one JSON document, with nothing else on standard output.
          const sent = JSON.parse(run.stdout ?? '') as unknown;
          if (able.jqPath) expect(atPath(sent, able.jqPath), `${where}: jq would print null`).toBeDefined();
          if (able.stdoutTo?.endsWith('.sarif')) expect(atPath(sent, ['version']), where).toBe('2.1.0');
        }
      }
    }
  }, budget(commands.length));

  it('a dry run of `clean` that finds a credential counts it and exits 0, as the page says', async () => {
    // The page's exit codes give 1 for "credentials found", which is `scan`; this sentence is where it gives the exit of `clean`.
    expect(page).toContain('A dry run that finds a credential names its file and line, counts it on the `Found:` line and exits 0');
    const dryRuns = commands.filter(c => c.argv?.[0] === 'clean' && c.argv.includes('--dry-run'));
    expect(dryRuns.length).toBeGreaterThan(0);
    const runs = await runsIn('planted', dryRuns);
    for (const { line, command } of dryRuns) {
      const run = runs.get(line);
      expect(run?.status, `${PAGE}:${line}: \`${command}\` printed:\n${run?.output}`).toBe(0);
      expect(run?.output, command).toMatch(/session\.jsonl\n\s+Line 1:/);
      expect(run?.output, command).toMatch(/Found:\s+1 credential\(s\) in 1 file\(s\)/);
    }
  }, budget(commands.length));

  it('the output the page shows under a `| jq` command is what the command gives in an empty project', async () => {
    const { lines } = fencedBlocks(page);
    const runs = await runsIn('empty', commands);
    let compared = 0;
    for (const command of commands) {
      const able = runnable(command);
      if (!able?.jqPath) continue;
      // The `#` lines under the command, to the end of the fence or the next command.
      const shown: string[] = [];
      for (let i = command.line; i < lines.length && /^#/.test(lines[i]); i++) shown.push(lines[i].replace(/^#\s?/, ''));
      if (shown.length === 0) continue;
      const sent = JSON.parse(runs.get(command.line)?.stdout ?? '') as unknown;
      expect(atPath(sent, able.jqPath), `${PAGE}:${command.line + 1}: the output shown under \`${command.command}\``)
        .toEqual(JSON.parse(shown.join('\n')));
      compared++;
    }
    // The page shows one such sample today; a page that drops it has nothing here to hold.
    expect(compared).toBe(commands.filter(c => runnable(c)?.jqPath && /^#/.test(lines[c.line] ?? '')).length);
  }, budget(commands.length));

  it('fails when a command of the page is changed to a flag the tool does not know', async () => {
    // Each command with a flag, on a page where that flag alone is misspelled.
    const lines = page.split('\n');
    const flagged = commands.filter(c => runnable(c)?.argv.some(word => /^--[a-z]/.test(word)));
    expect(flagged.length).toBeGreaterThan(0);
    for (const command of flagged) {
      const flag = runnable(command)?.argv.find(word => /^--[a-z]/.test(word)) ?? '';
      const changed = command.command.replace(flag, `${flag}x`);
      const text = lines.map((line, i) => (i === command.line - 1 ? line.replace(command.command, changed) : line)).join('\n');
      expect(text, command.command).not.toBe(page);
      const problems = await problemsOf(text, EXITS);
      for (const scene of SCENES) {
        expect(
          problems.some(p => p.startsWith(`in the ${scene} project: ${PAGE}:${command.line}: \`${changed}\` exited 2 and is not in the table.`)),
          `\`${changed}\` in the ${scene} project; the problems were:\n${problems.join('\n')}`,
        ).toBe(true);
      }
    }
  }, budget(commands.length * (commands.length + 1)));

  it('fails on a command the tool refuses', async () => {
    const problems = await problemsOf(bashFence('secretless-ai no-such-command'), []);
    expect(problems).toHaveLength(2);
    expect(problems[0]).toContain(`in the empty project: ${PAGE}:4: \`secretless-ai no-such-command\` exited 2 and is not in the table.`);
  }, budget(1));
});
