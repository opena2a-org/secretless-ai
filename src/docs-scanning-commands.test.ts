import { afterAll, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks, normalize } from './docs-pages.test-support';
import { argvOf, pageCommands, start, unreadFences, walkEnv, walkProblems } from './readme-walk.test-support';
import type { PageCommand, Run, Table, WalkDirs } from './readme-walk.test-support';
import { MAX_LINE_SIZE } from './transcript';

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
 *
 * The exit of a command says little by itself, so the page also says what the
 * exit of `clean --dry-run` means, and DRY_RUN_CASES holds that to the tool:
 * each case lays transcripts out, runs the page's own command on them, and
 * names the words of the page that state the exit and the output it met. A
 * case where the tool is the one that is wrong is listed in KNOWN_DEFECTS.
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

/**
 * The commands of the page the tool is wrong about, each with one line on what
 * happens. The page is left to say what a reader meets, the tool is not mended
 * here, and the case of DRY_RUN_CASES an entry names fails once the tool is.
 */
const KNOWN_DEFECTS: { command: string; defect: string; case: string }[] = [
  {
    command: 'npx secretless-ai clean --dry-run --path ./transcripts',
    defect: 'A .jsonl line that is not valid JSON is skipped without a `Not read:` line, and the run prints `Transcripts are clean` at exit 0.',
    case: 'a line that is not valid JSON',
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

/** One line of a `.jsonl` transcript: a user message that says `text`, with `more` beside it. */
const transcriptLine = (text: string, more: Record<string, unknown> = {}): string => (
  `${JSON.stringify({ type: 'user', message: { role: 'user', content: text }, ...more })}\n`
);

/** The files of the planted project, by path: what `scan` reads and what `clean --path ./transcripts` reads. */
function plantedFiles(): Record<string, string> {
  const value = plantedValue();
  return {
    '.env': `ANTHROPIC_API_KEY=${value}\n`,
    'transcripts/session.jsonl': transcriptLine(`the key is ${value}`),
  };
}

/** Write `files`, given by path under `root`, with the directories they need. */
function write(root: string, files: Record<string, string>): void {
  for (const [file, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), content);
  }
}

/** A fresh project of `scene`, a second directory for HOME, and one for the run's own files. */
function freshDirs(scene: Scene): WalkDirs {
  const dirs = { project: tempDir('project'), home: tempDir('home'), scratch: tempDir('scratch') };
  if (scene === 'planted') write(dirs.project, plantedFiles());
  return dirs;
}

// ---------------------------------------------------------------------------
// What the exit of `clean --dry-run` says
// ---------------------------------------------------------------------------

/** The line cap as the page writes it. */
const LINE_CAP = MAX_LINE_SIZE.toLocaleString('en-US');

/**
 * One state of ./transcripts a dry run can meet, with the exit and the output
 * the tool gives for it and the words of the page that say so.
 */
interface DryRunCase {
  name: string;
  /** Lay the case out. `value` is the planted credential. */
  lay: (dirs: WalkDirs, value: string) => void;
  exit: number;
  prints: RegExp[];
  omits?: RegExp[];
  /** Words of docs/scanning.md, in the paragraphs under the command, that state the case. */
  page: string[];
  /** A case the user this test runs as cannot lay out. */
  skip?: boolean;
}

const FOUND_ONE = /Found:\s+1 credential\(s\) in 1 file\(s\)/;
const withKey = (value: string): string => transcriptLine(`the key is ${value}`);

/** The page's lead to the three cases of a credential that was not compared with the stored secrets. */
const NOT_CHECKED_CASES = 'It can also be 1 when a credential was found and the stored secrets could not be read to compare it with, which a `Not checked:` line says in each of these three cases:';

/** Under HOME: a file where the local backend keeps its store, of bytes no key of it decrypts. */
const UNDECRYPTABLE_STORE = { '.secretless-ai/store/secrets.enc': 'not a store '.repeat(8) };

const DRY_RUN_CASES: DryRunCase[] = [
  {
    name: 'a credential on a line that is read',
    lay: (dirs, value) => write(dirs.project, { 'transcripts/session.jsonl': withKey(value) }),
    exit: 0,
    prints: [/session\.jsonl\n\s+Line 1:/, FOUND_ONE],
    omits: [/Not read:/, /Not checked:/],
    page: ['Finding a credential does not set the exit', 'counts it on the `Found:` line'],
  },
  {
    name: 'no credential',
    lay: dirs => write(dirs.project, { 'transcripts/session.jsonl': transcriptLine('nothing here') }),
    exit: 0,
    prints: [/No credentials found\. Transcripts are clean\./],
    omits: [/Found:/, /Not read:/],
    page: ['Finding a credential does not set the exit'],
  },
  {
    name: 'a credential on a line over the length cap',
    lay: (dirs, value) => write(dirs.project, {
      'transcripts/session.jsonl': transcriptLine(`the key is ${value} ${'x'.repeat(MAX_LINE_SIZE)}`),
    }),
    exit: 0,
    prints: [
      new RegExp(`Not read: 1 line longer than ${MAX_LINE_SIZE} characters in 1 file`),
      /session\.jsonl {2}line 1\n/,
      /No credentials found in the lines that were read\./,
    ],
    omits: [/Found:/, /Transcripts are clean/],
    page: [
      'Exit 0 does not say that every line was read',
      `a line longer than ${LINE_CAP} characters is not scanned, and is listed under \`Not read:\` with its file and line number without changing the exit`,
    ],
  },
  {
    name: 'a credential on a line over the length cap beside one on a line that is read',
    lay: (dirs, value) => write(dirs.project, {
      'transcripts/long.jsonl': transcriptLine(`the key is ${value} ${'x'.repeat(MAX_LINE_SIZE)}`),
      'transcripts/session.jsonl': withKey(value),
    }),
    exit: 0,
    prints: [FOUND_ONE, new RegExp(`Not read: 1 line longer than ${MAX_LINE_SIZE} characters in 1 file`), /long\.jsonl {2}line 1\n/],
    page: ['so the `Found:` count is of the lines that were read'],
  },
  {
    name: 'a line that is not valid JSON',
    // The closing brace is left off, as on a line a stopped session did not finish.
    lay: (dirs, value) => write(dirs.project, { 'transcripts/session.jsonl': withKey(value).replace(/\}\n$/, '\n') }),
    exit: 0,
    prints: [/No credentials found\. Transcripts are clean\./],
    omits: [/Found:/, /Not read:/],
    page: ['a line of a `.jsonl` file that is not valid JSON is not scanned and is not listed'],
  },
  {
    name: 'a credential in a metadata field',
    lay: (dirs, value) => write(dirs.project, { 'transcripts/session.jsonl': transcriptLine('nothing here', { signature: value }) }),
    exit: 0,
    prints: [/No credentials found\. Transcripts are clean\./],
    omits: [/Found:/, /Not read:/],
    page: ['the value of a metadata field such as `uuid`, `signature` or `hash` is not scanned and is not listed'],
  },
  {
    name: 'a transcript under a tool-results directory',
    lay: (dirs, value) => write(dirs.project, {
      'transcripts/session.jsonl': transcriptLine('nothing here'),
      'transcripts/tool-results/output.jsonl': withKey(value),
    }),
    exit: 0,
    prints: [/Scanned: 1 files/, /No credentials found\. Transcripts are clean\./],
    omits: [/Found:/, /Not read:/],
    page: ['a directory named `tool-results` is not entered and is not listed'],
  },
  {
    name: 'a credential beside a transcript file that cannot be opened',
    lay: (dirs, value) => {
      write(dirs.project, { 'transcripts/session.jsonl': withKey(value), 'transcripts/locked.jsonl': withKey(value) });
      fs.chmodSync(path.join(dirs.project, 'transcripts/locked.jsonl'), 0o000);
    },
    exit: 1,
    prints: [FOUND_ONE, /Not read: 1 path, so not known to be clean:\n.*locked\.jsonl {2}not read \(EACCES\)/],
    page: ['It is 1 when a transcript file or directory could not be opened or a symbolic link was not followed, each listed under `Not read:`'],
    // Root opens a file of mode 000.
    skip: process.getuid?.() === 0,
  },
  {
    name: 'no credential beside a directory that cannot be opened',
    lay: (dirs) => {
      write(dirs.project, { 'transcripts/session.jsonl': transcriptLine('nothing here'), 'transcripts/locked/session.jsonl': transcriptLine('nothing here') });
      fs.chmodSync(path.join(dirs.project, 'transcripts/locked'), 0o000);
    },
    exit: 1,
    prints: [/No credentials found in the files that were read\./, /Not read: 1 path, so not known to be clean:\n.*locked {2}not read \(EACCES\)/],
    omits: [/Transcripts are clean/],
    page: ['It is 1 when a transcript file or directory could not be opened or a symbolic link was not followed, each listed under `Not read:`'],
    skip: process.getuid?.() === 0,
  },
  {
    name: 'a credential beside a symbolic link',
    lay: (dirs, value) => {
      write(dirs.project, { 'transcripts/session.jsonl': withKey(value), 'elsewhere/session.jsonl': withKey(value) });
      fs.symlinkSync(path.join(dirs.project, 'elsewhere'), path.join(dirs.project, 'transcripts/more'));
    },
    exit: 1,
    prints: [FOUND_ONE, /Not read: 1 path, so not known to be clean:\n.*more {2}not followed \(symbolic link\)/],
    page: ['It is 1 when a transcript file or directory could not be opened or a symbolic link was not followed, each listed under `Not read:`'],
  },
  {
    name: 'a credential that cannot be compared with the stored secrets',
    lay: (dirs, value) => {
      write(dirs.project, { 'transcripts/session.jsonl': withKey(value) });
      // A backend this version does not implement, as a newer version might have written.
      write(dirs.home, { '.secretless-ai/config.json': JSON.stringify({ backend: 'quantum-vault' }) });
    },
    exit: 1,
    prints: [FOUND_ONE, /Not checked: whether a redacted value is one of your stored secrets\./, /\n\s+Fix:\s+secretless-ai backend set local\n/],
    omits: [/Not compared:/],
    page: [
      NOT_CHECKED_CASES,
      '- `~/.secretless-ai/config.json` names a backend this version does not implement: exit 1, and a `Fix:` line under `Not checked:` gives `secretless-ai backend set local`.',
    ],
  },
  {
    name: 'a credential beside a local store that cannot be decrypted, with no profile defined',
    lay: (dirs, value) => {
      write(dirs.project, { 'transcripts/session.jsonl': withKey(value) });
      write(dirs.home, { '.secretless-ai/config.json': JSON.stringify({ backend: 'local' }), ...UNDECRYPTABLE_STORE });
    },
    // The read failed and the exit does not say so: only the two lines do.
    exit: 0,
    prints: [
      FOUND_ONE,
      /Not checked: whether a redacted value is one of your stored secrets\.\n\s+Reason:\s+The local secret store could not be decrypted\./,
    ],
    omits: [/Not compared:/, /\bFix:/],
    page: [
      NOT_CHECKED_CASES,
      '- That file defines no profile, and the store could not be read for another reason, such as a local store that cannot be decrypted: exit 0.',
      'Only the `Not checked:` line and the `Reason:` line under it tell a script that the comparison was not made.',
    ],
  },
  {
    name: 'a credential beside a local store that cannot be decrypted, with a profile defined',
    lay: (dirs, value) => {
      write(dirs.project, { 'transcripts/session.jsonl': withKey(value) });
      write(dirs.home, {
        '.secretless-ai/config.json': JSON.stringify({ backend: 'local', profiles: { work: { backend: 'local' } } }),
        ...UNDECRYPTABLE_STORE,
      });
    },
    exit: 1,
    prints: [
      FOUND_ONE,
      /Not checked: whether a redacted value is one of the secrets these stores hold\./,
      /Not compared: the configured store \(The local secret store could not be decrypted\.\); profile work \(/,
    ],
    page: [
      NOT_CHECKED_CASES,
      "- That file defines a profile, and the configured store or a profile's store could not be read: exit 1, and a `Not compared:` line on standard error names each such store.",
    ],
  },
  {
    name: 'a credential beside a profile that names a backend this version does not implement',
    lay: (dirs, value) => {
      write(dirs.project, { 'transcripts/session.jsonl': withKey(value) });
      write(dirs.home, { '.secretless-ai/config.json': JSON.stringify({ backend: 'local', profiles: { work: { backend: 'quantum-vault' } } }) });
    },
    exit: 1,
    prints: [FOUND_ONE, /Not checked: whether a redacted value is one of the secrets these stores hold\./, /Not compared: profile work \(/],
    omits: [/Not compared: the configured store/],
    page: ["the configured store or a profile's store could not be read: exit 1"],
  },
  {
    name: 'no credential beside a local store that cannot be decrypted',
    lay: (dirs) => {
      write(dirs.project, { 'transcripts/session.jsonl': transcriptLine('nothing here') });
      write(dirs.home, { '.secretless-ai/config.json': JSON.stringify({ backend: 'local' }), ...UNDECRYPTABLE_STORE });
    },
    exit: 0,
    prints: [/No credentials found\. Transcripts are clean\./],
    omits: [/Not checked:/, /Not compared:/],
    page: ['The stored secrets are read only when a credential was found, so a dry run that finds none prints no `Not checked:` line, whatever state the store is in.'],
  },
  {
    name: 'a directory that holds no transcript',
    lay: dirs => write(dirs.project, { 'transcripts/notes.txt': 'nothing here\n' }),
    exit: 0,
    prints: [/Scanned: 0 files — nothing to report\./],
    omits: [/clean\./],
    page: ['A directory holding no transcript prints `Scanned: 0 files — nothing to report.` rather than calling it clean'],
  },
  {
    name: 'a path that is not there',
    lay: () => undefined,
    exit: 1,
    prints: [/Error: .*transcripts was not found\. Nothing was read\./],
    page: ['a path that is not there prints `Error: <path> was not found. Nothing was read.`', 'each at exit 1'],
  },
  {
    name: 'a path that is a file',
    lay: dirs => write(dirs.project, { transcripts: 'nothing here\n' }),
    exit: 1,
    prints: [/Error: .*transcripts is not a transcript \(\.jsonl or \.md\)\. Nothing was read\./],
    page: ['prints `Error: <path> is not a transcript (.jsonl or .md). Nothing was read.`', 'each at exit 1'],
  },
];

/** The paragraphs of `text` from the page's `clean --dry-run` command to its next fence. */
function dryRunProse(text: string): string {
  const { lines } = fencedBlocks(text);
  const at = lines.findIndex(line => /secretless-ai clean --dry-run/.test(line));
  const next = lines.findIndex((line, i) => i > at + 1 && /^```/.test(line));
  return at === -1 ? '' : lines.slice(at + 2, next === -1 ? undefined : next).join('\n');
}

/** Directories a case made unreadable, opened again so they can be removed. */
function reopen(root: string): void {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    fs.chmodSync(path.join(root, entry.name), 0o700);
    reopen(path.join(root, entry.name));
  }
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

  describe('what the page says the exit of `clean --dry-run` means', () => {
    const dryRuns = commands.filter(c => c.argv?.[0] === 'clean' && c.argv.includes('--dry-run'));
    const prose = dryRunProse(page);

    /** Run each dry run of the page on `dryRunCase`, laid out afresh. */
    async function outcomes(dryRunCase: DryRunCase): Promise<{ where: string; status: number | null; output: string }[]> {
      const value = plantedValue();
      const ran = [];
      for (const { line, command, argv } of dryRuns) {
        const dirs = { project: tempDir('project'), home: tempDir('home'), scratch: tempDir('scratch') };
        dryRunCase.lay(dirs, value);
        try {
          const run = await start(builtCli(), argv ?? [], dirs.project, walkEnv(dirs), path.join(dirs.scratch, 'output'), COMMAND_TIMEOUT_MS);
          // No dry run prints the value, read or not.
          expect(run.output, command).not.toContain(value);
          ran.push({ where: `${PAGE}:${line}: \`${command}\` on ${dryRunCase.name} printed:\n${run.output}`, ...run });
        } finally {
          reopen(dirs.project);
        }
      }
      return ran;
    }

    it('the page holds a dry run of `clean`, and prose under it', () => {
      // Guards the cases below against passing because nothing was run or read.
      expect(dryRuns.length).toBeGreaterThan(0);
      expect(prose).toContain('--path');
    });

    it('does not say the exit tells that the transcripts were read', () => {
      // Exit 0 is given over lines, fields and directories the run did not read.
      expect(prose).not.toMatch(/the exit says the transcripts were read/);
      expect(prose).not.toMatch(/exits 0, as a dry run that finds none does:/);
    });

    it('lists the three cases of stored secrets left unread, each with its exit and each run by a case below', () => {
      // With no profile defined, a store that cannot be decrypted leaves the exit at 0.
      expect(prose).not.toMatch(/It is 1 when[^.]*stored secrets could not be read/);
      const listed = prose.split('\n').filter(line => line.startsWith('- '));
      expect(listed.map(line => /: exit (\d)\b/.exec(line)?.[1])).toEqual(['1', '1', '0']);
      const held = DRY_RUN_CASES.filter(c => !c.skip).flatMap(c => c.page);
      for (const line of listed) expect(held.some(words => words.startsWith('- ') && line.startsWith(words)), line).toBe(true);
    });

    it.each(DRY_RUN_CASES.filter(c => !c.skip))('$name: the exit and the output are the ones the page gives', async (dryRunCase) => {
      for (const { where, status, output } of await outcomes(dryRunCase)) {
        expect(status, where).toBe(dryRunCase.exit);
        for (const printed of dryRunCase.prints) expect(output, where).toMatch(printed);
        for (const omitted of dryRunCase.omits ?? []) expect(output, where).not.toMatch(omitted);
      }
      for (const words of dryRunCase.page) expect(prose, `${PAGE} states the case "${dryRunCase.name}"`).toContain(words);
    }, budget(dryRuns.length));

    it('a known defect names a command of the page and a case that still shows it, in one line', () => {
      for (const { command, defect, case: name } of KNOWN_DEFECTS) {
        expect(commands.map(c => c.command), `KNOWN_DEFECTS lists \`${command}\`, and it is no longer a command of ${PAGE}`).toContain(command);
        expect(defect.trim(), command).not.toBe('');
        expect(defect, command).not.toContain('\n');
        expect(DRY_RUN_CASES.map(c => c.name), `KNOWN_DEFECTS names the case "${name}"`).toContain(name);
      }
    });
  });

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
