/**
 * Reading the commands a Markdown page tells a user to type, running them
 * against the built CLI in a fresh project, and holding the exits to a table,
 * for readme-walk.test.ts and docs-scanning-commands.test.ts.
 *
 * The fences are read by `fencedBlocks` of docs-pages.test-support.ts and a
 * line is split into words by `shellWords` of shell-words.test-support.ts;
 * neither is repeated here.
 */
import { spawn } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { fencedBlocks, normalize } from './docs-pages.test-support';
import { shellWords, withoutComment } from './shell-words.test-support';

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

/** A line of a bash fence that invokes the tool. */
export interface PageCommand {
  /** The 1-based line of the page. */
  line: number;
  /** The line as the page writes it, without its comment or a `$` prompt. */
  command: string;
  /** What the CLI receives after its own name, when the line can be run without a shell. */
  argv?: string[];
  /** Why it cannot, when `argv` is absent. */
  refused?: string;
}

/** The languages of a fence whose lines a reader types at a shell. */
const SHELL_FENCES = new Set(['bash', 'sh', 'shell', 'zsh']);

/** The tool's name as a word, alone or with the version npx takes after `@`. */
const TOOL = /^secretless-ai(?:@\S+)?$/;

/**
 * The tool where a shell reads a command: at the start of the line or after an
 * operator, behind variable assignments or not, alone or through npx. `npm
 * install -g secretless-ai` and `brew install opena2a-org/tap/secretless-ai`
 * name the package as an argument and are not matched.
 */
const INVOKES = /(?:^|[|&;(])\s*(?:[A-Za-z_]\w*=\S*\s+)*(?:npx\s+(?:-\S+\s+)*)?secretless-ai(?:@\S+)?(?=\s|$)/;

/** The words after the tool's name, for a line that is the tool and its arguments and nothing else. */
export function argvOf(command: string): { argv: string[] } | { refused: string } {
  const split = shellWords(command, 'end');
  if ('refused' in split) return { refused: split.refused };
  const { words } = split;
  const at = words[0] === 'npx' ? words.findIndex((w, i) => i > 0 && !w.startsWith('-')) : 0;
  if (at === -1 || !TOOL.test(words[at])) return { refused: 'the line does not begin with the tool' };
  return { argv: words.slice(at + 1) };
}

/** Every line of the page's bash fences that invokes the tool, in the page's order. */
export function pageCommands(text: string): PageCommand[] {
  const commands: PageCommand[] = [];
  for (const block of fencedBlocks(text).blocks) {
    if (!SHELL_FENCES.has(block.language)) continue;
    block.body.forEach((written, i) => {
      const command = withoutComment(written).trim().replace(/^\$\s+/, '');
      if (!INVOKES.test(command)) return;
      commands.push({ line: block.start + 2 + i, command, ...argvOf(command) });
    });
  }
  return commands;
}

/**
 * The 1-based lines of a fence `fencedBlocks` does not read, one that is
 * indented or made of tildes: a command inside it would not be walked.
 */
export function unreadFences(text: string): number[] {
  return text.split('\n').flatMap((line, i) => (/^(?:\s+(?:```|~~~)|~~~)/.test(line) ? [i + 1] : []));
}

// ---------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------

/** The commands of the page a walk cannot run, or cannot run to exit 0. Each reason is one sentence. */
export interface Table {
  /** Never started: it would open a network connection, need an account, or keep running. */
  'not run': { command: string; reason: string }[];
  /** Started, and cannot exit 0 in a walk. `exit` is the code a real run gave. */
  'exits non-zero': { command: string; exit: number; reason: string }[];
}

// ---------------------------------------------------------------------------
// Running the commands
// ---------------------------------------------------------------------------

/** How a command ended: its exit code, or null when it ran past the timeout and was ended, or a signal ended it. */
export interface Run { status: number | null; output: string }

export interface WalkDirs {
  /** The project the commands run in. */
  project: string;
  /** HOME; the configuration directory is `.config` under it. */
  home: string;
  /** Holds what the walk itself needs: the only directory on PATH and the output file. */
  scratch: string;
}

/**
 * Start the built CLI with `argv` and wait for it. Standard input is
 * /dev/null. stdout and stderr share one file, so their order is the
 * terminal's. The child leads its own process group, so it has no terminal to
 * open a prompt on, and at the timeout that group, which holds the CLI and
 * whatever it started, is ended by the pid this call got from `spawn`.
 *
 * With `stdoutFile`, standard output goes to that file instead, as a shell
 * sends it for `> file` or into a pipe, and `output` is standard error alone.
 */
export function start(
  cliPath: string, argv: string[], cwd: string, env: NodeJS.ProcessEnv, outFile: string, timeoutMs: number,
  stdoutFile?: string,
): Promise<{ status: number | null; output: string }> {
  return new Promise((resolve, reject) => {
    const fd = fs.openSync(outFile, 'w');
    const out = stdoutFile === undefined ? fd : fs.openSync(stdoutFile, 'w');
    const child = spawn(process.execPath, [cliPath, ...argv], { cwd, env, stdio: ['ignore', out, fd], detached: true });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      const pid = child.pid;
      if (pid === undefined) return;
      try { process.kill(-pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); }
    }, timeoutMs);
    const done = (): void => {
      clearTimeout(timer);
      fs.closeSync(fd);
      if (out !== fd) fs.closeSync(out);
    };
    child.once('error', (err) => { done(); reject(err); });
    child.once('exit', (status) => {
      done();
      resolve({ status: timedOut ? null : status, output: fs.readFileSync(outFile, 'utf-8') });
    });
  });
}

/**
 * The environment a walk gives each command.
 *
 * It is built from nothing, so no key variable, vault address or
 * configuration directory of this machine reaches a command. PATH is one
 * directory that holds node and nothing else: `run -- node ...` finds node as
 * a user's shell does, and `--from-clipboard` finds no clipboard tool, so what
 * was last copied on this machine, which may be a credential, is never read.
 */
export function walkEnv(dirs: WalkDirs): NodeJS.ProcessEnv {
  const bin = path.join(dirs.scratch, 'bin');
  fs.mkdirSync(bin, { recursive: true });
  if (!fs.existsSync(path.join(bin, 'node'))) fs.symlinkSync(process.execPath, path.join(bin, 'node'));
  return {
    HOME: dirs.home,
    XDG_CONFIG_HOME: path.join(dirs.home, '.config'),
    PATH: bin,
    TMPDIR: dirs.scratch,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    SECRETLESS_OS_KEYCHAIN: 'off',
  };
}

/**
 * Run each command that has an argv and is not under 'not run', in the page's
 * order, in one project, with the environment of `walkEnv`. Nothing but the
 * CLI is started: a line is never given to a shell.
 */
export async function walk(
  commands: PageCommand[], table: Table, cliPath: string, dirs: WalkDirs, timeoutMs: number,
): Promise<Map<number, Run>> {
  const env = walkEnv(dirs);
  const notRun = new Set(table['not run'].map(e => e.command));
  const runs = new Map<number, Run>();
  for (const { line, command, argv } of commands) {
    if (!argv || notRun.has(command)) continue;
    const { status, output } = await start(cliPath, argv, dirs.project, env, path.join(dirs.scratch, 'output'), timeoutMs);
    runs.set(line, { status, output: normalize(output, dirs.home) });
  }
  return runs;
}

// ---------------------------------------------------------------------------
// Comparing the page with the runs
// ---------------------------------------------------------------------------

/**
 * Everything the walk found wrong; empty when the page can be followed.
 *
 *   1. A command of the page did not exit 0, or was not run, and the table
 *      does not list it.
 *   2. The table lists a command the page no longer holds.
 *   3. An 'exits non-zero' entry exited 0.
 */
export function walkProblems(file: string, commands: PageCommand[], runs: Map<number, Run>, table: Table): string[] {
  const problems: string[] = [];
  const notRun = new Set(table['not run'].map(e => e.command));
  const nonZero = new Set(table['exits non-zero'].map(e => e.command));

  for (const { line, command, refused } of commands) {
    if (notRun.has(command)) continue;
    const run = runs.get(line);
    if (!run) {
      problems.push(
        `${file}:${line}: \`${command}\` was not run${refused ? ` (${refused})` : ''} and is not in the table under 'not run'`,
      );
    } else if (run.status === 0) {
      if (nonZero.has(command)) {
        problems.push(`${file}:${line}: \`${command}\` is in the table under 'exits non-zero' and now exits 0: take it out of the table`);
      }
    } else if (!nonZero.has(command)) {
      const ended = run.status === null ? 'ran past the timeout or was ended by a signal' : `exited ${run.status}`;
      problems.push(`${file}:${line}: \`${command}\` ${ended} and is not in the table. It printed:\n${run.output}`);
    }
  }

  const onPage = new Set(commands.map(c => c.command));
  for (const [section, entries] of Object.entries(table) as [keyof Table, { command: string; reason: string }[]][]) {
    for (const { command, reason } of entries) {
      if (!onPage.has(command)) problems.push(`the table lists \`${command}\` under '${section}', and it is no longer a command of ${file}`);
      if (reason.trim() === '') problems.push(`the table lists \`${command}\` under '${section}' without a reason`);
    }
  }
  return problems;
}
