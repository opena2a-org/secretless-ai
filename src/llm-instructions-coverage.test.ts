import { afterAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { builtCli, pageCommands, spanCommands, walkEnv } from './readme-walk.test-support';

/**
 * llm-instructions.md at the root is what a coding assistant reads to learn
 * which commands it runs for a user. A command the file does not name is one
 * the assistant does not know of, or runs without knowing whether it may.
 *
 * This test takes every top-level command of the built CLI and fails for each
 * one the file does not write as `secretless-ai <command>`, in a fence or in a
 * code span. The commands are read from the build on every run, from two
 * places: the command table the CLI parses with (`VERBS` of the built
 * argv.js), and the entries of the top-level help it prints. A command in
 * either one has to be in the file, so none is listed here.
 *
 * EXEMPT is the only way past it, and holds nothing but aliases and the help
 * and version entries. An entry that names something the CLI no longer has
 * fails the test, as does one without a one-line reason.
 *
 * Only `--help` is started, with the environment of readme-walk.test-support.ts:
 * a temporary HOME, the OS keychain and telemetry off.
 *
 * Asserted elsewhere, and not repeated here:
 *   - that each command the file names is one the CLI has: src/llm-instructions-commands.test.ts;
 *   - that each exits as the file says in a fresh project: src/llm-instructions-walk.test.ts.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const GUIDE = 'llm-instructions.md';
const HELP_TIMEOUT_MS = 30_000;

interface Exemption { name: string; reason: string }

/** Aliases and the help and version entries, and nothing else: a command goes in the file, not here. */
const EXEMPT: Exemption[] = [
  { name: '--help', reason: 'The help entry: it prints the list of commands and does nothing for a user.' },
  { name: '-h', reason: 'An alias of --help.' },
  { name: '--version', reason: 'The version entry: it prints the version and does nothing for a user.' },
  { name: '-v', reason: 'An alias of --version.' },
  { name: '-V', reason: 'An alias of --version.' },
];

/**
 * The entries of a top-level help text: the word after the tool's name on each
 * line that begins with the tool, and the flags of its `Options:` block, which
 * are what the CLI answers in place of a command.
 */
function helpEntries(help: string): string[] {
  const found = new Set<string>();
  let inOptions = false;
  for (const line of help.split('\n')) {
    const command = line.match(/^\s*(?:npx\s+)?secretless-ai\s+([a-z][a-z-]*)(?=\s|$)/);
    if (command) found.add(command[1]);
    if (/^\s*Options:\s*$/.test(line)) { inOptions = true; continue; }
    if (line.trim() === '') inOptions = false;
    if (!inOptions) continue;
    // `-v, -V, --version    Show version`: the entry is what stands before the description.
    for (const flag of line.trim().split(/\s{2,}/)[0].split(/,\s*/)) if (flag.startsWith('-')) found.add(flag);
  }
  return [...found];
}

/** The commands `text` writes after the tool's name, in its bash fences and in the code spans of its prose. */
function commandsNamed(text: string): Set<string> {
  return new Set([...pageCommands(text), ...spanCommands(text)]
    .map(({ command }) => command.match(/(?:^|\s)secretless-ai(?:@\S+)?\s+(\S+)/)?.[1])
    .filter((word): word is string => word !== undefined));
}

/** One line for each command of the CLI the file does not name, and for each exemption that does not hold. */
function problemsOf(text: string, commands: string[], exempt: Exemption[] = EXEMPT): string[] {
  const named = commandsNamed(text);
  return [
    ...commands
      .filter(command => !named.has(command) && !exempt.some(e => e.name === command))
      .map(command => `${GUIDE} does not name \`secretless-ai ${command}\``),
    ...exempt
      .filter(({ name }) => !commands.includes(name))
      .map(({ name }) => `EXEMPT names \`${name}\`, which the built CLI no longer has`),
    ...exempt
      .filter(({ reason }) => reason.trim() === '' || reason.includes('\n'))
      .map(({ name }) => `EXEMPT names \`${name}\` without a one-line reason`),
  ];
}

const made: string[] = [];
afterAll(() => { for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true }); });

/** What the built CLI prints for `--help`. */
function builtHelp(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'llm-instructions-coverage-'));
  made.push(root);
  const dirs = { project: path.join(root, 'project'), home: path.join(root, 'home'), scratch: path.join(root, 'scratch') };
  for (const dir of Object.values(dirs)) fs.mkdirSync(dir);
  const run = spawnSync(process.execPath, [builtCli(), '--help'], {
    cwd: dirs.project, env: walkEnv(dirs), encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: HELP_TIMEOUT_MS,
  });
  if (run.error) throw run.error;
  if (run.status !== 0) throw new Error(`\`secretless-ai --help\` exited ${run.status}: ${run.stderr}`);
  return run.stdout;
}

/** The commands of the table the built CLI parses its command line with. */
function builtTable(): string[] {
  const { VERBS } = require(path.join(path.dirname(builtCli()), 'argv.js')) as { VERBS: Record<string, unknown> };
  return Object.keys(VERBS);
}

describe('llm-instructions.md names every command the built CLI has', () => {
  const guide = fs.readFileSync(path.join(REPO_ROOT, GUIDE), 'utf-8');
  const table = builtTable();
  const help = helpEntries(builtHelp());
  const commands = [...new Set([...table, ...help])].sort();

  it('reads the commands from the table and from the help', () => {
    // Guards against passing because nothing was read.
    for (const read of [table, help]) expect(read).toEqual(expect.arrayContaining(['init', 'scan', 'secret', 'run']));
    expect(help).toEqual(expect.arrayContaining(['--help', '--version']));
  });

  it('each command is written in the file as `secretless-ai <command>`, or is in EXEMPT', () => {
    expect(
      problemsOf(guide, commands),
      `Add a line to ${GUIDE} that says what the command does, in the words of its --help, and whether an ` +
        'assistant may run it on its own or leaves it to the user. EXEMPT is for aliases and the help and version entries.',
    ).toEqual([]);
  });

  it('fails for each command that is taken out of the file', () => {
    for (const command of table) {
      const without = guide.replace(new RegExp(`(secretless-ai) ${command}(?![\\w-])`, 'g'), '$1 <command>');
      expect(problemsOf(without, commands), command).toEqual([`${GUIDE} does not name \`secretless-ai ${command}\``]);
    }
  });
});

describe('what the check reads', () => {
  it('takes the commands and the Options flags of a help text, each once', () => {
    expect(helpEntries([
      '  Usage:',
      '    npx secretless-ai scan      Scan files (see `npx secretless-ai not-an-entry`)',
      '    npx secretless-ai scan --history   Scan shell history',
      '    secretless-ai clean-history',
      '  Clean options:',
      '    --dry-run     Not an entry',
      '',
      '  Options:',
      '    -v, --version    Show version, not --this',
      '',
      '    --after-the-block',
    ].join('\n'))).toEqual(['scan', 'clean-history', '-v', '--version']);
  });

  it('takes a command as named only in code and after the tool', () => {
    const page = [
      'Run `npx secretless-ai scan --json` or `secretless-ai status`, not `verify`; secretless-ai doctor is a sentence.',
      '```bash',
      'npx secretless-ai run --only NAME -- <command>   # not secretless-ai env',
      'npm install -g secretless-ai',
      '```',
    ].join('\n');
    expect([...commandsNamed(page)].sort()).toEqual(['run', 'scan', 'status']);
  });

  it('does not take a longer command for a shorter one', () => {
    expect(problemsOf('`secretless-ai scan-history`', ['scan', 'scan-history'], [])).toEqual([
      `${GUIDE} does not name \`secretless-ai scan\``,
    ]);
  });

  it('fails on an exemption the CLI no longer has, and on one without a one-line reason', () => {
    const page = '`secretless-ai scan`';
    expect(problemsOf(page, ['scan', '-h'], [{ name: '-h', reason: 'An alias.' }])).toEqual([]);
    expect(problemsOf(page, ['scan'], [{ name: 'gone', reason: 'An alias.' }])).toEqual([
      'EXEMPT names `gone`, which the built CLI no longer has',
    ]);
    for (const reason of [' ', 'two\nlines']) {
      expect(problemsOf(page, ['scan', '-h'], [{ name: '-h', reason }])).toEqual(['EXEMPT names `-h` without a one-line reason']);
    }
  });
});
