import { afterAll, describe, expect, it } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks, normalize } from './docs-pages.test-support';
import { argvOf, builtCli, pageCommands, start, unreadFences, walkEnv } from './readme-walk.test-support';
import type { WalkDirs } from './readme-walk.test-support';

/**
 * README.md is the page every user reads. Its first screen is held by
 * readme-walk.test.ts: each command there exits 0 in an empty folder. This
 * test holds the rest of the page, everything below the Quick start section,
 * the way docs-install-commands.test.ts holds docs/install.md: it runs each
 * command the README gives there and fails when one exits non-zero and the
 * section that shows it does not say so.
 *
 * A command is a line of a bash fence that invokes the tool
 * (`secretless-ai ...` or `npx secretless-ai ...`), without its `#` comment,
 * or a code span of the prose that does: the Telemetry section gives its
 * commands in spans. `NAME=value` before the tool goes into the command's
 * environment. `npm install -g secretless-ai` and `brew install ...` name the
 * package and are not the tool.
 *
 * Each command is started once against the built CLI, the bin package.json
 * names, with node and without a shell, in a new empty project under a new
 * HOME. The environment is built from nothing by `walkEnv` of
 * readme-walk.test-support.ts: telemetry and the OS keychain are off, and PATH
 * holds node alone, so no clipboard tool, vault CLI or git of this machine is
 * started. With the keychain off the HOME selects the local encrypted store,
 * as docs-use-cases-commands.test.ts has it. src/scan-egress.preload.cjs
 * refuses every connection that would leave this machine.
 *
 * A command the README means to be typed with something at hand is given that
 * thing, and GIVEN says what: a value at the hidden prompt, a clipboard, a
 * `.env`, a stored secret and a script. The stored secret is the one start
 * beyond a command's own: the README's line that stores it runs first in the
 * same project. A `<placeholder>` is filled from PLACEHOLDERS. A command that
 * cannot be run at all is named in NOT_RUN with the reason.
 *
 * It fails when:
 *   1. a command exits non-zero and EXITS_STATED does not name the sentence
 *      of the command's own section that states that exit;
 *   2. a command reaches for a host that is not this machine;
 *   3. a command cannot be run as written and NOT_RUN does not name it;
 *   4. NOT_RUN, GIVEN, EXITS_STATED or PLACEHOLDERS names a command or a
 *      placeholder the README no longer shows below the Quick start, so a
 *      list cannot hide a command silently;
 *   5. a line of a fence that is not a shell one invokes the tool there.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const README = 'README.md';
/** The heading of the section the first screen ends in. The commands below it are the ones held here. */
const QUICK_START = '## Quick start';
const PRELOAD = path.join(__dirname, 'scan-egress.preload.cjs');
/** When one start of the CLI is ended. A test's own timeout is one of these for each start it makes, and room to report. */
const COMMAND_TIMEOUT_MS = 60_000;
const testTimeout = (starts: number): number => starts * COMMAND_TIMEOUT_MS + 30_000;

// ---------------------------------------------------------------------------
// The lists
// ---------------------------------------------------------------------------

/** What stands in for a `<placeholder>` the README leaves to the reader. */
const PLACEHOLDERS: Record<string, string> = {
  // "Any command": the one the first screen sends a new user to, which exits 0 in an empty folder.
  '<anything>': 'status',
};

/**
 * The commands the test does not start, as the README writes them without
 * their comment, each with the reason. The README holds none today: every
 * command below its Quick start is run.
 */
const NOT_RUN: { command: string; reason: string }[] = [];

/** The commands that exit non-zero as run here, each with the sentence of its own section that says so. None today. */
const EXITS_STATED: { command: string; exit: number; stated: string }[] = [];

/** What a command is run with, beyond an empty project. `value` is a secret's value made for the one run. */
interface Given {
  /** The command as the README writes it, without its comment. */
  command: string;
  /** What it is given and why, in one sentence. */
  what: string;
  /** The value on standard input, where a terminal would show the hidden prompt. */
  stdin?: true;
  /** Stand-ins for the platform's clipboard tools on PATH, holding the value. */
  clipboard?: true;
  /** Files of the project, by name. */
  files?: (value: string) => Record<string, string>;
  /** A command of the README started first in the same project, with what GIVEN gives it. */
  after?: string;
}

const SECRET = 'STRIPE_SECRET_KEY';
const sha256 = (text: string): string => crypto.createHash('sha256').update(text).digest('hex');

const GIVEN: Given[] = [
  {
    command: `npx secretless-ai secret set ${SECRET} --from-clipboard`,
    what: 'Stand-ins for the clipboard tools on PATH that hold a made value, so nothing copied on this machine is read.',
    clipboard: true,
  },
  {
    command: `npx secretless-ai secret set ${SECRET}`,
    what: 'A made value on standard input, which is where a value comes from when no terminal can show the hidden prompt.',
    stdin: true,
  },
  {
    command: 'npx secretless-ai import .env',
    what: 'The .env file a reader who migrates one has, holding one made value.',
    files: value => ({ '.env': `${SECRET}=${value}\n` }),
  },
  {
    command: `npx secretless-ai run --only ${SECRET} -- node charge.js`,
    what: 'The secret stored by the line of the README above it, and a charge.js that exits 0 only when it finds that value in its environment.',
    after: `npx secretless-ai secret set ${SECRET}`,
    // The script holds a digest of the value, not the value.
    files: value => ({
      'charge.js': [
        "const digest = require('crypto').createHash('sha256').update(String(process.env." + SECRET + ')).digest("hex");',
        `process.exit(digest === '${sha256(value)}' ? 0 : 3);`,
        '',
      ].join('\n'),
    }),
  },
];

interface Lists {
  notRun: typeof NOT_RUN;
  given: Given[];
  exits: typeof EXITS_STATED;
  placeholders: Record<string, string>;
}

const LISTS: Lists = { notRun: NOT_RUN, given: GIVEN, exits: EXITS_STATED, placeholders: PLACEHOLDERS };

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

/** A command the page gives below its Quick start. */
interface ReadmeCommand {
  /** The 1-based line of the page. */
  line: number;
  /** The command as the page writes it, without its comment or a `$` prompt. */
  command: string;
  /** The `NAME=value` words before the tool. */
  env: Record<string, string>;
  /** What the CLI receives once the placeholders are filled; absent when the line is not the tool and its arguments alone. */
  argv?: string[];
  /** Why it has no argv. */
  refused?: string;
}

const SHELL_FENCES = new Set(['bash', 'sh', 'shell', 'zsh']);
const ASSIGNMENT = /^([A-Za-z_]\w*)=(\S*)\s+/;
/** A line or a span that is the tool with at least one argument, behind `NAME=value` words or not, through npx or not. */
const TOOL_WITH_ARGUMENT = /^(?:[A-Za-z_]\w*=\S*\s+)*(?:npx\s+(?:-\S+\s+)*)?secretless-ai(?:@\S+)?\s+\S/;

/**
 * The 1-based line of the heading that ends the Quick start section: the next
 * heading of its level or above. 0 when the page has no such section or
 * nothing below it.
 */
function quickStartEnd(text: string): number {
  const lines = text.split('\n');
  let inFence = false;
  let inSection = false;
  for (let i = 0; i < lines.length; i++) {
    if (/^```/.test(lines[i])) { inFence = !inFence; continue; }
    if (inFence) continue;
    if (inSection && /^#{1,2}\s/.test(lines[i])) return i + 1;
    if (lines[i].trim() === QUICK_START) inSection = true;
  }
  return 0;
}

/** The environment, and the words the CLI receives, of a command as the page writes it. */
function read(line: number, command: string, placeholders: Record<string, string>): ReadmeCommand {
  const env: Record<string, string> = {};
  let tool = command;
  for (let m = tool.match(ASSIGNMENT); m; m = tool.match(ASSIGNMENT)) {
    env[m[1]] = m[2];
    tool = tool.slice(m[0].length);
  }
  for (const [placeholder, value] of Object.entries(placeholders)) tool = tool.split(placeholder).join(value);
  return { line, command, env, ...argvOf(tool) };
}

/**
 * The commands below the Quick start, in the page's order: the lines of the
 * bash fences that invoke the tool, and the code spans of the prose that do.
 */
function readmeCommands(text: string, placeholders: Record<string, string> = PLACEHOLDERS): ReadmeCommand[] {
  const from = quickStartEnd(text);
  if (from === 0) return [];
  const found = pageCommands(text).map(({ line, command }) => read(line, command, placeholders));
  let inFence = false;
  text.split('\n').forEach((written, i) => {
    if (/^```/.test(written)) { inFence = !inFence; return; }
    if (inFence) return;
    for (const span of written.matchAll(/`([^`]+)`/g)) {
      const command = span[1].trim();
      if (TOOL_WITH_ARGUMENT.test(command)) found.push(read(i + 1, command, placeholders));
    }
  });
  return found.filter(c => c.line > from).sort((a, b) => a.line - b.line);
}

/** The 1-based lines below the Quick start that begin with the tool in a fence that is not a shell one, where no command is read. */
function toolLinesInOtherFences(text: string): number[] {
  const from = quickStartEnd(text);
  return fencedBlocks(text).blocks.flatMap(block => block.body.flatMap((line, i) => {
    const at = block.start + 2 + i;
    return !SHELL_FENCES.has(block.language) && at > from && TOOL_WITH_ARGUMENT.test(line.trim().replace(/^[$>]\s+/, '')) ? [at] : [];
  }));
}

/** The prose of the section that holds the 1-based `line`: from the heading above it to the next one, without the fences. */
function sectionProse(text: string, line: number): string {
  const { lines, blocks } = fencedBlocks(text);
  const prose = [...lines];
  for (const { start, body } of blocks) prose.fill('', start, start + body.length + 2);
  const headings = prose.flatMap((l, i) => (/^#{1,6}\s/.test(l) ? [i] : []));
  const from = headings.filter(i => i < line).pop() ?? 0;
  return prose.slice(from, headings.find(i => i >= line)).join('\n');
}

// ---------------------------------------------------------------------------
// Comparing the page with the lists, and with a run
// ---------------------------------------------------------------------------

const isRun = (command: ReadmeCommand, lists: Lists): command is ReadmeCommand & { argv: string[] } =>
  command.argv !== undefined && !lists.notRun.some(e => e.command === command.command);

/**
 * Everything the page and the lists disagree on before a command is started;
 * empty when every command is run or named in NOT_RUN and no list names
 * anything the page does not show.
 */
function coverageProblems(text: string, lists: Lists = LISTS): string[] {
  if (quickStartEnd(text) === 0) return [`${README} has no \`${QUICK_START}\` section with a section below it`];
  const commands = readmeCommands(text, lists.placeholders);
  const onPage = new Set(commands.map(c => c.command));
  const skipped = new Set(lists.notRun.map(e => e.command));
  const gone = (list: string, command: string): string =>
    `${list} names \`${command}\`, and ${README} no longer shows that command below its Quick start`;
  const problems: string[] = [];

  for (const { line, command, argv, refused } of commands) {
    if (!argv && !skipped.has(command)) {
      problems.push(`${README}:${line}: \`${command}\` cannot be run as written (${refused}) and is not in NOT_RUN`);
    }
  }
  for (const line of toolLinesInOtherFences(text)) {
    problems.push(`${README}:${line}: a line of a fence that is not marked bash invokes the tool, and no command is read from such a fence`);
  }
  for (const { command, reason } of lists.notRun) {
    if (!onPage.has(command)) problems.push(gone('NOT_RUN', command));
    if (reason.trim() === '' || reason.includes('\n')) problems.push(`NOT_RUN names \`${command}\` without a one-line reason`);
  }
  for (const { command, what, after } of lists.given) {
    if (!onPage.has(command)) problems.push(gone('GIVEN', command));
    if (skipped.has(command)) problems.push(`\`${command}\` is in NOT_RUN and in GIVEN`);
    if (what.trim() === '' || what.includes('\n')) problems.push(`GIVEN names \`${command}\` without one line that says what it is given`);
    if (after !== undefined && !commands.some(c => c.command === after && isRun(c, lists))) {
      problems.push(`GIVEN starts \`${after}\` before \`${command}\`, and ${README} shows no such command that is run`);
    }
  }
  for (const { command } of lists.exits) {
    if (!onPage.has(command)) problems.push(gone('EXITS_STATED', command));
    if (skipped.has(command)) problems.push(`\`${command}\` is in NOT_RUN and in EXITS_STATED`);
  }
  for (const placeholder of Object.keys(lists.placeholders)) {
    if (!commands.some(c => c.command.includes(placeholder) && isRun(c, lists))) {
      problems.push(`PLACEHOLDERS fills in ${placeholder}, and no command that is run holds it`);
    }
  }
  return problems;
}

/** How a command ended, and the hosts off this machine it reached for. Each was refused. */
interface Result { status: number | null; output: string; outside: string[] }

/** What is wrong with how `command` ended, or null when it exited 0 or its section states the exit it gave. */
function exitProblem(text: string, { line, command }: ReadmeCommand, run: Result, exits = EXITS_STATED): string | null {
  const at = `${README}:${line}: \`${command}\``;
  const entry = exits.find(e => e.command === command);
  const printed = `It printed:\n${run.output}`;
  if (run.outside.length > 0) return `${at} reached for ${run.outside.join(', ')}, which is not this machine. ${printed}`;
  if (run.status === 0) return entry ? `${at} exits 0, and EXITS_STATED lists it: take the entry out and mend the page` : null;
  if (run.status === null) return `${at} ran past its timeout or was ended by a signal. ${printed}`;
  if (!entry) return `${at} exited ${run.status}, and EXITS_STATED names no sentence of the page that says so. ${printed}`;
  if (run.status !== entry.exit) return `${at} exited ${run.status}, and the page states ${entry.exit}. ${printed}`;
  if (!new RegExp(`\\bexits ${entry.exit}\\b`).test(entry.stated)) return `${at}: its sentence in EXITS_STATED does not say "exits ${entry.exit}"`;
  if (!sectionProse(text, line).includes(entry.stated)) return `${at} exited ${run.status}, and its section does not say: ${entry.stated}`;
  return null;
}

// ---------------------------------------------------------------------------
// The runs
// ---------------------------------------------------------------------------

const made: string[] = [];

afterAll(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

/** A new empty project, a HOME that selects the local store, and a directory for the run's own files, under one temporary directory. */
function freshDirs(): WalkDirs {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'slreadme-')));
  made.push(root);
  const dirs = { project: path.join(root, 'project'), home: path.join(root, 'home'), scratch: path.join(root, 'scratch') };
  for (const dir of Object.values(dirs)) fs.mkdirSync(dir);
  // The OS keychain is off, so the home selects the encrypted file, the store
  // the README says a machine with no keychain gets.
  const store = path.join(dirs.home, '.secretless-ai');
  fs.mkdirSync(store, { mode: 0o700 });
  fs.writeFileSync(path.join(store, 'config.json'), JSON.stringify({ backend: 'local' }), { mode: 0o600 });
  return dirs;
}

/** A value for a secret, made when it is needed, so no file of the repository holds one. */
const madeValue = (): string => ['made', 'for', 'this', 'run', crypto.randomBytes(12).toString('hex')].join('-');

/**
 * Stand-ins for the clipboard tools of macOS and Linux, in the one directory
 * on PATH. A read prints `value`; a clear prints nothing. The clipboard of
 * this machine is never asked.
 */
function standInClipboard(bin: string, value: string): void {
  const reader = `#!/bin/sh\ncase " $* " in *" -i "*|*" --clear "*) exit 0 ;; esac\nprintf '%s' '${value}'\n`;
  for (const tool of ['pbpaste', 'xclip', 'xsel', 'wl-paste']) fs.writeFileSync(path.join(bin, tool), reader, { mode: 0o755 });
  for (const tool of ['pbcopy', 'wl-copy']) fs.writeFileSync(path.join(bin, tool), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
}

/**
 * Start the built CLI once for `command`, in a project and under a HOME made
 * for it, with what `given` names for it. A command `given` starts first is
 * started in the same project, and has to exit 0 there.
 */
async function runFresh(command: ReadmeCommand, text: string, given: Given[] = GIVEN): Promise<Result> {
  const cli = builtCli();
  const dirs = freshDirs();
  const value = madeValue();
  const egressLog = path.join(dirs.scratch, 'egress.jsonl');
  const base: NodeJS.ProcessEnv = {
    ...walkEnv(dirs),
    NODE_OPTIONS: `--require "${PRELOAD.replace(/["\\]/g, '\\$&')}"`,
    SCAN_EGRESS_LOG: egressLog,
  };

  const startOne = async ({ command: written, argv, env }: ReadmeCommand): Promise<Result> => {
    if (!argv) throw new Error(`\`${written}\` cannot be run as written`);
    const needs = given.find(e => e.command === written);
    if (needs?.clipboard) standInClipboard(path.join(dirs.scratch, 'bin'), value);
    for (const [name, content] of Object.entries(needs?.files?.(value) ?? {})) fs.writeFileSync(path.join(dirs.project, name), content);
    const stdinFile = needs?.stdin ? path.join(dirs.scratch, 'stdin') : undefined;
    if (stdinFile) fs.writeFileSync(stdinFile, `${value}\n`, { mode: 0o600 });
    fs.rmSync(egressLog, { force: true });
    const { status, output } = await start(
      // What the page sets is set; telemetry and the OS keychain stay off whatever it sets.
      cli, argv, dirs.project, { ...base, ...env, OPENA2A_TELEMETRY: 'off', SECRETLESS_OS_KEYCHAIN: 'off' },
      path.join(dirs.scratch, 'output'), COMMAND_TIMEOUT_MS, undefined, stdinFile,
    );
    // Without the log nothing was watching the command's connections.
    if (!fs.existsSync(egressLog)) throw new Error(`the egress preload did not load for \`${written}\``);
    const seen = fs.readFileSync(egressLog, 'utf-8').split('\n').filter(Boolean).map(entry => JSON.parse(entry) as { host?: string; refused?: boolean });
    return {
      status,
      output: normalize(output, dirs.home).split(value).join('<the made value>'),
      outside: [...new Set(seen.filter(e => e.refused).map(e => String(e.host)))],
    };
  };

  const after = given.find(e => e.command === command.command)?.after;
  if (after !== undefined) {
    const first = readmeCommands(text).find(c => c.command === after);
    if (!first) throw new Error(`\`${after}\` is not a command of ${README}`);
    const prepared = await startOne(first);
    if (prepared.status !== 0) throw new Error(`\`${after}\`, started before \`${command.command}\`, did not exit 0. It printed:\n${prepared.output}`);
  }
  return startOne(command);
}

const readme = fs.readFileSync(path.join(REPO_ROOT, README), 'utf-8');

/** The README with one more line at the top of the first bash fence below its Quick start, and that line's number. */
function withCommand(command: string): { text: string; line: number } {
  const lines = readme.split('\n');
  const fence = lines.findIndex((l, i) => i + 1 > quickStartEnd(readme) && l === '```bash');
  lines.splice(fence + 1, 0, command);
  return { text: lines.join('\n'), line: fence + 2 };
}

describe('reading the commands of README.md below its Quick start', () => {
  const page = [
    '# Tool',                                                                  // 1
    '',
    '## Quick start',                                                          // 3
    '',
    '```bash',
    'npx secretless-ai init',                                                  // 6
    '```',
    '',
    'Then `npx secretless-ai status`.',                                        // 9
    '',
    '### Recording',                                                           // 11
    '',
    '`secretless-ai verify` exits 1 with no key.',                             // 13
    '',
    '## Use',                                                                  // 15
    '',
    '```bash',
    '# a comment naming secretless-ai scan',                                   // 18
    'npx secretless-ai secret list   # names only',                            // 19
    'npm install -g secretless-ai',                                            // 20
    'cat token.txt | secretless-ai secret set NAME',                           // 21
    '```',
    '',
    '- Off for a run: `DO_NOT_TRACK=1 secretless-ai <anything>`; the tool is `secretless-ai`, and `telemetry status` shows it.', // 24
    '',
    '```',
    '  Next: secretless-ai status',                                            // 27
    '$ secretless-ai scan',                                                    // 28
    '```',
  ].join('\n');

  it('takes the fenced lines and the code spans that invoke the tool, and nothing in or above the Quick start', () => {
    expect(quickStartEnd(page)).toBe(15);
    expect(readmeCommands(page)).toEqual([
      { line: 19, command: 'npx secretless-ai secret list', env: {}, argv: ['secret', 'list'] },
      { line: 21, command: 'cat token.txt | secretless-ai secret set NAME', env: {}, refused: 'a shell reads "|" as an operator' },
      { line: 24, command: 'DO_NOT_TRACK=1 secretless-ai <anything>', env: { DO_NOT_TRACK: '1' }, argv: ['status'] },
    ]);
    // A placeholder nothing fills leaves a line only a shell could read.
    expect(readmeCommands(page, {})[2].argv).toBeUndefined();
    expect(toolLinesInOtherFences(page)).toEqual([28]);
  });

  it('reads nothing from a page without the section, or with nothing below it', () => {
    expect(quickStartEnd('# Tool\n\n```bash\nsecretless-ai init\n```\n\n## Use\n')).toBe(0);
    expect(coverageProblems('# Tool\n\n## Quick start\n\n```bash\nsecretless-ai init\n```\n')).toEqual([
      'README.md has no `## Quick start` section with a section below it',
    ]);
  });

  it('finds the commands of README.md, each run or named in NOT_RUN, and the lists name nothing else', () => {
    const commands = readmeCommands(readme);
    // Guards the runs below against passing because nothing was read.
    expect(commands.filter(c => isRun(c, LISTS)).length).toBeGreaterThan(0);
    expect(commands.every(c => c.line > quickStartEnd(readme))).toBe(true);
    expect(unreadFences(readme), 'README.md lines that open or close a fence the test does not read').toEqual([]);
    expect(coverageProblems(readme)).toEqual([]);
  });

  it('fails on a command added to the README that cannot be run as written and no list names', () => {
    for (const command of ['secretless-ai scan > findings.txt', 'npx secretless-ai secret show <name>']) {
      const { text, line } = withCommand(command);
      expect(coverageProblems(text)).toHaveLength(1);
      expect(coverageProblems(text)[0]).toContain(`README.md:${line}: \`${command}\` cannot be run as written (`);
      expect(coverageProblems(text, { ...LISTS, notRun: [{ command, reason: 'Only a shell could run it.' }] })).toEqual([]);
    }
  });

  it('fails when a list names a command the README no longer shows, so no list hides one', () => {
    const gone = 'npx secretless-ai secret set OLD_NAME';
    const no = 'README.md no longer shows that command below its Quick start';
    expect(coverageProblems(readme, { ...LISTS, notRun: [{ command: gone, reason: 'It asks at a prompt.' }] })).toEqual([
      `NOT_RUN names \`${gone}\`, and ${no}`,
    ]);
    expect(coverageProblems(readme, { ...LISTS, given: [...GIVEN, { command: gone, what: 'A value.', stdin: true }] })).toEqual([
      `GIVEN names \`${gone}\`, and ${no}`,
    ]);
    expect(coverageProblems(readme, { ...LISTS, exits: [{ command: gone, exit: 1, stated: 'It exits 1.' }] })).toEqual([
      `EXITS_STATED names \`${gone}\`, and ${no}`,
    ]);
    expect(coverageProblems(readme, { ...LISTS, placeholders: { ...PLACEHOLDERS, '<gone>': 'scan' } })).toEqual([
      'PLACEHOLDERS fills in <gone>, and no command that is run holds it',
    ]);
    // A command of the first screen is not one of the commands below it.
    expect(coverageProblems(readme, { ...LISTS, notRun: [{ command: 'npx secretless-ai init', reason: 'It is held elsewhere.' }] })).toEqual([
      `NOT_RUN names \`npx secretless-ai init\`, and ${no}`,
    ]);
  });

  it('fails on a list entry without a reason, in two lists, or started after a command that is not run', () => {
    const shown = GIVEN[0].command;
    expect(coverageProblems(readme, { ...LISTS, notRun: [{ command: shown, reason: ' ' }], given: GIVEN.slice(1) })).toEqual([
      `NOT_RUN names \`${shown}\` without a one-line reason`,
    ]);
    expect(coverageProblems(readme, { ...LISTS, notRun: [{ command: shown, reason: 'It reads the clipboard.' }] })).toEqual([
      `\`${shown}\` is in NOT_RUN and in GIVEN`,
    ]);
    const second = GIVEN[1].command;
    const afterOneNotRun: Lists = {
      ...LISTS,
      given: [{ command: shown, what: 'A stored secret.', after: second }],
      notRun: [{ command: second, reason: 'It asks at a prompt.' }],
    };
    expect(coverageProblems(readme, afterOneNotRun)).toEqual([
      `GIVEN starts \`${second}\` before \`${shown}\`, and README.md shows no such command that is run`,
    ]);
  });

  it('fails on a command put in a fence that is not marked bash', () => {
    const lines = readme.split('\n').length;
    expect(coverageProblems(`${readme}\n\`\`\`\nsecretless-ai status\n\`\`\`\n`)).toEqual([
      `README.md:${lines + 2}: a line of a fence that is not marked bash invokes the tool, and no command is read from such a fence`,
    ]);
  });
});

describe('holding an exit to what the section of the command states', () => {
  const text = '# Page\n\n## One\n\n```bash\n# a comment\nsecretless-ai verify\n```\n\nHere `verify` exits 1.\n\n## Two\n\nHere `scan` exits 1.\n';
  const command: ReadmeCommand = { line: 7, command: 'secretless-ai verify', env: {}, argv: ['verify'] };
  const ended = (status: number | null, outside: string[] = []): Result => ({ status, output: 'said', outside });
  const entry = { command: command.command, exit: 1, stated: 'Here `verify` exits 1' };

  it('passes on exit 0 with no entry, and on an exit the section of the command states', () => {
    expect(exitProblem(text, command, ended(0), [])).toBeNull();
    expect(exitProblem(text, command, ended(1), [entry])).toBeNull();
  });

  it('fails on an exit the page does not state, and on an entry the run does not bear out', () => {
    expect(exitProblem(text, command, ended(1), [])).toBe(
      'README.md:7: `secretless-ai verify` exited 1, and EXITS_STATED names no sentence of the page that says so. It printed:\nsaid',
    );
    expect(exitProblem(text, command, ended(2), [entry])).toContain('exited 2, and the page states 1');
    expect(exitProblem(text, command, ended(null), [entry])).toContain('ran past its timeout');
    expect(exitProblem(text, command, ended(0), [entry])).toContain('exits 0, and EXITS_STATED lists it');
    // A sentence of another section, one the page does not hold, and one that names no exit.
    expect(exitProblem(text, command, ended(1), [{ ...entry, stated: 'Here `scan` exits 1' }])).toContain('its section does not say');
    expect(exitProblem(text.replace('exits 1', 'fails'), command, ended(1), [entry])).toContain('its section does not say');
    expect(exitProblem(text, command, ended(1), [{ ...entry, stated: 'Here `verify`' }])).toContain('does not say "exits 1"');
  });

  it('fails on a command that reached for another machine, whatever its exit', () => {
    expect(exitProblem(text, command, ended(0, ['registry.example']), [])).toContain('reached for registry.example, which is not this machine');
  });
});

describe.skipIf(process.platform === 'win32')('running each secretless-ai command of README.md below its Quick start in a fresh project', () => {
  for (const command of readmeCommands(readme).filter(c => isRun(c, LISTS))) {
    const starts = GIVEN.some(e => e.command === command.command && e.after !== undefined) ? 2 : 1;
    it(`line ${command.line}: ${command.command}`, async () => {
      expect(exitProblem(readme, command, await runFresh(command, readme))).toBeNull();
    }, testTimeout(starts));
  }

  it('fails on a README command that exits with a code the README does not state', async () => {
    // `import .env` with no .env to read: what the README's own line does once nothing gives it the file.
    const command = readmeCommands(readme).find(c => c.command === 'npx secretless-ai import .env');
    expect(command, 'README.md no longer shows `npx secretless-ai import .env`: pick another command for this test').toBeDefined();
    const problem = exitProblem(readme, command!, await runFresh(command!, readme, []));
    expect(problem).toContain(`README.md:${command!.line}: \`npx secretless-ai import .env\` exited 1, and EXITS_STATED names no sentence of the page that says so.`);
  }, testTimeout(1));
});
