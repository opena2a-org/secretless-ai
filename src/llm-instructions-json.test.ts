import { describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { VERBS, jsonVerbs } from './argv';
import { printCommandHelp } from './command-help';

/**
 * llm-instructions.md at the root is what a coding assistant reads to run the
 * tool for a user. An assistant reads a JSON document far more reliably than a
 * terminal layout, so the file shows each command that takes `--json` with the
 * flag, and links docs/json-output.md, the page that names the fields.
 *
 * This test reads which commands list `--json` from the help of each command
 * and fails when:
 *   1. a command whose `--help` lists `--json` is not written in the file with
 *      the flag, as `secretless-ai <command> ... --json` in a fence or in a
 *      code span. The failure names the command;
 *   2. the file writes `--json` on a command whose `--help` does not list it.
 *      The failure names the line and the command;
 *   3. the file has no link to docs/json-output.md.
 *
 * No command is listed here. The help is read from the source, without
 * starting a process: `printCommandHelp` of command-help.ts prints what
 * `secretless-ai <command> --help` prints, for every command of `VERBS`, and
 * cli.ts answers `--help` with it. A command that takes a subcommand (`secret`)
 * is read one subcommand at a time, from the usage lines of its help, so the
 * file has to show `secret list --json` and `secret show NAME --json` each.
 *
 * Asserted elsewhere, and not repeated here:
 *   - that each command and flag the file writes is one the CLI has:
 *     src/llm-instructions-commands.test.ts;
 *   - that each command exits as the file says in a fresh project:
 *     src/llm-instructions-walk.test.ts;
 *   - that docs/json-output.md is a file of the repository:
 *     src/llm-instructions-drift.test.ts;
 *   - that a command which does not take `--json` refuses it: src/json-flag.test.ts.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const GUIDE = 'llm-instructions.md';
const FIELDS_PAGE = 'docs/json-output.md';
const JSON_FLAG = '--json';

const FENCE = /^\s*(```|~~~)/;
/** A flag as a help text writes it: `--json`, `-h`. Not the dash inside `azure-kv` or `<key=value>`. */
const FLAG = /(?<![\w<=-])--?[A-Za-z][\w-]*/g;
const flagsIn = (text: string): string[] => text.match(FLAG) ?? [];

// ---------------------------------------------------------------------------
// The help of each command
// ---------------------------------------------------------------------------

/** What `secretless-ai <verb> --help` prints. */
function helpOf(verb: string): string {
  const out: string[] = [];
  const spy = vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { out.push(a.map(String).join(' ')); });
  try {
    printCommandHelp(verb);
  } finally {
    spy.mockRestore();
  }
  return out.join('\n');
}

interface Help {
  /** The words after the command on each usage line of its help. */
  usage: string[][];
  /** The flags of its Options block. */
  options: Set<string>;
}

/** The usage lines of `verb` in a help text (`npx secretless-ai secret list [--long]`), and the flags of its Options block. */
function readHelp(text: string, verb: string): Help {
  const usage: string[][] = [];
  const options = new Set<string>();
  let inOptions = false;
  for (const line of text.split('\n')) {
    const m = line.match(/^\s*(?:npx\s+)?secretless-ai\s+(\S+)(.*)$/);
    if (m && m[1] === verb) usage.push(m[2].trim().split(/\s+/).filter(Boolean));
    if (/^\s*Options:\s*$/.test(line)) { inOptions = true; continue; }
    if (line.trim() === '') inOptions = false;
    if (!inOptions) continue;
    // `--format <json|sarif>   JSON, or ...`: the entry is what stands before the description.
    const entry = line.trim().split(/\s{2,}/)[0];
    if (entry.startsWith('-')) for (const flag of flagsIn(entry)) options.add(flag);
  }
  return { usage, options };
}

/**
 * The subcommands a help names, for a command whose usage lines each begin
 * with one (`secret set`, `secret list`). Empty for a command whose usage has a
 * word of the user's or a flag there (`scan [dir]`, `scan --history`).
 */
function subcommandsOf(help: Help): string[] {
  const first = help.usage.map(words => words[0]).filter((word): word is string => word !== undefined);
  const named = first.filter(word => /^[a-z][a-z-]*$/.test(word));
  return named.length > 0 && named.length === first.length ? [...new Set(named)] : [];
}

interface Commands {
  /** Every command whose help lists `--json`: `scan`, and `secret list` for a subcommand. */
  json: string[];
  /** The commands that take a subcommand, each with the subcommands its help names. */
  subcommands: Map<string, string[]>;
}

/** The commands whose help lists `--json`, read from what `helpText` gives for each of `verbs`. */
function commandsOf(verbs: string[], helpText: (verb: string) => string): Commands {
  const json: string[] = [];
  const subcommands = new Map<string, string[]>();
  for (const verb of verbs) {
    const help = readHelp(helpText(verb), verb);
    const subs = subcommandsOf(help);
    if (subs.length > 0) subcommands.set(verb, subs);
    if (!help.options.has(JSON_FLAG)) continue;
    // The subcommands whose own usage lines name the flag; the command itself when no usage line gives it to one.
    const taking = subs.filter(sub => help.usage.some(words => words[0] === sub && flagsIn(words.join(' ')).includes(JSON_FLAG)));
    if (taking.length > 0) json.push(...taking.map(sub => `${verb} ${sub}`));
    else json.push(verb);
  }
  return { json, subcommands };
}

// ---------------------------------------------------------------------------
// Reading the file
// ---------------------------------------------------------------------------

interface Invocation {
  line: number;
  /** The words after `secretless-ai`, up to a bare `--`, a redirect, a shell operator or a comment. */
  words: string[];
}

/**
 * Every invocation of the tool the file writes: in each line of a fence and in
 * each code span outside one. A line is cut at its comment and split at shell
 * operators; a part that starts npm (`npm install -g secretless-ai`) names the
 * package. The brackets of an optional word (`[--json]`) are dropped, and what
 * follows a bare `--` belongs to the command that `run` starts.
 */
function invocations(text: string): Invocation[] {
  const out: Invocation[] = [];
  let inFence = false;
  text.split('\n').forEach((raw, i) => {
    if (FENCE.test(raw)) { inFence = !inFence; return; }
    const code = inFence ? [raw] : [...raw.matchAll(/`([^`]+)`/g)].map(m => m[1]);
    for (const snippet of code) {
      for (const part of snippet.replace(/(^|\s)#.*$/, '').split(/&&|\|\||[|;]/)) {
        const m = part.match(/(?:^|[\s$(])secretless-ai(?:@[\w.-]+)?[ \t]+(\S.*)$/);
        if (!m || /^\s*\$?\s*npm\s/.test(part)) continue;
        const words = m[1].trim().split(/\s+/).map(w => w.replace(/^\[+|\]+$/g, '')).filter(Boolean);
        const end = words.findIndex(w => w === '--' || /^\d?>/.test(w));
        if (words.length > 0) out.push({ line: i + 1, words: end === -1 ? words : words.slice(0, end) });
      }
    }
  });
  return out;
}

/**
 * The command an invocation names: its first word, and for a command that
 * takes a subcommand the first word after it that is neither a flag nor the
 * value of one (`secret --profile work list` names `secret list`).
 */
function commandOf(words: string[], commands: Commands): string {
  const [verb, ...args] = words;
  const subs = commands.subcommands.get(verb);
  if (subs === undefined) return verb;
  const flags = VERBS[verb]?.flags ?? {};
  const sub = args.find((word, i) => !word.startsWith('-') && !(i > 0 && flags[args[i - 1]] === true));
  return sub === undefined ? verb : `${verb} ${sub}`;
}

/** True when the text has a Markdown link whose target is the fields page, with or without an anchor. */
function linksFieldsPage(text: string): boolean {
  return [...text.matchAll(/\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)]
    .some(m => path.posix.normalize(m[1].split('#')[0]) === FIELDS_PAGE);
}

/** One line for each thing the file and the help disagree on. */
function problemsOf(text: string, commands: Commands): string[] {
  const shown = new Set<string>();
  const out: string[] = [];
  for (const { line, words } of invocations(text)) {
    if (!words.slice(1).includes(JSON_FLAG)) continue;
    const command = commandOf(words, commands);
    if (commands.json.includes(command)) shown.add(command);
    else out.push(`${GUIDE}:${line}: \`secretless-ai ${words.join(' ')}\` shows ${JSON_FLAG} on \`secretless-ai ${command}\`, whose --help does not list it`);
  }
  for (const command of commands.json) {
    if (!shown.has(command)) out.push(`${GUIDE} does not show \`secretless-ai ${command}\` with ${JSON_FLAG}, which its --help lists`);
  }
  if (!linksFieldsPage(text)) out.push(`${GUIDE} has no link to ${FIELDS_PAGE}, the page that names the fields of each document`);
  return out;
}

/** `text` with `--json` taken off every invocation of `command`. */
function withoutJsonOn(text: string, command: string): string {
  const name = command.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return text.replace(new RegExp(`(secretless-ai ${name}(?![\\w-])[^\`\\n]*?) ${JSON_FLAG}(?![\\w-])`, 'g'), '$1');
}

const guide = fs.readFileSync(path.join(REPO_ROOT, GUIDE), 'utf-8');

describe('llm-instructions.md shows each command that takes --json with --json', () => {
  const commands = commandsOf(Object.keys(VERBS), helpOf);

  it('reads from the help the commands the parser reads --json for', () => {
    // Guards against passing because no help was read: the commands found are
    // those of the table the command line is parsed with, which names no help.
    expect(commands.json.length).toBeGreaterThan(0);
    expect([...new Set(commands.json.map(command => command.split(' ')[0]))].sort()).toEqual(jsonVerbs());
    expect(commands.subcommands.get('secret')).toEqual(expect.arrayContaining(['set', 'list', 'show', 'get']));
  });

  it(`each one is written in the file with --json, no other command is, and the file links ${FIELDS_PAGE}`, () => {
    expect(
      problemsOf(guide, commands),
      `Show the command once with ${JSON_FLAG} under "Running secretless-ai for a user" in ${GUIDE}, with the exit it ` +
        `gives in a fresh project, and take ${JSON_FLAG} off a command whose --help does not list it. ${FIELDS_PAGE} names the fields.`,
    ).toEqual([]);
  });

  it('fails, naming the command, for each one whose --json is taken out of the file', () => {
    for (const command of commands.json) {
      // Held beside what the file already lacks, so a file that fails the test above fails it alone.
      expect(problemsOf(withoutJsonOn(guide, command), commands).sort(), command).toEqual([...new Set([
        ...problemsOf(guide, commands),
        `${GUIDE} does not show \`secretless-ai ${command}\` with ${JSON_FLAG}, which its --help lists`,
      ])].sort());
    }
  });

  it('fails when the link to the fields page is taken out of the file', () => {
    expect(problemsOf(guide.split(`(${FIELDS_PAGE})`).join('(docs/commands.md)'), commands)).toEqual([...new Set([
      ...problemsOf(guide, commands),
      `${GUIDE} has no link to ${FIELDS_PAGE}, the page that names the fields of each document`,
    ])]);
  });

  it('fails when the file shows --json on a command whose help does not list it, naming the line and the command', () => {
    const page = [
      `Fields: [JSON output](${FIELDS_PAGE}#scan).`,                                     // 1
      '```bash',                                                                         // 2
      'npx secretless-ai scan --json && npx secretless-ai verify --json',                // 3
      'npx secretless-ai secret --profile work list --json   # and `secret get --json`', // 4
      'npx secretless-ai run --only NAME -- node app.js --json',                         // 5
      '```',                                                                             // 6
      'Run `secretless-ai status [--json]`, `secretless-ai inventory --json`, `secretless-ai secret show NAME --json`,', // 7
      '`secretless-ai secret get NAME --json` or `secretless-ai secret --json`.',        // 8
      'Outside code, secretless-ai doctor --json is a sentence.',                        // 9
    ].join('\n');
    expect(problemsOf(page, commands)).toEqual([
      `${GUIDE}:3: \`secretless-ai verify --json\` shows --json on \`secretless-ai verify\`, whose --help does not list it`,
      `${GUIDE}:8: \`secretless-ai secret get NAME --json\` shows --json on \`secretless-ai secret get\`, whose --help does not list it`,
      `${GUIDE}:8: \`secretless-ai secret --json\` shows --json on \`secretless-ai secret\`, whose --help does not list it`,
    ]);
  });
});

describe('what the check reads', () => {
  const help = (verb: string): string => ({
    plain: [
      '  Usage:',
      '    npx secretless-ai plain [dir] [--json]',
      '',
      '  Options:',
      '    --json       Machine-readable JSON output',
      '    -h, --help   Show this help',
    ],
    parted: [
      '  Usage:',
      '    npx secretless-ai parted list [--long] [--json]',
      '    npx secretless-ai parted show [--json] <NAME>',
      '    npx secretless-ai parted rm <NAME>',
      '',
      '  Options:',
      '    --long          list: more of each',
      '    --json          list, show: machine-readable JSON output',
      '    -h, --help      Show this help',
    ],
    // The flag in a note or in the description of another flag is not a flag the command lists.
    none: [
      '  Usage:',
      '    npx secretless-ai none [dir]',
      '',
      '  Options:',
      '    --format <text>   The layout, not --json',
      '',
      '    For JSON, use `npx secretless-ai plain --json`.',
    ],
  } as Record<string, string[]>)[verb].join('\n');
  const commands = commandsOf(['plain', 'parted', 'none'], help);

  it('takes a command whose Options block lists --json, and of a command with subcommands those whose usage names it', () => {
    expect(commands.json).toEqual(['plain', 'parted list', 'parted show']);
    expect([...commands.subcommands]).toEqual([['parted', ['list', 'show', 'rm']]]);
  });

  it('names each command the page does not show with --json, and passes when it shows them all', () => {
    const link = `[fields](./${FIELDS_PAGE})`;
    expect(problemsOf(`\`secretless-ai plain --json\`, \`secretless-ai parted list\` ${link}`, commands)).toEqual([
      `${GUIDE} does not show \`secretless-ai parted list\` with --json, which its --help lists`,
      `${GUIDE} does not show \`secretless-ai parted show\` with --json, which its --help lists`,
    ]);
    expect(problemsOf(
      `\`secretless-ai plain ./src --json\`, \`secretless-ai parted list --json --long\`, \`secretless-ai parted show --json NAME\` ${link}`,
      commands,
    )).toEqual([]);
  });

  it('takes a link as one to the fields page only when the page is its target', () => {
    expect(linksFieldsPage(`[fields](${FIELDS_PAGE})`)).toBe(true);
    expect(linksFieldsPage(`[fields](${FIELDS_PAGE}#scan "the fields")`)).toBe(true);
    for (const text of [`\`${FIELDS_PAGE}\``, `See ${FIELDS_PAGE}.`, '[fields](docs/commands.md)', `[fields](other/${FIELDS_PAGE})`]) {
      expect(linksFieldsPage(text), text).toBe(false);
    }
  });
});
