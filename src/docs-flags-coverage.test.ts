import { describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { VERBS } from './argv';
import { printCommandHelp } from './command-help';

/**
 * Every flag a command's `--help` lists is named, with that command, on a docs
 * page.
 *
 * docs-commands-page-commands.test.ts holds what docs/commands.md shows: each
 * command on the page runs and exits as the page says. Nothing held what the
 * pages leave out, and `verify --all`, `scan --history` and most flags of
 * `broker` and `vault` were on none of them.
 *
 * The help text is taken in-process from src/command-help.ts, which the CLI
 * prints it from, for the top-level `--help` and for every command of the
 * registry (`VERBS`); no child process is started. A subcommand has no help of
 * its own: cli.ts answers `--help` anywhere in the arguments with the help of
 * the command, so the flags of `secret set` are those `secret --help` lists.
 *
 * A flag is each word of the form `--name`. A command's own flags are those of
 * the usage and option lines of its help; the notes under them also cite the
 * flags of other commands (`clean` cites `secret list --needs-rotation`). An
 * option written between `npx` and the package name
 * (`npx --yes secretless-ai@<version>`) is npx's own and names nothing.
 *
 * A PAGE NAMES A FLAG FOR A COMMAND IN ONE PLACE, which is one of:
 *   - a code span, or a line of a code fence, that holds the flag and holds
 *     the command as its first word or after the package name
 *     (`clean --last`, `npx secretless-ai clean --last`); a command line
 *     continued with a backslash is one line;
 *   - a list item that begins with the flag and names the command at the
 *     start of a code span ("- `--aim-token` is ... of `broker start`"), for
 *     a flag no-value-on-argv.test.ts keeps off a command line.
 * The word alone, anywhere on the pages, is not enough: `--dry-run` was named
 * for `clean` and `secret sync`, and so `vault migrate --dry-run`, which no
 * page described, passed; so did `vault init --name`,
 * `vault register --description`, `broker check --path`,
 * `broker issuer export --out` and `setup --backend`. `clean --last` passed
 * through the `Supported:` line of a refusal a page quotes. A command and a
 * flag in one paragraph are not enough either: `backend --from` passed
 * through a sentence about `backend purge` and `migrate --from`.
 *
 * Three things are looked for on the pages as a whole: `--help`, which every
 * command takes and one sentence says so; a flag only the notes of a help
 * cite; and the flags of the top-level help, which belong to no command or
 * are checked with their own.
 *
 * Held elsewhere and not repeated: that the built CLI's help names every flag
 * the parser registers (cli-command-help.test.ts), and that a flag a page
 * shows is one the CLI accepts (docs-commands.test.ts).
 */

const REPO_ROOT = path.resolve(__dirname, '..');

/** The pages a reader learns a command's flags from. */
const PAGES = ['docs/commands.md', 'docs/scanning.md', 'docs/managing-secrets.md', 'docs/how-it-works.md'];

/** The top-level help: `printCommandHelp` prints it for a word that is no command. */
const TOP = '--help';

/** The flag every command takes; the pages say so once, for all of them. */
const COMMON = '--help';

/**
 * Flags left out of the pages on purpose, as `<command> <flag>`, each with a
 * one-line reason. An entry whose command no longer lists the flag fails the
 * test, so the list cannot go stale.
 */
const OMITTED: Readonly<Record<string, string>> = {
  'backend --from': 'No backend subcommand reads it; it is a flag of `migrate`, and the pages describe it there.',
  'backend --to': 'No backend subcommand reads it; it is a flag of `migrate`, and the pages describe it there.',
};

const FLAG = /(?<![\w-])--[a-z][a-z0-9]*(?:-[a-z0-9]+)*/g;
const NPX_OWN_OPTIONS = /\bnpx(?:\s+--?[a-z][\w-]*)+/g;

/** Each `--name` word of a text, without the options of `npx` itself. */
function flagsOf(text: string): Set<string> {
  return new Set(text.replace(NPX_OWN_OPTIONS, 'npx').match(FLAG) ?? []);
}

/**
 * The places of a page that can name a flag for a command: each code span of
 * a line outside a fence, each line inside one, and, for a list item that
 * begins with a flag, each other code span of the item with that flag.
 */
function placesOf(page: string): string[] {
  const places: string[] = [];
  let fenced = false;
  for (const line of page.replace(/\\\r?\n/g, ' ').split(/\r?\n/)) {
    if (/^\s*```/.test(line)) {
      fenced = !fenced;
    } else if (fenced) {
      places.push(line);
    } else {
      const spans = line.match(/`[^`]+`/g) ?? [];
      places.push(...spans);
      const item = /^\s*[-*]\s+(`--[^`]+`)/.exec(line);
      if (item) places.push(...spans.slice(1).map(span => `${span} ${item[1]}`));
    }
  }
  return places;
}

/**
 * Whether a place names `flag` for `command`: it holds the flag, and the
 * command as the first word of a code span or after the package name.
 * `command` may be a command and a subcommand (`vault init`).
 */
function names(place: string, command: string, flag: string): boolean {
  const words = command.split(' ').map(w => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('\\s+');
  return new RegExp(`(?:^\`|secretless-ai\\s+)${words}(?![\\w-])`).test(place) && flagsOf(place).has(flag);
}

/**
 * A help as its usage and option lines, whose flags are the command's own,
 * and the notes under them. A text with no `Options:` block is all its own.
 */
function partsOf(help: string): { own: string; notes: string } {
  const options = help.indexOf('\n  Options:\n');
  const end = options < 0 ? -1 : help.indexOf('\n\n', options);
  return end < 0 ? { own: help, notes: '' } : { own: help.slice(0, end), notes: help.slice(end) };
}

/** What `<command> --help` prints; `--help` alone is the top-level help. */
function helpOf(command: string): string {
  const out: string[] = [];
  const spy = vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { out.push(a.map(String).join(' ')); });
  try {
    printCommandHelp(command);
  } finally {
    spy.mockRestore();
  }
  return out.join('\n');
}

/**
 * One line for each flag of a command's help that no page names with the
 * command and `omitted` does not hold, and one for each entry of `omitted`
 * whose command does not list the flag or that has no one-line reason. Empty
 * when the helps, the pages and the list agree.
 */
function problems(
  helps: Record<string, string>,
  pages: Record<string, string>,
  omitted: Readonly<Record<string, string>>,
): string[] {
  const text = Object.values(pages);
  const places = text.flatMap(placesOf);
  const anywhere = flagsOf(text.join('\n'));
  const where = Object.keys(pages).join(', ');
  const listed = new Set<string>();
  const found: string[] = [];
  for (const [command, help] of Object.entries(helps)) {
    const { own, notes } = command === TOP ? { own: '', notes: help } : partsOf(help);
    const mine = flagsOf(own);
    for (const flag of mine) {
      listed.add(`${command} ${flag}`);
      if (flag === COMMON || omitted[`${command} ${flag}`] !== undefined) continue;
      if (!places.some(place => names(place, command, flag))) {
        found.push(`${command}: ${flag} is in its help, and none of ${where} names it with \`${command}\``);
      }
    }
    for (const flag of flagsOf(help)) {
      if (command === TOP) listed.add(`${command} ${flag}`);
      const whole = flag === COMMON || !mine.has(flag);
      if (whole && omitted[`${command} ${flag}`] === undefined && !anywhere.has(flag)) {
        found.push(`${command}: ${flag} is in its help, and none of ${where} names it`);
      }
    }
  }
  for (const [entry, reason] of Object.entries(omitted)) {
    if (!listed.has(entry)) found.push(`OMITTED: ${entry} is no longer a flag of that command`);
    if (reason.trim() === '' || reason.includes('\n')) found.push(`OMITTED: ${entry} needs a one-line reason`);
  }
  return found;
}

describe('a flag a help lists and no page names with its command is reported', () => {
  const helps = {
    scan: '  Usage: scan [dir] [--json|--env]\n    --json       JSON output\n    --env <VAR>  Read a variable\n    -h, --help   Show this help',
    clean: '    --dry-run    Preview\n    -h, --help   Show this help',
  };
  const pages = {
    'docs/a.md': 'Run `scan --json` in CI, or `scan --env=HOME`. `scan --help` lists the rest.',
    'docs/b.md': '`clean --dry-run` changes nothing.',
  };
  const unnamed = (command: string, flag: string): string =>
    `${command}: ${flag} is in its help, and none of docs/a.md, docs/b.md names it with \`${command}\``;

  it('reports nothing while a page names each flag of each help with its command', () => {
    expect(problems(helps, pages, {})).toEqual([]);
  });

  it('names the command and the flag when the flag is removed from the pages', () => {
    expect(problems(helps, { ...pages, 'docs/b.md': '`clean` redacts transcripts.' }, {})).toEqual([
      unnamed('clean', '--dry-run'),
    ]);
  });

  it('names the command and the flag when a help gains a flag without a docs line', () => {
    const gained = { ...helps, clean: `${helps.clean}\n    --last       Only the most recent session` };
    expect(problems(gained, pages, {})).toEqual([unnamed('clean', '--last')]);
  });

  it('does not take a longer flag, or an option of npx, for the flag', () => {
    const other = { ...pages, 'docs/a.md': '`scan --json-lines`, `scan --env-file .env`, `npx --json secretless-ai scan --help`' };
    expect(problems(helps, other, {})).toEqual([unnamed('scan', '--json'), unnamed('scan', '--env')]);
  });

  it('does not take the flag of another command for the flag', () => {
    // `vault migrate --dry-run` passed while a page named `clean --dry-run`.
    const vault = { ...helps, vault: '    --dry-run    Preview the migration\n    -h, --help   Show this help' };
    expect(problems(vault, pages, {})).toEqual([unnamed('vault', '--dry-run')]);
    const said = { ...pages, 'docs/a.md': `${pages['docs/a.md']}\n- \`vault migrate --dry-run\` previews the migration.` };
    expect(problems(vault, said, {})).toEqual([]);
  });

  it('does not take a command of a longer name, or one named in another place, for the command', () => {
    const other = (a: string): Record<string, string> => ({ 'docs/a.md': `${a}\n\n\`scan --help\``, 'docs/b.md': pages['docs/b.md'] });
    const both = [unnamed('scan', '--json'), unnamed('scan', '--env')];
    expect(problems(helps, other('`scan-staged --json` and `rescan --env` are other commands.'), {})).toEqual(both);
    expect(problems(helps, other('`scan` takes two flags:\n\n- `--json`\n- `--env <VAR>`'), {})).toEqual(both);
    // `backend --from` passed through a sentence about `backend purge` and `migrate --from`.
    expect(problems(helps, other('A `scan` is refused like `clean --json` or `clean --env`.'), {})).toEqual(both);
    expect(problems(helps, other('- `--json`, on `scan`, prints JSON.\n- `--env <VAR>` is read by `scan`.'), {})).toEqual([]);
    expect(problems(helps, other('- `--json`, on `rescan` and not `my scan`, prints JSON.\n- `scan --env`'), {})).toEqual([both[0]]);
  });

  it('does not take a list of flags a quoted refusal prints for a place about the command', () => {
    // docs/scanning.md quotes the refusal of `clean --dryrun`; that was the only place `--last` stood.
    const gained = { ...helps, clean: `${helps.clean}\n    --last       Only the most recent session` };
    const quoted = { ...pages, 'docs/b.md': `${pages['docs/b.md']}\n\n\`\`\`\n  Supported: --dry-run, --help, --last\n  Run \`secretless-ai clean --help\` for usage.\n\`\`\`` };
    expect(problems(gained, quoted, {})).toEqual([unnamed('clean', '--last')]);
  });

  it('takes the command after the package name, on a line continued with a backslash too', () => {
    const fenced = {
      'docs/a.md': '```bash\nnpx secretless-ai scan . \\\n  --json \\\n  --env HOME\n```\n`--help` is taken by every command.',
      'docs/b.md': 'Preview with `npx secretless-ai clean --dry-run`.',
    };
    expect(problems(helps, fenced, {})).toEqual([]);
  });

  it('takes the flags of the usage and option lines for the command, and looks for one the notes cite on the pages as a whole', () => {
    const noted = {
      ...helps,
      clean: '  Usage:\n    clean [--dry-run]\n\n  Options:\n    --dry-run    Preview\n    -h, --help   Show this help\n\n    Marks a secret exposed (`secret list --needs-rotation`).\n',
    };
    expect(problems(noted, pages, {})).toEqual(['clean: --needs-rotation is in its help, and none of docs/a.md, docs/b.md names it']);
    expect(problems(noted, { ...pages, 'docs/a.md': `${pages['docs/a.md']} \`secret list --needs-rotation\`` }, {})).toEqual([]);
  });

  it('looks for --help, and for a flag of the top-level help, on the pages as a whole', () => {
    const top = { ...helps, '--help': '    --version    Print the version\n    --json\n    -h, --help' };
    expect(problems(top, pages, {})).toEqual(['--help: --version is in its help, and none of docs/a.md, docs/b.md names it']);
    expect(problems(top, { ...pages, 'docs/a.md': '`scan --json`, `scan --env`, `--version`' }, {})).toEqual([
      'scan: --help is in its help, and none of docs/a.md, docs/b.md names it',
      'clean: --help is in its help, and none of docs/a.md, docs/b.md names it',
      '--help: --help is in its help, and none of docs/a.md, docs/b.md names it',
    ]);
  });

  it('accepts a flag left out with a one-line reason, until its command no longer lists it', () => {
    const without = { ...pages, 'docs/b.md': '' };
    expect(problems(helps, without, { 'clean --dry-run': 'Run by the release script only.' })).toEqual([]);
    expect(problems(helps, without, { 'clean --dry-run': ' ' })).toEqual(['OMITTED: clean --dry-run needs a one-line reason']);
    expect(problems(helps, pages, { 'clean --dryrun': 'Renamed since.' })).toEqual([
      'OMITTED: clean --dryrun is no longer a flag of that command',
    ]);
    expect(problems(helps, pages, { 'scan --dry-run': 'A flag of clean.' })).toEqual([
      'OMITTED: scan --dry-run is no longer a flag of that command',
    ]);
  });
});

describe('the docs pages name every flag a command lists in its help', () => {
  const commands = [TOP, ...Object.keys(VERBS)];
  const helps = Object.fromEntries(commands.map(command => [command, helpOf(command)]));
  const pages = Object.fromEntries(PAGES.map(page => [page, fs.readFileSync(path.join(REPO_ROOT, page), 'utf-8')]));

  it('reads a help that lists flags for every command, so the check below is not vacuous', () => {
    expect(commands.length).toBeGreaterThan(20);
    for (const command of commands) expect([...flagsOf(helps[command])], command).toContain('--help');
    for (const command of Object.keys(VERBS)) {
      expect(partsOf(helps[command]).notes, command).toContain('--help` for every command.');
      expect([...flagsOf(partsOf(helps[command]).own)], command).toContain('--help');
    }
    expect([...flagsOf(partsOf(helps.clean).own)]).toEqual(['--dry-run', '--last', '--path', '--help']);
    expect([...flagsOf(partsOf(helps.clean).notes)]).toContain('--needs-rotation');
    expect(helps[TOP]).toContain('Quick start:');
    expect([...flagsOf(helps[TOP])]).toContain('--version');
    expect([...flagsOf(helps.broker)]).toContain('--token-endpoint');
  });

  it('every flag is named on a page with its command, or is in OMITTED with a reason', () => {
    expect(problems(helps, pages, OMITTED)).toEqual([]);
  });

  // The flags a reader of the pages found described nowhere. Each is held to
  // docs/commands.md and to its own subcommand here: the help lists the flags
  // of a command together, so the test above cannot tell `vault init --name`
  // from `vault register --name`.
  it.each([
    ['clean', '--last'],
    ['run', '--profile'],
    ['env', '--profile'],
    ['secret', '--profile'],
    ['vault init', '--name'],
    ['vault register', '--description'],
    ['vault migrate', '--dry-run'],
    ['broker check', '--path'],
    ['broker issuer export', '--out'],
    ['setup', '--backend'],
  ])('docs/commands.md has a line for `%s %s`', (command, flag) => {
    expect(placesOf(pages['docs/commands.md']).filter(place => names(place, command, flag))).not.toEqual([]);
  });
});
