import { describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { VERBS } from './argv';
import { printCommandHelp } from './command-help';

/**
 * Every flag a command's `--help` lists is named on a docs page.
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
 * A flag is each word of the form `--name`, in a help and on a page. A page
 * names a flag wherever it holds the word, whichever command the sentence is
 * about. An option written between `npx` and the package name
 * (`npx --yes secretless-ai@<version>`) is npx's own and names nothing.
 *
 * Held elsewhere and not repeated: that the built CLI's help names every flag
 * the parser registers (cli-command-help.test.ts), and that a flag a page
 * shows is one the CLI accepts (docs-commands.test.ts).
 */

const REPO_ROOT = path.resolve(__dirname, '..');

/** The pages a reader learns a command's flags from. */
const PAGES = ['docs/commands.md', 'docs/scanning.md', 'docs/managing-secrets.md', 'docs/how-it-works.md'];

/**
 * Flags left out of the pages on purpose, each with a one-line reason. There
 * is none today. An entry that is no longer a flag of any command fails the
 * test, so the list cannot go stale.
 */
const OMITTED: Readonly<Record<string, string>> = {};

const FLAG = /(?<![\w-])--[a-z][a-z0-9]*(?:-[a-z0-9]+)*/g;
const NPX_OWN_OPTIONS = /\bnpx(?:\s+--?[a-z][\w-]*)+/g;

/** Each `--name` word of a text, without the options of `npx` itself. */
function flagsOf(text: string): Set<string> {
  return new Set(text.replace(NPX_OWN_OPTIONS, 'npx').match(FLAG) ?? []);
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
 * One line for each flag of a help that no page names and `omitted` does not
 * hold, and one for each entry of `omitted` that is no flag of any help or
 * has no one-line reason. Empty when the helps, the pages and the list agree.
 */
function problems(
  helps: Record<string, string>,
  pages: Record<string, string>,
  omitted: Readonly<Record<string, string>>,
): string[] {
  const named = flagsOf(Object.values(pages).join('\n'));
  const listed = flagsOf(Object.values(helps).join('\n'));
  const found: string[] = [];
  for (const [command, help] of Object.entries(helps)) {
    for (const flag of flagsOf(help)) {
      if (!named.has(flag) && omitted[flag] === undefined) {
        found.push(`${command}: ${flag} is in its help, and none of ${Object.keys(pages).join(', ')} names it`);
      }
    }
  }
  for (const [flag, reason] of Object.entries(omitted)) {
    if (!listed.has(flag)) found.push(`OMITTED: ${flag} is no longer a flag of any command`);
    if (reason.trim() === '' || reason.includes('\n')) found.push(`OMITTED: ${flag} needs a one-line reason`);
  }
  return found;
}

describe('a flag a help lists and no page names is reported', () => {
  const helps = {
    scan: '  Usage: scan [dir] [--json|--env]\n    --json       JSON output\n    --env <VAR>  Read a variable\n    -h, --help   Show this help',
    clean: '    --dry-run    Preview\n    -h, --help   Show this help',
  };
  const pages = {
    'docs/a.md': 'Run `scan --json` in CI, or `scan --env=HOME`. `scan --help` lists the rest.',
    'docs/b.md': '`clean --dry-run` changes nothing.',
  };

  it('reports nothing while a page names each flag of each help', () => {
    expect(problems(helps, pages, {})).toEqual([]);
  });

  it('names the command and the flag when the flag is removed from the pages', () => {
    expect(problems(helps, { ...pages, 'docs/b.md': '`clean` redacts transcripts.' }, {})).toEqual([
      'clean: --dry-run is in its help, and none of docs/a.md, docs/b.md names it',
    ]);
  });

  it('names the command and the flag when a help gains a flag without a docs line', () => {
    const gained = { ...helps, clean: `${helps.clean}\n    --last       Only the most recent session` };
    expect(problems(gained, pages, {})).toEqual([
      'clean: --last is in its help, and none of docs/a.md, docs/b.md names it',
    ]);
  });

  it('does not take a longer flag, or an option of npx, for the flag', () => {
    const other = { ...pages, 'docs/a.md': '`scan --json-lines`, `scan --env-file .env`, `npx --json secretless-ai scan --help`' };
    expect(problems(helps, other, {})).toEqual([
      'scan: --json is in its help, and none of docs/a.md, docs/b.md names it',
      'scan: --env is in its help, and none of docs/a.md, docs/b.md names it',
    ]);
  });

  it('accepts a flag left out with a one-line reason, until no help lists it', () => {
    const without = { ...pages, 'docs/b.md': '' };
    expect(problems(helps, without, { '--dry-run': 'Run by the release script only.' })).toEqual([]);
    expect(problems(helps, without, { '--dry-run': ' ' })).toEqual(['OMITTED: --dry-run needs a one-line reason']);
    expect(problems(helps, pages, { '--dryrun': 'Renamed since.' })).toEqual([
      'OMITTED: --dryrun is no longer a flag of any command',
    ]);
  });
});

describe('the docs pages name every flag a command lists in its help', () => {
  const commands = ['--help', ...Object.keys(VERBS)];
  const helps = Object.fromEntries(commands.map(command => [command, helpOf(command)]));
  const pages = Object.fromEntries(PAGES.map(page => [page, fs.readFileSync(path.join(REPO_ROOT, page), 'utf-8')]));

  it('reads a help that lists flags for every command, so the check below is not vacuous', () => {
    expect(commands.length).toBeGreaterThan(20);
    for (const command of commands) expect([...flagsOf(helps[command])], command).toContain('--help');
    expect(helps['--help']).toContain('Quick start:');
    expect([...flagsOf(helps['--help'])]).toContain('--version');
    expect([...flagsOf(helps.broker)]).toContain('--token-endpoint');
  });

  it('every flag is named on a page, or is in OMITTED with a reason', () => {
    expect(problems(helps, pages, OMITTED)).toEqual([]);
  });
});
