import * as fs from 'fs';
import * as path from 'path';
import { describe, expect, it } from 'vitest';

/**
 * What the pages and the changelog say `warm` does where the keychain refuses
 * or the shell is remote.
 *
 * `warm` starts no session where the Touch ID helper did not succeed, and a
 * shell that came in over SSH has no screen for the prompt. So a paragraph
 * that says a session is warm there is true only for a Mac without Touch ID,
 * or for a session that was warmed at the Mac's own screen, and it has to say
 * so. One paragraph of docs/troubleshooting.md said `warm` "is not stopped by
 * this" and "warms the session and starts the broker as it does anywhere",
 * with no such condition, some lines above the paragraph that says no session
 * starts.
 *
 * The rows are not written here. They are read from the files: every
 * paragraph of a file under docs/, and of the Unreleased part of
 * CHANGELOG.md, that holds the word `warm` is a row, with the file and the
 * line it stands on. A paragraph is a run of lines with no empty line among
 * them; a row of a table, an item of a list and a line of program output is
 * each one of its own. Each row gets one of these answers, and a row that
 * gets none fails:
 *
 *   - `elsewhere`: it speaks of no remote shell and no refusing keychain,
 *     neither in its own words nor in the heading it stands under.
 *   - `no session`: it says no session starts.
 *   - `warm, and says where`: it says a session is warm or is started, and
 *     names Touch ID or the Mac's own screen, the two things that decide it.
 *   - `says nothing of a session`: it names the command and says neither.
 *     These are listed below, each with the reason, and each entry of the list
 *     has to find its one paragraph.
 *
 * A paragraph that says a session is warm and names neither, or that holds one
 * of the withdrawn wordings, fails whatever else it says.
 */

const ROOT = path.resolve(__dirname, '..');
const DOCS = path.join(ROOT, 'docs');
const CHANGELOG = 'CHANGELOG.md';

/** The reviewer's search: the word, not `warms`, `warmed` or `warming`. */
const WARM = /\bwarm\b/;

/** A remote shell or a keychain that refuses, in a paragraph or in the heading over it. */
const REACH = /\bSSH\b|\bremote\b|signed in from|no screen|unlock|\blocked\b|does not answer|User interaction|cannot show|\bkeychain\b[^.]*\brefus|\brefus[^.]*\bkeychain\b|\bstore refused\b/i;

/** The paragraph says a session is warm, was warmed or is started. */
const SAYS_WARM = /\bwarms the session\b|\bsession (is|was) (already )?warm|\bwarm already\b|\bwas warmed\b|\bstarts (the|a) session\b|\bstarted the session\b|\bis not stopped\b/i;

/** What decides whether a session can be warm there: Touch ID, or the screen the prompt is shown on. */
const SAYS_WHERE = /\bTouch ID\b|\bat the (Mac's (own )?)?screen\b/;

/** The paragraph says no session starts. */
const SAYS_NONE = /\bstarts no session\b|\bstarts none\b|\bNo session file is written\b|\bwrites no session\b|\bNo prompt can be shown\b|\bnot warm\b/;

/** The paragraph speaks of `warm` run at the Mac's own screen, where the prompt is shown. */
const AT_THE_SCREEN = /\bat the (Mac's (own )?)?screen\b/;

/** Wordings that were on a page or in the changelog of this change and were withdrawn. */
const WITHDRAWN: RegExp[] = [
  /is not stopped by this/i,
  /as it does anywhere/i,
  /\bgoes on (by the keychain|without the prompt)\b/i,
  /\bwrites the session and preloads\b/i,
];

/**
 * Paragraphs in reach that name `warm` and say nothing of whether a session
 * starts. `holds` is a piece of the paragraph that no other row holds.
 */
const SAYS_NOTHING_OF_A_SESSION: Array<{ file: string; holds: string; why: string }> = [
  {
    file: 'docs/troubleshooting.md',
    holds: 'secretless-ai warm --ttl 8h',
    why: 'the command line whose output the next block shows',
  },
  {
    file: 'docs/troubleshooting.md',
    holds: 'Every output block on this page was captured',
    why: 'how the `warm` block of the page was captured, and by what stand-in',
  },
  {
    file: 'docs/design/always-on-agent.md',
    holds: 'It names neither `warm` nor the broker.',
    why: 'what the refusal text names today, which is not `warm`',
  },
  {
    file: 'docs/design/always-on-agent.md',
    holds: '`warm` puts every stored value in the cache file.',
    why: 'what a preload costs, set beside what `security unlock-keychain` costs',
  },
];

interface Row {
  /** The file, from the root of the repository. */
  file: string;
  /** The 1-based line of the file the paragraph's first `warm` stands on. */
  line: number;
  /** The paragraph, its lines joined by a space. */
  text: string;
  /** The heading the paragraph stands under, or the bold sentence that opens a changelog entry. */
  heading: string;
}

/** Every paragraph of `lines` that holds the word, with its line. `first` is the 1-based number of `lines[0]`. */
function rowsOf(file: string, lines: string[], first = 1): Row[] {
  const rows: Row[] = [];
  let heading = '';
  let block: Array<{ line: number; text: string }> = [];
  const close = (): void => {
    const at = block.find(one => WARM.test(one.text));
    if (at) rows.push({ file, line: at.line, text: block.map(one => one.text.trim()).join(' '), heading });
    block = [];
  };
  // Program output is read line by line: a line of it is no part of a sentence
  // that runs on. So is a file that is not a page, such as a capture.
  const page = /\.mdx?$/.test(file);
  let fenced = false;
  lines.forEach((text, index) => {
    const line = first + index;
    const fence = page && /^\s*(`{3,}|~{3,})/.test(text);
    if (fence) fenced = !fenced;
    if (text.trim() === '' || fence) return close();
    const heading_ = page && !fenced && /^#{1,6}\s/.test(text);
    // A heading, a row of a table, a line of output and an item of a list each start a paragraph.
    if (heading_ || !page || fenced || /^\s*(\||[-*+] |\d+\. )/.test(text)) close();
    if (heading_) heading = text;
    block.push({ line, text });
    if (heading_ || !page || fenced || /^\s*\|/.test(text)) close();
  });
  close();
  return rows;
}

function filesUnder(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? filesUnder(full) : [full];
  });
}

/** The Unreleased part of the changelog: its lines, and the 1-based number of the first. */
function unreleased(): { lines: string[]; first: number } {
  const lines = fs.readFileSync(path.join(ROOT, CHANGELOG), 'utf-8').split('\n');
  const start = lines.findIndex(line => /^## \[Unreleased\]/.test(line));
  const length = lines.slice(start + 1).findIndex(line => /^## \[/.test(line));
  if (start < 0 || length < 0) throw new Error(`${CHANGELOG} has no Unreleased part that a release follows`);
  return { lines: lines.slice(start + 1, start + 1 + length), first: start + 2 };
}

function collect(): Row[] {
  const rows: Row[] = [];
  for (const full of filesUnder(DOCS).sort()) {
    const file = path.relative(ROOT, full).split(path.sep).join('/');
    const text = fs.readFileSync(full, 'utf-8');
    // A picture holds no sentence. Anything else under docs/ is read, whatever its ending.
    if (text.includes('\u0000')) continue;
    rows.push(...rowsOf(file, text.split('\n')));
  }
  const part = unreleased();
  rows.push(...rowsOf(CHANGELOG, part.lines, part.first));
  return rows;
}

type Answer = 'elsewhere' | 'no session' | 'warm, and says where' | 'says nothing of a session';

/** The answer a row gets, or the reason it gets none. */
function answer(row: Row): { answer: Answer } | { fails: string } {
  const withdrawn = WITHDRAWN.find(wording => wording.test(row.text));
  if (withdrawn) return { fails: `holds a withdrawn wording, ${withdrawn}` };
  if (!REACH.test(row.text) && !REACH.test(row.heading)) return { answer: 'elsewhere' };
  if (SAYS_WARM.test(row.text)) {
    return SAYS_WHERE.test(row.text)
      ? { answer: 'warm, and says where' }
      : { fails: 'says a session is warm where the keychain refuses or the shell is remote, and names neither Touch ID nor the Mac\'s screen' };
  }
  if (SAYS_NONE.test(row.text)) return { answer: 'no session' };
  if (AT_THE_SCREEN.test(row.text)) return { answer: 'warm, and says where' };
  if (SAYS_NOTHING_OF_A_SESSION.some(entry => entry.file === row.file && row.text.includes(entry.holds))) {
    return { answer: 'says nothing of a session' };
  }
  return { fails: 'speaks of a remote shell or a refusing keychain and is not read: it says neither that a session starts nor that none does' };
}

const rows = collect();

describe('the pages and the changelog say `warm` starts no session without the prompt', () => {
  it('the search finds the paragraphs it is known to find', () => {
    const files = new Set(rows.map(row => row.file));
    for (const file of ['docs/troubleshooting.md', 'docs/commands.md', 'docs/exit-codes.md', 'docs/install.md', CHANGELOG]) {
      expect(files.has(file), file).toBe(true);
    }
    // The paragraph that says it outright is a row, and it names Touch ID.
    const said = rows.filter(row => row.file === 'docs/troubleshooting.md' && /`warm` starts no session without the prompt/.test(row.text));
    expect(said).toHaveLength(1);
    expect(answer(said[0])).toHaveProperty('answer');
    expect(SAYS_WHERE.test(said[0].text)).toBe(true);
  });

  it.each(rows.map(row => [`${row.file}:${row.line}`, row] as const))('%s is read, and is true', (_where, row) => {
    expect(answer(row), `${row.file}:${row.line}: ${row.text.slice(0, 200)}`).toHaveProperty('answer');
  });

  it.each(SAYS_NOTHING_OF_A_SESSION.map(entry => [entry.file, entry.holds, entry] as const))(
    '%s: the listed paragraph that holds "%s" is one row',
    (_file, _holds, entry) => {
      const found = rows.filter(row => row.file === entry.file && row.text.includes(entry.holds));
      expect(found.map(row => `${row.file}:${row.line}`)).toHaveLength(1);
      expect(answer(found[0])).toEqual({ answer: 'says nothing of a session' });
    },
  );

  // The sentences this change took out, from the page and the changelog as
  // they stood, with the line each stood on. None of them is read as true.
  it.each([
    [
      'docs/troubleshooting.md:155',
      '## Over SSH on macOS',
      '`secretless-ai warm` is not stopped by this, and says it. It warms the session and starts the broker as it does anywhere, and then prints one of three lines for its preload of the stored secrets.',
    ],
    [
      'docs/troubleshooting.md:155, without its first words',
      '## Over SSH on macOS',
      '`secretless-ai warm` warms the session and starts the broker, and then prints one of three lines for its preload of the stored secrets.',
    ],
    [
      'docs/troubleshooting.md:186 of the change as it first stood',
      '## Over SSH on macOS',
      '`warm` goes on without the prompt only when all of these hold: the helper says no prompt can be shown, standard input is a terminal, no AI agent runtime is detected, and the keychain answers.',
    ],
    [
      'CHANGELOG.md:21 of the change as it first stood',
      '',
      'Where the keychain answers in this shell, `warm` prints `No prompt can be shown`, writes the session and preloads.',
    ],
    [
      'a paragraph nobody has read',
      '## Over SSH on macOS',
      'After `security unlock-keychain`, run `secretless-ai warm` in the same shell.',
    ],
  ])('%s is not read as true', (_where, heading, text) => {
    const made = rowsOf('made.md', [heading, '', text]);
    expect(made).toHaveLength(1);
    expect(answer(made[0])).toHaveProperty('fails');
  });
});
