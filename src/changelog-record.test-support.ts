import * as fs from 'fs';
import * as path from 'path';

/**
 * Finding the section of CHANGELOG.md that records a change, for a test that
 * holds an entry's wording against what the code does.
 *
 * An entry is written under `## [Unreleased]` and a release moves it, as it
 * is, under a heading with a version and a date. A test that reads its entry
 * under `## [Unreleased]` alone fails in the release commit although the
 * entry has not changed. Here the section is found by what it records, so the
 * same test passes before and after the release.
 *
 * A section runs from a line beginning `## ` to the next such line. The file
 * is written newest first, so the sections are taken in the order of the
 * file, with `## [Unreleased]` first wherever it stands.
 */

/** What a section is found by: a phrase, a pattern, or several that the one section holds together. */
export type Needle = string | RegExp;

/** A section: its heading line and the lines below it, up to the next heading. */
export interface Section { heading: string; body: string }

const UNRELEASED = '## [Unreleased]';

/** Line breaks and runs of spaces read as one space, as Markdown renders them. */
export const flat = (text: string): string => text.replace(/\s+/g, ' ');

function readChangelog(): string {
  return fs.readFileSync(path.resolve(__dirname, '..', 'CHANGELOG.md'), 'utf-8');
}

/** The sections of `changelog`, newest first. */
export function sections(changelog: string): Section[] {
  const found: Section[] = [];
  let open: { heading: string; lines: string[] } | null = null;
  const close = (): void => {
    if (open) found.push({ heading: open.heading, body: open.lines.join('\n') });
  };
  for (const line of changelog.split('\n')) {
    if (line.startsWith('## ')) {
      close();
      open = { heading: line.replace(/\s+$/, ''), lines: [] };
    } else if (open) {
      open.lines.push(line);
    }
  }
  close();
  return [...found.filter(s => s.heading === UNRELEASED), ...found.filter(s => s.heading !== UNRELEASED)];
}

const list = (needle: Needle | readonly Needle[]): readonly Needle[] => (Array.isArray(needle) ? needle : [needle as Needle]);
const named = (needle: Needle | readonly Needle[]): string =>
  list(needle).map(n => (typeof n === 'string' ? JSON.stringify(n) : String(n))).join(' together with ');

/**
 * Whether the body holds every needle. Both are read flat, so a phrase is
 * found wherever the entry's lines break.
 */
function holds(section: Section, needle: Needle | readonly Needle[]): boolean {
  const body = flat(section.body);
  return list(needle).every(n => (typeof n === 'string' ? body.includes(flat(n)) : body.search(n) !== -1));
}

/** Where each section holding `needle` stands among `all`, newest first. */
function recording(needle: Needle | readonly Needle[], all: Section[]): number[] {
  if (list(needle).length === 0 || list(needle).some(n => typeof n === 'string' && flat(n).trim() === '')) {
    throw new Error('CHANGELOG.md: nothing to look for, or an empty phrase: either is in every section and finds no record');
  }
  return all.map((section, i) => (holds(section, needle) ? i : -1)).filter(i => i !== -1);
}

/**
 * The headings of every section whose body holds `needle`, newest first. A
 * record written once gives one heading.
 */
export function headingsRecording(needle: Needle | readonly Needle[], changelog: string = readChangelog()): string[] {
  const all = sections(changelog);
  return recording(needle, all).map(i => all[i].heading);
}

/**
 * The text of the newest section whose body holds `needle`, heading line
 * included. Given several needles, the one section holds them all. Throws,
 * naming the needle, when no section holds it.
 */
export function sectionRecording(needle: Needle | readonly Needle[], changelog: string = readChangelog()): string {
  const all = sections(changelog);
  const [newest] = recording(needle, all);
  if (newest === undefined) throw new Error(`CHANGELOG.md: no section records ${named(needle)}`);
  return `${all[newest].heading}\n${all[newest].body}`;
}

/** `sectionRecording`, with its text read flat: an assertion on a sentence holds wherever its lines break. */
export function flatSectionRecording(needle: Needle | readonly Needle[], changelog: string = readChangelog()): string {
  return flat(sectionRecording(needle, changelog));
}

/**
 * The headings of the sections holding `needle`, newest first, where each
 * stands above `## [<release>]`: the record came after that release. Throws
 * when the changelog has no section for `release`, when no section holds the
 * needle, and when the section of `release` or an older one holds it.
 */
export function recordedOnlyAfter(needle: Needle | readonly Needle[], release: string, changelog: string = readChangelog()): string[] {
  const all = sections(changelog);
  const at = all.findIndex(s => s.heading === `## [${release}]` || s.heading.startsWith(`## [${release}] `));
  if (at === -1) throw new Error(`CHANGELOG.md: no section "## [${release}]" to compare with`);
  const found = recording(needle, all);
  if (found.length === 0) throw new Error(`CHANGELOG.md: no section records ${named(needle)}`);
  const late = found.filter(i => i >= at).map(i => all[i].heading);
  if (late.length > 0) {
    throw new Error(`CHANGELOG.md: ${named(needle)} is recorded under ${late.join(', ')}, which is not newer than ## [${release}]`);
  }
  return found.map(i => all[i].heading);
}
