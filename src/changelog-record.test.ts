import { describe, it, expect } from 'vitest';
import {
  flat,
  flatSectionRecording,
  headingsRecording,
  recordedOnlyAfter,
  sectionRecording,
  sections,
} from './changelog-record.test-support';

/**
 * The helper that finds a changelog record by what it says, on changelog
 * texts given here: the record under `## [Unreleased]`, the same record once
 * a release has moved it under a dated heading, and the faults a test of an
 * entry has to catch.
 */

const RECORD = [
  '**`scan` names the files it did not read (#190).** The summary carries',
  '`unscannedConfig`, and `scan --include-config`',
  'reads them.',
].join('\n');
const OLDER = '**`init` writes one hook.** It wrote two.';
const NEWER = '**`verify` reads the root configs.** It read none.';

const changelog = (...parts: string[]): string => ['# Changelog', ...parts].join('\n\n') + '\n';

const beforeRelease = changelog('## [Unreleased]', RECORD, '## [0.23.0] - 2026-08-19', OLDER);
const afterRelease = changelog('## [Unreleased]', '## [0.24.0] - 2026-01-01', RECORD, '## [0.23.0] - 2026-08-19', OLDER);
const twoReleasesOn = changelog(
  '## [Unreleased]',
  '## [0.25.0] - 2026-02-01',
  NEWER,
  '## [0.24.0] - 2026-01-01',
  RECORD,
  '## [0.23.0] - 2026-08-19',
  OLDER,
);

const heading = (section: string): string => section.split('\n')[0];

describe('sectionRecording', () => {
  it('finds the record under ## [Unreleased]', () => {
    const section = sectionRecording('(#190)', beforeRelease);
    expect(heading(section)).toBe('## [Unreleased]');
    expect(section).toContain('`unscannedConfig`');
    expect(section, 'the section ends at the next heading').not.toContain('`init` writes one hook');
  });

  it('finds the same record under a dated heading, below an empty ## [Unreleased]', () => {
    const section = sectionRecording('(#190)', afterRelease);
    expect(heading(section)).toBe('## [0.24.0] - 2026-01-01');
    expect(section).toContain('`unscannedConfig`');
    expect(section).not.toContain('`init` writes one hook');
    // The release moved the entry and changed no word of it.
    expect(section.split('\n').slice(1).join('\n').trim()).toBe(sectionRecording('(#190)', beforeRelease).split('\n').slice(1).join('\n').trim());
  });

  it('finds the record under a dated heading below a newer dated section that does not hold it', () => {
    const section = sectionRecording('(#190)', twoReleasesOn);
    expect(heading(section)).toBe('## [0.24.0] - 2026-01-01');
    expect(section).not.toContain('`verify` reads the root configs');
  });

  it('gives the newer of two sections that hold the needle', () => {
    const twice = changelog('## [Unreleased]', '## [0.25.0] - 2026-02-01', 'A fix to the flag (#190).', '## [0.24.0] - 2026-01-01', RECORD);
    expect(heading(sectionRecording('(#190)', twice))).toBe('## [0.25.0] - 2026-02-01');
    expect(headingsRecording('(#190)', twice)).toEqual(['## [0.25.0] - 2026-02-01', '## [0.24.0] - 2026-01-01']);

    const withUnreleased = changelog('## [Unreleased]', 'More on the flag (#190).', '## [0.24.0] - 2026-01-01', RECORD);
    expect(heading(sectionRecording('(#190)', withUnreleased))).toBe('## [Unreleased]');
  });

  it('counts ## [Unreleased] as the newest wherever it stands', () => {
    const misplaced = changelog('## [0.24.0] - 2026-01-01', RECORD, '## [Unreleased]', 'More on the flag (#190).');
    expect(sections(misplaced).map(s => s.heading)).toEqual(['## [Unreleased]', '## [0.24.0] - 2026-01-01']);
    expect(heading(sectionRecording('(#190)', misplaced))).toBe('## [Unreleased]');
  });

  it('fails and names the needle when no section holds it', () => {
    expect(() => sectionRecording('(#999)', afterRelease)).toThrow('CHANGELOG.md: no section records "(#999)"');
    expect(() => sectionRecording(/no such `flag`/, afterRelease)).toThrow('/no such `flag`/');
    expect(() => flatSectionRecording('(#999)', afterRelease)).toThrow('"(#999)"');
    expect(() => sectionRecording('(#190)', '# Changelog\n\nNo section here (#190).\n'), 'text above the first heading is no section').toThrow('"(#190)"');
  });

  it('refuses a needle that every section holds', () => {
    expect(() => sectionRecording('', afterRelease)).toThrow('nothing to look for');
    expect(() => sectionRecording(' \n', afterRelease)).toThrow('nothing to look for');
    expect(() => sectionRecording([], afterRelease)).toThrow('nothing to look for');
  });

  it('looks in the body, not in the heading', () => {
    expect(() => sectionRecording('0.24.0', afterRelease)).toThrow('"0.24.0"');
    expect(() => sectionRecording('Unreleased', afterRelease)).toThrow('"Unreleased"');
  });

  it('takes a regular expression, and one with the g flag gives the same answer each time', () => {
    const needle = /\(#19\d\)/g;
    for (let i = 0; i < 3; i++) expect(heading(sectionRecording(needle, afterRelease))).toBe('## [0.24.0] - 2026-01-01');
  });

  it('finds a phrase wherever the entry breaks its lines', () => {
    expect(RECORD).not.toContain('`scan --include-config` reads them.');
    expect(heading(sectionRecording('`scan --include-config` reads them.', afterRelease))).toBe('## [0.24.0] - 2026-01-01');
    expect(heading(sectionRecording(/--include-config` reads/, afterRelease))).toBe('## [0.24.0] - 2026-01-01');
  });

  it('given several needles, finds the one section that holds them all', () => {
    const split = changelog('## [Unreleased]', 'The flag is `--include-config`.', '## [0.24.0] - 2026-01-01', RECORD, '## [0.23.0] - 2026-08-19', 'An early note (#190).');
    expect(heading(sectionRecording(['(#190)', '--include-config'], split))).toBe('## [0.24.0] - 2026-01-01');
    expect(() => sectionRecording(['(#190)', '--no-such-flag'], split)).toThrow('"(#190)" together with "--no-such-flag"');
  });
});

describe('flatSectionRecording', () => {
  it('gives the section with line breaks and runs of spaces read as one space', () => {
    const section = flatSectionRecording('(#190)', afterRelease);
    expect(section).toBe(flat(sectionRecording('(#190)', afterRelease)));
    expect(section).not.toContain('\n');
    expect(section).toContain('`unscannedConfig`, and `scan --include-config` reads them.');
    expect(section.startsWith('## [0.24.0] - 2026-01-01 ')).toBe(true);
  });
});

describe('recordedOnlyAfter', () => {
  it('passes for a record under ## [Unreleased], and for the same record under the next release', () => {
    expect(recordedOnlyAfter('(#190)', '0.23.0', beforeRelease)).toEqual(['## [Unreleased]']);
    expect(recordedOnlyAfter('(#190)', '0.23.0', afterRelease)).toEqual(['## [0.24.0] - 2026-01-01']);
    expect(recordedOnlyAfter('(#190)', '0.23.0', twoReleasesOn)).toEqual(['## [0.24.0] - 2026-01-01']);
  });

  it('fails for a record under the release it is compared with, and names the section', () => {
    const moved = changelog('## [Unreleased]', '## [0.24.0] - 2026-01-01', NEWER, '## [0.23.0] - 2026-08-19', RECORD);
    expect(() => recordedOnlyAfter('(#190)', '0.23.0', moved)).toThrow('"(#190)" is recorded under ## [0.23.0] - 2026-08-19, which is not newer than ## [0.23.0]');
  });

  it('fails for a record under an older release, although a newer section holds it too', () => {
    const both = changelog('## [Unreleased]', RECORD, '## [0.23.0] - 2026-08-19', OLDER, '## [0.22.1] - 2026-08-12', 'An early note (#190).');
    expect(() => recordedOnlyAfter('(#190)', '0.23.0', both)).toThrow('recorded under ## [0.22.1] - 2026-08-12');
  });

  it('fails when no section holds the needle, or the changelog has no section for the release', () => {
    expect(() => recordedOnlyAfter('(#999)', '0.23.0', afterRelease)).toThrow('no section records "(#999)"');
    expect(() => recordedOnlyAfter('(#190)', '0.2', afterRelease), 'part of a version is not that version').toThrow('no section "## [0.2]"');
    expect(() => recordedOnlyAfter('(#190)', '0.19.0', afterRelease)).toThrow('no section "## [0.19.0]"');
  });
});
