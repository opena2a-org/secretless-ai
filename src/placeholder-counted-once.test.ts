/**
 * One value, one count (#135).
 *
 * The open forms are entries added after the shared catalog, and a value the
 * fixed-length `azure` or `slack` entry matches is matched by the open entry
 * too. Two entries for one value must not make it two values: `scan`, the
 * pre-commit scan and `verify` print the number of placeholders they hid as a
 * number of values, and the prompt check names the patterns a prompt matches.
 * Each case is run with the added patterns and against the shared catalog
 * alone, so a count here is the count the 57 shared patterns give.
 *
 * Every credential-shaped value is built at run time from parts.
 */
import { describe, it, expect, afterAll, vi } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

// `verify` reads the transcripts of the machine; none are read here.
vi.mock('./transcript', async (original) => ({
  ...(await original<typeof import('./transcript')>()),
  findTranscripts: () => ({ files: [], notRead: [] }),
  scanTranscriptFile: () => ({ findings: [], redactedLines: null }),
}));

import { ADDED_PATTERNS, SHARED_PATTERNS, type CredentialPattern } from './patterns';
import { findRealMatch, scan, type ScanStats } from './scan';
import { verify } from './verify';
import { checkPromptText, matchedPatterns, refusalReason } from './prompt-check';
import { deepScan, type TranscriptFinding } from './transcript';

const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

/** `n` characters of `alphabet`, no two neighbours alike, different for each `seed`. */
function body(n: number, seed: number, alphabet: string = ALNUM): string {
  let out = '';
  for (let i = 0; i < n; i++) out += alphabet[(seed + i * 7) % alphabet.length];
  return out;
}
const digits = (n: number, seed: number) => body(n, seed, '0123456789');

const AZURE_NAME = ['Account', 'Key'].join('');
const BOT = ['xo', 'xb'].join('');
const USER = ['xo', 'xp'].join('');
const GHU = ['gh', 'u_'].join('');
const WORD = ['exam', 'ple'].join('');

const botPrefix = `${BOT}-${digits(11, 5)}-${digits(12, 6)}-`;
const userPrefix = `${USER}-${digits(11, 9)}-${digits(12, 10)}-${digits(13, 11)}-`;

/** Placeholders that a shared entry and its open entry both match. */
const BOTH: Record<string, string> = {
  'a 44-character Azure key of one repeated letter': `${AZURE_NAME}=${'x'.repeat(43)}=`,
  'a 44-character Azure key holding a placeholder word': `${AZURE_NAME}=${body(36, 3)}${WORD}=`,
  'a 44-character Azure key with a second =': `${AZURE_NAME}=${body(36, 4)}${WORD}==`,
  'a two-group Slack token with a 24-character secret': `${botPrefix}${body(17, 5)}${WORD}`,
  'a two-group Slack token with a longer secret': `${botPrefix}${WORD}${body(25, 7)}`,
};

/** Placeholders only an added entry matches: counted once, where they were not counted at all. */
const ADDED_ONLY: Record<string, string> = {
  'an 88-character Azure key holding a placeholder word': `${AZURE_NAME}=${body(79, 3)}${WORD}==`,
  'a three-group Slack token holding a placeholder word': `${userPrefix}${WORD}${body(25, 9)}`,
  'a ghu_ token holding a placeholder word': `${GHU}${WORD}${body(29, 11)}`,
};

/** Real values that a shared entry and its open entry both match. */
const REAL_BOTH: Record<string, string> = {
  'a 44-character Azure key': `${AZURE_NAME}=${body(43, 3, `${ALNUM}+/`)}=`,
  'a two-group Slack token with a 24-character secret': `${botPrefix}${body(24, 5)}`,
  'a two-group Slack token with a longer secret': `${botPrefix}${body(32, 5)}`,
};

const quoted = (value: string) => `const v = "${value}";`;

const tmpDirs: string[] = [];
afterAll(() => {
  for (const dir of tmpDirs) fs.rmSync(dir, { recursive: true, force: true });
});

function projectWith(name: string, lines: readonly string[]): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-counted-once-'));
  tmpDirs.push(dir);
  fs.writeFileSync(path.join(dir, name), `${lines.join('\n')}\n`);
  return dir;
}

/** What `scan` finds and how many placeholders it says it hid, for one file of `lines`. */
function scanned(name: string, lines: readonly string[]): { findings: number; hidden: number } {
  const stats: ScanStats = { placeholdersSuppressed: 0, truncated: false };
  const findings = scan(projectWith(name, lines), { scanGlobal: false }, stats);
  return { findings: findings.length, hidden: stats.placeholdersSuppressed };
}

/**
 * The count a scanner that runs the patterns one by one makes for a line: the
 * loop of the pre-commit scan and of `verify`, each pattern through
 * `findRealMatch`, stopping at the first with a real match.
 */
function hiddenOneByOne(line: string, patterns: readonly CredentialPattern[]): { found: boolean; hidden: number } {
  let hidden = 0;
  for (const pattern of patterns) {
    if (findRealMatch(line, pattern, { onSuppressed: () => { hidden += 1; } })) return { found: true, hidden };
  }
  return { found: false, hidden };
}

describe('a placeholder two entries match is hidden once (#135)', () => {
  for (const [what, value] of Object.entries(BOTH)) {
    it(`scan counts ${what} once, in a source file and in a config file`, () => {
      expect(SHARED_PATTERNS.filter((p) => p.regex.test(value)).length).toBe(1);
      expect(ADDED_PATTERNS.filter((p) => p.regex.test(value)).length).toBe(1);
      expect(scanned('settings.js', [quoted(value)])).toEqual({ findings: 0, hidden: 1 });
      expect(scanned('CLAUDE.md', [value])).toEqual({ findings: 0, hidden: 1 });
    });

    it(`a scanner that runs the patterns one by one counts ${what} once`, () => {
      const line = quoted(value);
      expect(hiddenOneByOne(line, SHARED_PATTERNS)).toEqual({ found: false, hidden: 1 });
      expect(hiddenOneByOne(line, [...SHARED_PATTERNS, ...ADDED_PATTERNS])).toEqual({ found: false, hidden: 1 });
    });

    it(`verify counts ${what} once`, () => {
      const empty = verify(projectWith('CLAUDE.md', ['# Project'])).placeholdersSuppressed;
      const result = verify(projectWith('CLAUDE.md', ['# Project', value]));
      expect(result.exposedInContext).toEqual([]);
      expect(result.placeholdersSuppressed - empty).toBe(1);
    });
  }

  it('two placeholders on one line, each matched by two entries, are two', () => {
    const [azure, , , slack] = Object.values(BOTH);
    const line = `${quoted(azure)} ${quoted(slack)}`;
    expect(scanned('settings.js', [line])).toEqual({ findings: 0, hidden: 2 });
    expect(hiddenOneByOne(line, [...SHARED_PATTERNS, ...ADDED_PATTERNS])).toEqual({ found: false, hidden: 2 });
  });

  it('every placeholder in a file is counted, one for each value', () => {
    const lines = [...Object.values(BOTH), ...Object.values(ADDED_ONLY)].map(quoted);
    expect(scanned('settings.js', lines)).toEqual({ findings: 0, hidden: lines.length });
  });

  for (const [what, value] of Object.entries(ADDED_ONLY)) {
    it(`${what}, which only an added entry matches, is counted once`, () => {
      const line = quoted(value);
      expect(scanned('settings.js', [line])).toEqual({ findings: 0, hidden: 1 });
      expect(hiddenOneByOne(line, SHARED_PATTERNS)).toEqual({ found: false, hidden: 0 });
      expect(hiddenOneByOne(line, [...SHARED_PATTERNS, ...ADDED_PATTERNS])).toEqual({ found: false, hidden: 1 });
    });
  }

  it('a placeholder of an added entry beside a placeholder of the shared catalog is a value of its own', () => {
    // The shared entry matches the first key; the second, 88 characters, is
    // matched by the added entry alone and overlaps nothing of the first.
    const line = `${quoted(BOTH['a 44-character Azure key of one repeated letter'])} ${quoted(ADDED_ONLY['an 88-character Azure key holding a placeholder word'])}`;
    expect(scanned('settings.js', [line])).toEqual({ findings: 0, hidden: 2 });
    expect(hiddenOneByOne(line, [...SHARED_PATTERNS, ...ADDED_PATTERNS])).toEqual({ found: false, hidden: 2 });
  });
});

describe('a real value two entries match is one value (#135)', () => {
  for (const [what, value] of Object.entries(REAL_BOTH)) {
    it(`scan makes one finding for ${what} and hides nothing`, () => {
      expect(scanned('settings.js', [quoted(value)])).toEqual({ findings: 1, hidden: 0 });
    });

    it(`the prompt check names one pattern for ${what}`, () => {
      const prompt = `please call the API with ${value} and print the answer`;
      const names = matchedPatterns(prompt).map((p) => p.name);
      expect(names).toHaveLength(1);
      expect(names).toEqual(SHARED_PATTERNS.filter((p) => p.regex.test(value)).map((p) => p.name));
      const reason = refusalReason(checkPromptText(prompt));
      expect(reason).toContain(`a value that matches the ${names[0]} pattern`);
      expect(reason).not.toMatch(/\d+ credential patterns/);
    });

    it(`clean makes one finding for ${what}`, () => {
      const findings: TranscriptFinding[] = [];
      const out = deepScan(`the key is ${value} today`, '$.message', findings, { file: 'session.jsonl', line: 1 });
      expect(findings).toHaveLength(1);
      expect(String(out)).not.toContain(value.slice(-12));
    });
  }

  it('the prompt check names each pattern once when a prompt holds both forms of one vendor', () => {
    const threeGroup = `${userPrefix}${body(32, 9)}`;
    const prompt = `first ${REAL_BOTH['a two-group Slack token with a 24-character secret']} then ${threeGroup}`;
    const names = matchedPatterns(prompt).map((p) => p.name);
    expect(names).toEqual([...new Set(names)]);
    expect(names).toHaveLength(1);
  });

  it('no two patterns the prompt check lists have one name', () => {
    const prompt = Object.values(REAL_BOTH).join(' and ');
    const names = matchedPatterns(prompt).map((p) => p.name);
    expect(names).toEqual([...new Set(names)]);
  });
});
