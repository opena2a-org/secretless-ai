/**
 * Vendor formats whose length is a floor, not a pinned number (#135).
 *
 * Two things are held here.
 *
 * The sweep: each form is scanned at its minimum length, one over and well
 * over, and one under. A matrix pinned to a single length is what let an
 * 88-character Azure Storage key, a three-group Slack user token, a `ghu_`
 * token and a Square `EAAA` token scan clean.
 *
 * Nothing taken away: the forms are entries added after the shared catalog,
 * and the fixed-length `azure` and `slack` entries are unchanged. A longer
 * match that holds a placeholder word, or that runs into the start of the next
 * key, must not set aside a key the shared catalog reports. That is checked
 * against the shared catalog itself: the scanner is loaded a second time with
 * the added patterns removed, and every finding it makes on a line is looked
 * for in the findings of the scanner as shipped.
 *
 * Every credential-shaped value is built at run time from parts.
 */
import { describe, it, expect, afterAll, vi } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { ADDED_PATTERNS, CREDENTIAL_PATTERNS, CREDENTIAL_PREFIX_QUICK_CHECK, SHARED_PATTERNS } from './patterns';
import { findRealMatch, matchedValueOf, scan, type ScanFinding } from './scan';
import { maskCredentials } from './line-mask';
import { vendorMatchOf } from './mcp/env-secrets';

const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

/** `n` characters of `alphabet`, no two neighbours alike, different for each `seed`. */
function body(n: number, seed: number, alphabet: string = ALNUM): string {
  let out = '';
  for (let i = 0; i < n; i++) out += alphabet[(seed + i * 7) % alphabet.length];
  return out;
}

function digits(n: number, seed: number): string {
  return body(n, seed, '0123456789');
}

const AZURE_NAME = ['Account', 'Key'].join('');
const SAS_NAME = ['Shared', 'Access', 'Key'].join('');
const BOT = ['xo', 'xb'].join('');
const USER = ['xo', 'xp'].join('');
const GHU = ['gh', 'u_'].join('');
const GHR = ['gh', 'r_'].join('');
const GHP = ['gh', 'p_'].join('');
const SQUARE = ['EA', 'AA'].join('');
const HF = ['h', 'f_'].join('');

/** `<name>=<n key characters><padding>`. */
const azureKey = (n: number, padding: string, seed = 3, name = AZURE_NAME) => `${name}=${body(n, seed, `${ALNUM}+/`)}${padding}`;
/** A bot token: two numeric groups, then `n` secret characters. */
const botToken = (n: number, seed = 5) => `${BOT}-${digits(11, seed)}-${digits(12, seed + 1)}-${body(n, seed)}`;
/** A user token: three numeric groups, then `n` secret characters. */
const userToken = (n: number, seed = 9) => `${USER}-${digits(11, seed)}-${digits(12, seed + 1)}-${digits(13, seed + 2)}-${body(n, seed)}`;
const ghuToken = (n: number, seed = 11) => `${GHU}${body(n, seed)}`;
const ghrToken = (n: number, seed = 13) => `${GHR}${body(n, seed)}`;
const ghpToken = (seed = 17) => `${GHP}${body(36, seed)}`;
const squareToken = (n: number, seed = 19) => `${SQUARE}${body(n, seed, `${ALNUM}_-`)}`;

const tmpDirs: string[] = [];
afterAll(() => {
  for (const dir of tmpDirs) fs.rmSync(dir, { recursive: true, force: true });
});

/** A project whose one source file holds `lines`, one to a line. */
function projectWith(lines: readonly string[]): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-length-sweep-'));
  tmpDirs.push(dir);
  fs.writeFileSync(path.join(dir, 'settings.js'), `${lines.join('\n')}\n`);
  return dir;
}

interface Found {
  line: number;
  patternId: string;
  value: string | undefined;
}

function foundBy(scanFn: typeof scan, valueOf: typeof matchedValueOf, lines: readonly string[]): Found[] {
  const findings: ScanFinding[] = scanFn(projectWith(lines), { retainValues: true });
  return findings
    .map((f) => ({ line: f.line, patternId: f.patternId, value: valueOf(f) }))
    .sort((a, b) => a.line - b.line);
}

/** The scanner with the added patterns removed: the shared catalog alone, as it ran before them. */
async function sharedCatalogOnly(): Promise<{
  scan: typeof scan;
  matchedValueOf: typeof matchedValueOf;
  vendorMatchOf: typeof vendorMatchOf;
}> {
  vi.resetModules();
  vi.doMock('./patterns', async () => {
    const actual = await vi.importActual<typeof import('./patterns')>('./patterns');
    const addedPrefixes = '|ghu_|EAAA';
    const quick = actual.CREDENTIAL_PREFIX_QUICK_CHECK;
    if (!quick.source.endsWith(addedPrefixes)) throw new Error('the quick check no longer ends with the added prefixes');
    return {
      ...actual,
      ADDED_PATTERNS: [],
      CREDENTIAL_PATTERNS: actual.SHARED_PATTERNS,
      CREDENTIAL_PREFIX_QUICK_CHECK: new RegExp(quick.source.slice(0, -addedPrefixes.length), quick.flags),
    };
  });
  try {
    const scanModule = await import('./scan.js');
    const envModule = await import('./mcp/env-secrets.js');
    return { scan: scanModule.scan, matchedValueOf: scanModule.matchedValueOf, vendorMatchOf: envModule.vendorMatchOf };
  } finally {
    vi.doUnmock('./patterns');
    vi.resetModules();
  }
}

const quoted = (value: string) => `const v = "${value}";`;

describe('length sweep: minimum, one over and well over (#135)', () => {
  interface SweepCase {
    form: string;
    /** The value at a length. */
    at: (n: number) => string;
    /** The lengths that must be found, and the pattern each is reported under. */
    found: Array<[n: number, patternId: string]>;
    /** One under the minimum: no finding. */
    under: number;
  }

  const CASES: SweepCase[] = [
    {
      // 43 key characters and one `=` is the 44-character SharedAccessKey shape.
      form: 'Azure key ending in one =',
      at: (n) => azureKey(n, '='),
      found: [[43, 'azure'], [44, 'azure-open'], [171, 'azure-open']],
      under: 42,
    },
    {
      // 86 key characters and `==` is a 512-bit storage account key: 88 characters.
      form: 'Azure key ending in ==',
      at: (n) => azureKey(n, '=='),
      found: [[43, 'azure'], [44, 'azure-open'], [86, 'azure-open'], [342, 'azure-open']],
      under: 42,
    },
    {
      form: 'Azure SharedAccessKey',
      at: (n) => azureKey(n, '=', 23, SAS_NAME),
      found: [[43, 'azure'], [44, 'azure-open'], [86, 'azure-open']],
      under: 42,
    },
    {
      form: 'Slack bot token, two numeric groups',
      at: (n) => botToken(n),
      found: [[24, 'slack'], [25, 'slack'], [26, 'slack'], [64, 'slack']],
      under: 23,
    },
    {
      form: 'Slack user token, three numeric groups',
      at: (n) => userToken(n),
      found: [[24, 'slack-open'], [25, 'slack-open'], [32, 'slack-open'], [64, 'slack-open']],
      under: 23,
    },
    {
      form: 'GitHub App user access token',
      at: (n) => ghuToken(n),
      found: [[36, 'github-user-to-server'], [37, 'github-user-to-server'], [251, 'github-user-to-server']],
      under: 35,
    },
    {
      form: 'GitHub refresh token',
      at: (n) => ghrToken(n),
      found: [[36, 'github-refresh'], [37, 'github-refresh'], [251, 'github-refresh']],
      under: 35,
    },
    {
      form: 'Square access token',
      at: (n) => squareToken(n),
      found: [[60, 'square-access-token'], [61, 'square-access-token'], [200, 'square-access-token']],
      under: 59,
    },
  ];

  for (const sweep of CASES) {
    describe(sweep.form, () => {
      const values = sweep.found.map(([n]) => sweep.at(n));
      const underValue = sweep.at(sweep.under);
      const lines = [...values, underValue].map(quoted);
      const found = foundBy(scan, matchedValueOf, lines);

      sweep.found.forEach(([n, patternId], i) => {
        it(`${n} characters: one finding, under ${patternId}`, () => {
          const onLine = found.filter((f) => f.line === i + 1);
          expect(onLine.map((f) => f.patternId)).toEqual([patternId]);
        });

        it(`${n} characters: a pattern matches the whole value, and the preview keeps none of it`, () => {
          const whole = CREDENTIAL_PATTERNS.filter((p) => p.regex.exec(values[i])?.[0] === values[i]);
          expect(whole.map((p) => p.id)).not.toEqual([]);
          const preview = maskCredentials(lines[i]);
          expect(preview).toContain('REDACTED]');
          // The last characters of the secret, which a pattern pinned to a
          // shorter length left in the preview.
          const tail = values[i].replace(/=+$/, '').slice(-6);
          expect(preview.includes(tail)).toBe(false);
        });
      });

      it(`${sweep.under} characters, one under the minimum: no finding`, () => {
        expect(found.filter((f) => f.line === values.length + 1)).toEqual([]);
        expect(CREDENTIAL_PATTERNS.filter((p) => p.regex.test(underValue)).map((p) => p.id)).toEqual([]);
      });
    });
  }

  it('the scanner without the added patterns finds none of the new forms: the sweep is not vacuous', async () => {
    const base = await sharedCatalogOnly();
    const lines = [azureKey(86, '=='), userToken(32), ghuToken(36), squareToken(60)].map(quoted);
    expect(foundBy(base.scan, base.matchedValueOf, lines)).toEqual([]);
    expect(foundBy(scan, matchedValueOf, lines).map((f) => f.patternId)).toEqual([
      'azure-open', 'slack-open', 'github-user-to-server', 'square-access-token',
    ]);
  });
});

describe('Square access token stands alone', () => {
  const pattern = CREDENTIAL_PATTERNS.find((p) => p.id === 'square-access-token')!;
  const token = squareToken(60);

  it.each([
    ['quoted', `"${token}"`],
    ['after an assignment, as in a .env file', `SQUARE_ACCESS_TOKEN=${token}`],
    ['after Bearer', `Authorization: Bearer ${token}`],
    ['after a colon', `token:${token}`],
  ])('matches %s', (_name, line) => {
    expect(pattern.regex.exec(line)?.[0]).toBe(token);
  });

  it.each([
    ['inside a longer base64 run', `${body(12, 4)}${token}`],
    ['followed by a base64 character the token cannot hold', `${token}+${body(8, 2)}`],
    ['followed by base64 padding', `${token}==`],
    ['after a base64 slash', `${body(12, 4)}/${token}`],
  ])('does not match %s', (_name, line) => {
    expect(pattern.regex.test(line)).toBe(false);
  });

  it('the quick check knows the prefixes of the added patterns', () => {
    expect(CREDENTIAL_PREFIX_QUICK_CHECK.test(`KEY=\${NAME} ${token}`)).toBe(true);
    expect(CREDENTIAL_PREFIX_QUICK_CHECK.test(`KEY=\${NAME} ${ghuToken(36)}`)).toBe(true);
  });
});

describe('the added patterns stay linear on a line built against them', () => {
  it('each runs over a long line of repeated prefixes or one long run in well under a second', () => {
    const lines = [
      `${AZURE_NAME}=`.repeat(700),
      `${AZURE_NAME}=${body(8000, 1)}`,
      `${AZURE_NAME}=${`${body(42, 1)}${AZURE_NAME}`.repeat(150)}`,
      `${BOT}-`.repeat(1600),
      `${botToken(24)}${body(8000, 2)}`,
      `${`${USER}-${digits(10, 1)}-${digits(10, 2)}-${digits(10, 3)}-${body(23, 3)}`}`.repeat(120),
      GHU.repeat(2000),
      `${GHU}${'gh'.repeat(4000)}`,
      `${SQUARE}${body(8000, 4)}+`,
      SQUARE.repeat(2000),
    ];
    for (const pattern of ADDED_PATTERNS) {
      for (const line of lines) {
        const started = performance.now();
        Array.from(line.matchAll(new RegExp(pattern.regex.source, `${pattern.regex.flags}g`)));
        const elapsed = performance.now() - started;
        expect(elapsed, `${pattern.id} took ${elapsed}ms on a ${line.length}-character line`).toBeLessThan(500);
      }
    }
  });
});

describe('the added patterns take nothing away from the shared catalog (#135)', () => {
  it('the fixed-length azure and slack entries are the ones the shared catalog had', () => {
    const source = (id: string) => SHARED_PATTERNS.find((p) => p.id === id)!.regex.source;
    expect(source('azure')).toBe(
      /(?:AccountKey|SharedAccessKey|azure[_-]?(?:storage|key|account))\s*[=:]\s*[a-zA-Z0-9+/]{43}=/i.source,
    );
    expect(source('slack')).toBe(/xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}/.source);
  });

  it('the added patterns come after every shared pattern', () => {
    expect(CREDENTIAL_PATTERNS.slice(0, SHARED_PATTERNS.length)).toEqual(SHARED_PATTERNS);
    expect(CREDENTIAL_PATTERNS.slice(SHARED_PATTERNS.length)).toEqual(ADDED_PATTERNS);
  });

  const realAzure = azureKey(43, '=', 29);
  const realBot = botToken(24, 31);
  const realGhp = ghpToken();

  // `AccountKey=` and a long run that holds a placeholder word, written
  // directly before a real 44-character key. The open form reads from the
  // first name through the second and is set aside as a placeholder.
  const azureAfterPlaceholderRun = `${AZURE_NAME}=${body(30, 2)}${['exam', 'ple'].join('')}${body(30, 6)}${realAzure}`;
  // A three-group token whose 24-character tail ends in the prefix of the
  // real bot token written directly after it.
  const slackTail = (filler: string) =>
    `${USER}-${digits(10, 1)}-${digits(10, 2)}-${digits(10, 3)}-${filler}${realBot}`;
  const botAfterThreeGroupRun = slackTail(body(20, 8));
  const botAfterThreeGroupPlaceholder = slackTail(`${body(8, 8)}${['pla', 'ceholder'].join('')}x`);

  it('the open Azure form stops before a second key name, and matches the key after it from its own name', () => {
    const open = ADDED_PATTERNS.find((p) => p.id === 'azure-open')!;
    const run = azureAfterPlaceholderRun.slice(0, -realAzure.length);
    expect(open.regex.test(run)).toBe(false);
    const match = open.regex.exec(azureAfterPlaceholderRun)!;
    expect(match.index).toBe(run.length);
    expect(match[0]).toBe(realAzure);
  });

  it('the open Slack form stops before the prefix of a next token, and matches that token from its own start', () => {
    const open = ADDED_PATTERNS.find((p) => p.id === 'slack-open')!;
    for (const line of [botAfterThreeGroupRun, botAfterThreeGroupPlaceholder]) {
      const match = open.regex.exec(line)!;
      expect(match.index).toBe(line.length - realBot.length);
      expect(match[0]).toBe(realBot);
    }
  });

  it('a key of a new form directly after a run holding a placeholder word is reported too', () => {
    const storageKey = azureKey(86, '==', 41);
    const user = userToken(32, 47);
    const ghu = ghuToken(36, 53);
    const word = ['exam', 'ple'].join('');
    const lines = [
      `${AZURE_NAME}=${body(30, 2)}${word}${body(30, 6)}${storageKey}`,
      `${USER}-${digits(10, 1)}-${digits(10, 2)}-${digits(10, 3)}-${body(8, 8)}${word}${body(12, 4)}${user}`,
      `${GHU}${body(20, 2)}${word}${body(20, 6)}${ghu}`,
    ].map(quoted);
    expect(foundBy(scan, matchedValueOf, lines)).toEqual([
      { line: 1, patternId: 'azure-open', value: storageKey },
      { line: 2, patternId: 'slack-open', value: user },
      { line: 3, patternId: 'github-user-to-server', value: ghu },
    ]);
  });

  it('a match of an added pattern that runs on into a credential of the shared catalog is a finding beside it', () => {
    // The user token's secret reads on through `ghp`, as far as the `_`.
    const user = userToken(32, 47);
    const line = `${user}${realGhp}`;
    expect(foundBy(scan, matchedValueOf, [quoted(line)])).toEqual([
      { line: 1, patternId: 'slack-open', value: `${user}${GHP.slice(0, -1)}` },
      { line: 1, patternId: 'github-pat', value: realGhp },
    ]);
  });

  it('a bot token with a longer secret is one finding, under slack as before', () => {
    const bot = botToken(26, 43);
    expect(foundBy(scan, matchedValueOf, [quoted(bot)])).toEqual([
      { line: 1, patternId: 'slack', value: bot.slice(0, -2) },
    ]);
    expect(maskCredentials(quoted(bot)).includes(bot.slice(-6))).toBe(false);
  });

  it('a real Azure key directly after AccountKey= and a run holding a placeholder word is reported', () => {
    expect(foundBy(scan, matchedValueOf, [azureAfterPlaceholderRun])).toEqual([
      { line: 1, patternId: 'azure', value: realAzure },
    ]);
  });

  it('a real bot token directly after a three-group token whose tail ends in its prefix is reported', () => {
    for (const line of [botAfterThreeGroupRun, botAfterThreeGroupPlaceholder]) {
      expect(foundBy(scan, matchedValueOf, [line])).toEqual([{ line: 1, patternId: 'slack', value: realBot }]);
    }
  });

  // Lines that put a form of an added pattern against a credential the shared
  // catalog reports: glued before it, glued after it, spanning from one
  // credential to the next, and beside it.
  const hf = `${HF}${body(24, 37)}`;
  const accessKeyId = `${['AK', 'IA'].join('')}${body(16, 3, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')}`;
  const GLUED: string[] = [
    azureAfterPlaceholderRun,
    botAfterThreeGroupRun,
    botAfterThreeGroupPlaceholder,
    // A token whose open body takes the key name, then the placeholder run,
    // then the real key: the open Azure match overlaps both credentials.
    `${hf}${azureAfterPlaceholderRun}`,
    // An added match between two credentials of the shared catalog: the first
    // reads on into its prefix, and it reads on into the prefix of the second.
    `${hf}${userToken(32, 47)}${HF}${body(24, 59)}`,
    `${hf}${ghuToken(40, 61)}${HF}${body(24, 59)}`,
    // The same with a key the Azure run takes whole: the token in front reads
    // on into the key name, and the access key id is inside the Azure match.
    `${hf}${AZURE_NAME}=${body(60, 4)}${accessKeyId}==`,
    `${AZURE_NAME}=${body(60, 4)}${accessKeyId}==`,
    `${realGhp} ${azureAfterPlaceholderRun}`,
    // The open forms swallow the credential that follows them.
    `${ghuToken(36)}${realGhp}`,
    `${ghuToken(36)}${['exam', 'ple'].join('')}${realGhp}`,
    `${userToken(32)}${realGhp}`,
    `${userToken(24)}${['fa', 'ke'].join('')}${realBot}`,
    `${AZURE_NAME}=${body(60, 4)}${realGhp}${realAzure}`,
    `${squareToken(60)}${realGhp}`,
    `${squareToken(60)}${['dum', 'my'].join('')}_${realBot}`,
    // A credential of the shared catalog glued in front.
    `${realGhp}${ghuToken(36)}`,
    `${realBot}${body(8, 3)}`,
    `${realAzure}=`,
    `${realAzure}${azureKey(86, '==', 41)}`,
    // Side by side on one line.
    `${realAzure} ${azureKey(86, '==', 41)}`,
    `${realBot} ${userToken(32)}`,
    `${realGhp} ${ghuToken(40)} "${squareToken(60)}"`,
    `"${squareToken(64)}" ${realBot} ${azureAfterPlaceholderRun}`,
    // The fixed-length forms alone, and a plain line.
    realAzure,
    realBot,
    `${botToken(26, 43)}`,
    'no credential on this line',
  ];

  it('every finding of the shared catalog alone is a finding of the scan, on every glued line', async () => {
    const base = await sharedCatalogOnly();
    const lines = GLUED.map(quoted);
    const before = foundBy(base.scan, base.matchedValueOf, lines);
    const after = foundBy(scan, matchedValueOf, lines);
    // The lines are not vacuous: the shared catalog reports on most of them.
    expect(new Set(before.map((f) => f.line)).size).toBeGreaterThanOrEqual(GLUED.length - 1);
    const missing = before.filter((b) => !after.some((a) => a.line === b.line && a.patternId === b.patternId && a.value === b.value));
    expect(missing).toEqual([]);
    expect(after.length).toBeGreaterThan(before.length);
    // What is new is reported under an added pattern.
    const added = new Set(ADDED_PATTERNS.map((p) => p.id));
    const extra = after.filter((a) => !before.some((b) => a.line === b.line && a.patternId === b.patternId && a.value === b.value));
    expect(extra.filter((f) => !added.has(f.patternId))).toEqual([]);
  });

  it('a scanner that stops at the first pattern with a real match on a line stops where it did', async () => {
    // `scan-staged`, `verify` and the MCP env rule take the first pattern, in
    // list order, with a real match.
    const base = await sharedCatalogOnly();
    for (const line of GLUED) {
      const first = (patterns: typeof CREDENTIAL_PATTERNS) => {
        for (const pattern of patterns) {
          const match = findRealMatch(line, pattern);
          if (match) return { id: pattern.id, value: match[0], index: match.index };
        }
        return null;
      };
      const before = first(SHARED_PATTERNS);
      if (before) expect(first(CREDENTIAL_PATTERNS), line.length.toString()).toEqual(before);

      const vendorBefore = base.vendorMatchOf(line);
      const vendorAfter = vendorMatchOf(line);
      if (vendorBefore) {
        expect(vendorAfter?.pattern.id).toBe(vendorBefore.pattern.id);
        expect(vendorAfter?.match[0]).toBe(vendorBefore.match[0]);
        expect(vendorAfter?.match.index).toBe(vendorBefore.match.index);
      }
    }
  });

  it('the preview of a glued line keeps no character of a key the shared catalog reports', () => {
    for (const line of [azureAfterPlaceholderRun, botAfterThreeGroupRun, botAfterThreeGroupPlaceholder]) {
      const preview = maskCredentials(quoted(line));
      expect(preview.includes(realAzure.slice(-12, -1))).toBe(false);
      expect(preview.includes(realBot.slice(-12))).toBe(false);
    }
  });
});
