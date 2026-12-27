/**
 * No credential pattern is kept twice.
 *
 * The catalog the tool matches with is the one `@opena2a/credential-patterns`
 * exports, read when the tool starts, and then the credential formats its
 * pinned version does not match, `ADDED_PATTERNS` (src/added-patterns.ts). The
 * other patterns the package does not hold are in `LOCAL_PATTERNS`
 * (src/patterns.ts). These cases fail when a pattern of either list repeats a
 * pattern of the package, by id, by expression, or by matching the same
 * samples, and when a pattern of the package is not found by the scan.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { ADDED_PATTERNS, CREDENTIAL_PATTERNS, LOCAL_PATTERNS, SHARED_PATTERNS } from './patterns';
import { scan } from './scan';
import { ADDED_PATTERN_SAMPLES, LOCAL_PATTERN_SAMPLES, PACKAGE_PATTERN_SAMPLES } from './pattern-samples.test-support';

type PkgModule = typeof import('@opena2a/credential-patterns', { with: { 'resolution-mode': 'import' } });
type Pattern = { id: string; regex: RegExp };

/** The package, loaded here by `import()` and not through the tool. */
function loadPkg(): Promise<PkgModule> {
  return import('@opena2a/credential-patterns');
}

const ALL_SAMPLES: readonly string[] = [
  ...Object.values(PACKAGE_PATTERN_SAMPLES),
  ...Object.values(LOCAL_PATTERN_SAMPLES),
  ...Object.values(ADDED_PATTERN_SAMPLES),
];

/** Which of `samples` the pattern matches, as one comparable string. */
function matchedSet(pattern: Pattern, samples: readonly string[]): string {
  const regex = new RegExp(pattern.regex.source, pattern.regex.flags.replace('g', ''));
  return samples.map((s, i) => (regex.test(s) ? i : -1)).filter((i) => i >= 0).join(',');
}

/**
 * Every way a pattern of `local` repeats a pattern of `shared`: the same id,
 * the same expression, or the same set of matched samples. A local pattern
 * that matches no sample is listed too, since its comparison says nothing.
 */
function duplicates(local: readonly Pattern[], shared: readonly Pattern[], samples: readonly string[]): string[] {
  const found: string[] = [];
  const sharedSets = shared.map((p) => matchedSet(p, samples));
  for (const mine of local) {
    const mineSet = matchedSet(mine, samples);
    if (mineSet === '') found.push(`${mine.id}: matches no sample`);
    shared.forEach((theirs, i) => {
      if (mine.id === theirs.id) {
        found.push(`${mine.id}: the package holds a pattern with this id`);
      } else if (mine.regex.source === theirs.regex.source && mine.regex.flags === theirs.regex.flags) {
        found.push(`${mine.id}: the same expression as ${theirs.id} of the package`);
      } else if (mineSet !== '' && mineSet === sharedSets[i]) {
        found.push(`${mine.id}: matches the same samples as ${theirs.id} of the package`);
      }
    });
  }
  return found;
}

describe('no pattern is kept twice', () => {
  it('no local pattern has the id, the expression or the sample set of a package pattern', async () => {
    const pkg = await loadPkg();
    expect(LOCAL_PATTERNS.length).toBeGreaterThan(0);
    expect(duplicates(LOCAL_PATTERNS, pkg.CREDENTIAL_PATTERNS, ALL_SAMPLES)).toEqual([]);
  });

  it('no added pattern has the id, the expression or the sample set of a package pattern', async () => {
    const pkg = await loadPkg();
    expect(ADDED_PATTERNS.length).toBeGreaterThan(0);
    expect(Object.keys(ADDED_PATTERN_SAMPLES).sort()).toEqual(ADDED_PATTERNS.map((p) => p.id).sort());
    for (const p of ADDED_PATTERNS) expect(p.regex.test(ADDED_PATTERN_SAMPLES[p.id]), p.id).toBe(true);
    expect(duplicates(ADDED_PATTERNS, pkg.CREDENTIAL_PATTERNS, ALL_SAMPLES)).toEqual([]);
  });

  it('the check reports a hand-kept copy of the package list, which is what src/patterns.ts held', async () => {
    const pkg = await loadPkg();
    const copy = pkg.CREDENTIAL_PATTERNS.map((p) => ({ id: p.id, regex: new RegExp(p.regex.source, p.regex.flags) }));
    const found = duplicates(copy, pkg.CREDENTIAL_PATTERNS, ALL_SAMPLES);
    for (const p of pkg.CREDENTIAL_PATTERNS) {
      expect(found).toContain(`${p.id}: the package holds a pattern with this id`);
    }
  });

  it('the check reports a copy under another id, and a rewritten expression that matches the same samples', async () => {
    const pkg = await loadPkg();
    const theirs = pkg.CREDENTIAL_PATTERNS.find((p) => p.id === 'github-pat')!;
    const renamed = { id: 'gh-classic', regex: new RegExp(theirs.regex.source, theirs.regex.flags) };
    expect(duplicates([renamed], pkg.CREDENTIAL_PATTERNS, ALL_SAMPLES))
      .toEqual(['gh-classic: the same expression as github-pat of the package']);
    const rewritten = { id: 'gh-classic', regex: new RegExp(['gh', 'p_', '[0-9A-Za-z]{36,36}'].join('')) };
    expect(duplicates([rewritten], pkg.CREDENTIAL_PATTERNS, ALL_SAMPLES))
      .toEqual(['gh-classic: matches the same samples as github-pat of the package']);
  });

  it('local ids are unique, and each local pattern says in one line why it is local', () => {
    const ids = LOCAL_PATTERNS.map((p) => p.id);
    expect(ids).toEqual([...new Set(ids)]);
    for (const p of LOCAL_PATTERNS) {
      expect(p.why.trim(), p.id).not.toBe('');
      expect(p.why, p.id).not.toContain('\n');
      expect(Object.keys(LOCAL_PATTERN_SAMPLES), `no sample for ${p.id}`).toContain(p.id);
      expect(p.regex.test(LOCAL_PATTERN_SAMPLES[p.id]), p.id).toBe(true);
    }
    expect(Object.keys(LOCAL_PATTERN_SAMPLES).sort()).toEqual([...ids].sort());
  });

  it('src/patterns.ts writes out the local patterns and no other', () => {
    const source = fs.readFileSync(path.join(__dirname, 'patterns.ts'), 'utf8');
    // An entry of a pattern list, not the `regex: RegExp;` of an interface.
    const written = source.match(/^\s*regex: (?!RegExp;)/gm) ?? [];
    expect(written).toHaveLength(LOCAL_PATTERNS.length);
  });
});

describe('the catalog the tool uses is the package, read at run time', () => {
  it('CREDENTIAL_PATTERNS is the package list, same order, ids, expressions and names, then the added patterns', async () => {
    const pkg = await loadPkg();
    const shape = (p: PkgModule['CREDENTIAL_PATTERNS'][number]) =>
      ({ id: p.id, name: p.name, source: p.regex.source, flags: p.regex.flags, envPrefix: p.envPrefix, category: p.category });
    expect(SHARED_PATTERNS.map(shape)).toEqual(pkg.CREDENTIAL_PATTERNS.map(shape));
    expect(CREDENTIAL_PATTERNS.map(shape)).toEqual([...pkg.CREDENTIAL_PATTERNS, ...ADDED_PATTERNS].map(shape));
  });

  it('every package pattern has a sample, and its expression matches the sample', async () => {
    const pkg = await loadPkg();
    expect(Object.keys(PACKAGE_PATTERN_SAMPLES).sort()).toEqual(pkg.CREDENTIAL_PATTERNS.map((p) => p.id).sort());
    for (const p of pkg.CREDENTIAL_PATTERNS) {
      expect(matchedSet(p, [PACKAGE_PATTERN_SAMPLES[p.id]]), p.id).toBe('0');
    }
  });

  it('a sample of each package pattern is found by scan, under that pattern', async () => {
    const pkg = await loadPkg();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'package-patterns-'));
    try {
      for (const p of pkg.CREDENTIAL_PATTERNS) {
        fs.writeFileSync(path.join(dir, `${p.id}.js`), `const value = '${PACKAGE_PATTERN_SAMPLES[p.id]}';\n`);
      }
      const findings = scan(dir, { scanGlobal: false });
      const root = fs.realpathSync(dir);
      const found = new Set(findings.map((f) =>
        `${path.relative(root, fs.realpathSync(path.resolve(dir, f.file)))} ${f.patternId}`));
      const missing = pkg.CREDENTIAL_PATTERNS.map((p) => `${p.id}.js ${p.id}`).filter((want) => !found.has(want));
      expect(missing).toEqual([]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
