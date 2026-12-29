import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

/**
 * A recorded run keeps the version it was recorded with. A release changes
 * the version in package.json; it does not change which build printed an
 * output that a page already shows. These tests hold a run that carries its
 * own date to a version that existed on that date.
 */

const ROOT = path.resolve(__dirname, '..');
const read = (rel: string): string => fs.readFileSync(path.join(ROOT, rel), 'utf8');

const INSTALL = 'docs/install.md';
const STORAGE_CAPTURE = 'docs/captures/storage-backends.txt';

/** Every `.md` file under docs/, as a path from the repository root. */
function pages(dir = 'docs'): string[] {
  return fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true }).flatMap(entry => {
    const rel = path.posix.join(dir, entry.name);
    if (entry.isDirectory()) return pages(rel);
    return entry.name.endsWith('.md') ? [rel] : [];
  });
}

/** The bodies of the fenced blocks of a page. */
function fenced(text: string): string[] {
  const blocks: string[] = [];
  let open: string[] | null = null;
  for (const line of text.split('\n')) {
    if (line.trim().startsWith('```')) {
      if (open) blocks.push(open.join('\n'));
      open = open ? null : [];
    } else if (open) {
      open.push(line);
    }
  }
  return blocks;
}

/** The date each dated changelog heading gives its version, as YYYY-MM-DD. */
function releaseDates(changelog: string): Map<string, string> {
  return new Map([...changelog.matchAll(/^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})$/gm)].map(m => [m[1], m[2]]));
}

/**
 * The versions a block names that the changelog dates after the day the
 * block's own UTC timestamp gives. A block with no timestamp names none.
 */
function versionsNewerThanTheRun(block: string, dates: Map<string, string>): string[] {
  const stamp = block.match(/\b(\d{4})(\d{2})(\d{2})T\d{6}Z\b/);
  if (!stamp) return [];
  const ranOn = `${stamp[1]}-${stamp[2]}-${stamp[3]}`;
  const named = new Set([...block.matchAll(/(?<![\d.])\d+\.\d+\.\d+(?![\d.])/g)].map(m => m[0]));
  return [...named].filter(version => (dates.get(version) ?? '') > ranOn);
}

describe('a recorded run on a docs page', () => {
  it('names no version the changelog dates after the day the run carries', () => {
    const dates = releaseDates(read('CHANGELOG.md'));
    const dated: string[] = [];
    for (const page of pages()) {
      for (const block of fenced(read(page))) {
        if (!/\b\d{8}T\d{6}Z\b/.test(block)) continue;
        dated.push(page);
        expect(versionsNewerThanTheRun(block, dates), `${page}: a block run on the day its timestamp gives names a version released later`).toEqual([]);
      }
    }
    // The upgrade run of the install page carries the timestamp of the copy it kept.
    expect(dated).toContain(INSTALL);
  });

  it('finds a version dated after the run, and leaves a run with no date or an undated version alone', () => {
    const dates = releaseDates(['## [Unreleased]', '## [0.24.0] - 2026-12-28', '## [0.23.0] - 2026-08-19'].join('\n\n'));
    const run = (version: string) => [`  Secretless v${version}`, '  previous copy: ~/.secretless-ai/replaced/20261214T024904Z-secretless-guard.sh'].join('\n');
    expect(versionsNewerThanTheRun(run('0.24.0'), dates)).toEqual(['0.24.0']);
    expect(versionsNewerThanTheRun(run('0.23.0'), dates)).toEqual([]);
    // 0.23.1 has no heading: a build from source between two releases.
    expect(versionsNewerThanTheRun(run('0.23.1'), dates)).toEqual([]);
    expect(versionsNewerThanTheRun('  Secretless v0.24.0', dates)).toEqual([]);
  });

  it('the upgrade run of the install page shows the build its lead sentence names', () => {
    const page = read(INSTALL);
    const lead = page.match(/running `init` from the build of this repository \((\d+\.\d+\.\d+)\)/);
    expect(lead, `${INSTALL} says which build ran the second init`).not.toBeNull();
    const build = lead![1];

    const blocks = fenced(page);
    const banners = blocks.flatMap(block => [...block.matchAll(/^ {2}Secretless v(\S+)$/gm)].map(m => m[1]));
    expect(banners.length).toBeGreaterThanOrEqual(2);
    expect([...new Set(banners)]).toEqual([build]);

    const guardRows = blocks.flatMap(block => [...block.matchAll(/the (?:guard|one) secretless-ai (\d+\.\d+\.\d+) writes/g)].map(m => m[1]));
    expect(guardRows.length).toBeGreaterThanOrEqual(2);
    expect([...new Set(guardRows)]).toEqual([build]);
  });
});

describe('the storage backends capture', () => {
  /** The version the first line says the run used, and the address the run gave its Vault stand-in. */
  function versionAndAddress(capture: string): { version: string | undefined; address: string | undefined } {
    return {
      version: capture.split('\n')[0].match(/^Secretless v(\d+\.\d+\.\d+),/)?.[1],
      address: capture.match(/VAULT_ADDR is (http:\/\/127\.0\.0\.1:\d+)/)?.[1],
    };
  }

  it('names the version of the run whose address it shows', () => {
    // The port was picked when the run started, so it marks which run the
    // file holds. That run used a build that read 0.23.1. A new run gets a
    // new port: record the whole file again and change both values here.
    expect(versionAndAddress(read(STORAGE_CAPTURE))).toEqual({ version: '0.23.1', address: 'http://127.0.0.1:59368' });
  });

  it('reads the version from the first line alone and the address from the text under it', () => {
    const capture = ['Secretless v1.2.3, built from this tree.', '', 'From part 4 on, VAULT_ADDR is http://127.0.0.1:4321 and VAULT_TOKEN is made at run time.', '  Secretless v9.9.9,'].join('\n');
    expect(versionAndAddress(capture)).toEqual({ version: '1.2.3', address: 'http://127.0.0.1:4321' });
    expect(versionAndAddress('no label')).toEqual({ version: undefined, address: undefined });
  });
});
