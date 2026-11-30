import { describe, it, expect, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { headlineText } from './commands/core';

/**
 * The headline above the findings counts every finding, so it agrees with the
 * findings listed under it. With 3 critical of 7 it read `3 critical
 * credentials exposed` over 7 findings (#410).
 */

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');
const itIfBuilt = fs.existsSync(CLI_PATH) ? it : it.skip;

// Joined at run time so that no source line has the shape of a provider token.
const PAT = ['gh', 'p_', 'R1T2Y3U4I5O6P7A8S9D0F1G2H3J4K5L6Z7X8'].join('');

const made: string[] = [];

function tmp(prefix: string): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  made.push(dir);
  return dir;
}

afterEach(() => {
  while (made.length) fs.rmSync(made.pop()!, { recursive: true, force: true });
});

function scan(dir: string) {
  const res = spawnSync(process.execPath, [CLI_PATH, 'scan', dir], {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
    cwd: os.tmpdir(),
    // A temporary HOME: the home-directory files a scan also reads are absent
    // there, so the tree is the whole result.
    env: { ...process.env, HOME: tmp('scan-headline-home-'), OPENA2A_TELEMETRY: 'off', NO_COLOR: '1' },
  });
  return { status: res.status, out: `${res.stdout}${res.stderr}` };
}

describe('headlineText', () => {
  it('leads with the total and labels the critical part when only some are critical', () => {
    expect(headlineText(7, 3)).toBe('7 credentials found, 3 critical');
    expect(headlineText(2, 1)).toBe('2 credentials found, 1 critical');
  });

  it('says every finding is critical when they all are', () => {
    expect(headlineText(4, 4)).toBe('4 critical credentials exposed');
    expect(headlineText(1, 1)).toBe('1 critical credential exposed');
  });

  it('gives the total alone when none is critical', () => {
    expect(headlineText(3, 0)).toBe('3 credentials found');
    expect(headlineText(1, 0)).toBe('1 credential found');
  });
});

describe('scan headline', () => {
  itIfBuilt('counts every finding when some are critical and some high', () => {
    const dir = tmp('scan-headline-');
    // A config file scores critical, source code high.
    fs.writeFileSync(path.join(dir, '.env'), `GITHUB_TOKEN=${PAT}\n`);
    fs.writeFileSync(path.join(dir, 'a.js'), `const token = "${PAT}";\n`);
    fs.writeFileSync(path.join(dir, 'b.js'), `const token = "${PAT}";\n`);

    const res = scan(dir);
    expect(res.status).toBe(1);
    expect(res.out).toContain('3 credentials found, 1 critical');
    expect(res.out).toContain('1 critical  2 high');
    expect(res.out).not.toMatch(/critical credentials? exposed/);
    expect(res.out.match(/^ {2}│ (CRITICAL|HIGH) /gm)).toHaveLength(3);
  });
});
