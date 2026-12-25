import { describe, it, expect, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * A comment that says "example" on the line of a real-format token does not
 * hide the token: `scan` reports it and exits 1. Whether a match is a
 * placeholder rests on the matched value only, so a value that is itself a
 * placeholder is still hidden and the scan exits 0.
 */

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');
const itIfBuilt = fs.existsSync(CLI_PATH) ? it : it.skip;

// Joined at run time so that no source line has the shape of a provider token.
const PAT = ['gh', 'p_', 'R1T2Y3U4I5O6P7A8S9D0F1G2H3J4K5L6Z7X8'].join('');
const PLACEHOLDER = ['gh', 'p_', 'EXAMPLE', 'R1T2Y3U4I5O6P7A8S9D0F1G2H3J4K'].join('');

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
    env: { ...process.env, HOME: tmp('scan-example-home-'), OPENA2A_TELEMETRY: 'off', NO_COLOR: '1' },
  });
  return { status: res.status, out: `${res.stdout}${res.stderr}` };
}

function tree(line: string): string {
  const dir = tmp('scan-example-comment-');
  fs.writeFileSync(path.join(dir, 'config.js'), `${line}\n`);
  return dir;
}

describe('scan with an "example" comment on the line', () => {
  itIfBuilt.each([
    ['a trailing // comment', `const token = "${PAT}"; // example`],
    ['a # comment', `token = "${PAT}"  # example`],
    ['a block comment', `/* example ${PAT} */`],
    ['a JSDoc line', ` * example: ${PAT}`],
  ])('reports a real-format token and exits 1: %s', (_label, line) => {
    const res = scan(tree(line));
    expect(res.status).toBe(1);
    expect(res.out).toContain('GitHub Token');
  });

  itIfBuilt('still hides a placeholder value and exits 0', () => {
    const res = scan(tree(`const token = "${PLACEHOLDER}"; // example`));
    expect(res.status).toBe(0);
    expect(res.out).not.toContain('GitHub Token');
  });
});
