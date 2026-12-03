import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';

/**
 * `scan <dir>` lists a finding by its path from the shell's cwd. The scan
 * reports a file from the scan root, and that path was printed as it was, so
 * `scan test` listed `fixtures.ts:1` for a file at `test/fixtures.ts`, a path
 * that does not exist where the user ran the command (#410).
 *
 * The transcript and watcher modules are mocked and HOME is a scratch
 * directory, so the run reads only the project.
 */

vi.mock('../transcript', () => ({
  discoverTranscripts: () => [],
  scanTranscriptFile: () => ({ findings: [], redacted: '' }),
}));

vi.mock('../watch', () => ({ isWatchRunning: () => false }));

import { runScan } from './core';

// Assembled from parts so no line of this file reads as a credential.
const STRIPE_KEY = ['sk', '_live_', '51Q7bY2nR9vX4mL6pT8w', 'Z3cF5hJ1dG0sA7eU2iO4'].join('');

let root: string;
let home: string;
let project: string;
let savedHome: string | undefined;
let savedCwd: string;

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-cwd-paths-')));
  home = path.join(root, 'home');
  project = path.join(root, 'project');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(path.join(project, 'test'), { recursive: true });
  fs.writeFileSync(path.join(project, 'test', 'fixtures.ts'), `const key = '${STRIPE_KEY}';\n`);
  savedHome = process.env.HOME;
  process.env.HOME = home;
  savedCwd = process.cwd();
  process.chdir(project);
});

afterEach(() => {
  process.chdir(savedCwd);
  if (savedHome === undefined) delete process.env.HOME;
  else process.env.HOME = savedHome;
  vi.restoreAllMocks();
  fs.rmSync(root, { recursive: true, force: true });
});

async function scanOutput(target: string, options: Record<string, unknown> = {}): Promise<string[]> {
  const lines: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => { lines.push(args.join(' ')); });
  vi.spyOn(console, 'error').mockImplementation(() => {});
  await runScan(target, { includeTests: true, scanGlobal: false, ...options } as never);
  vi.restoreAllMocks();
  // Colour codes off, so the path can be read as printed.
  // eslint-disable-next-line no-control-regex
  return lines.map(l => l.replace(/\x1b\[[0-9;]*m/g, ''));
}

describe('scan lists a finding by its path from cwd', () => {
  it('names test/fixtures.ts:1 for `scan test`, not fixtures.ts:1', async () => {
    const out = await scanOutput('test');
    const located = out.filter(l => /fixtures\.ts:1\b/.test(l));
    expect(located.length, out.join('\n')).toBeGreaterThan(0);
    for (const line of located) {
      expect(line).toMatch(/(^|\s)test\/fixtures\.ts:1\b/);
    }
  });

  it('names the same path in the --explain view', async () => {
    const out = await scanOutput('test', { explain: true });
    const located = out.filter(l => /fixtures\.ts:1\b/.test(l));
    expect(located.length, out.join('\n')).toBeGreaterThan(0);
    for (const line of located) {
      expect(line).toMatch(/(^|\s)test\/fixtures\.ts:1\b/);
    }
  });

  it('names the same path when the scan root is cwd', async () => {
    const out = await scanOutput('.');
    expect(out.some(l => /(^|\s)test\/fixtures\.ts:1\b/.test(l)), out.join('\n')).toBe(true);
  });

  it('names the absolute path for a scan root outside cwd', async () => {
    process.chdir(home);
    const out = await scanOutput(path.join(project, 'test'));
    const abs = path.join(project, 'test', 'fixtures.ts').split(path.sep).join('/');
    expect(out.some(l => l.includes(`${abs}:1`)), out.join('\n')).toBe(true);
  });
});
