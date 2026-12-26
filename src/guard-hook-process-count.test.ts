import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFile, execSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { init } from './init';

// A user's agent runs the guard hook before every command, so each program the
// hook starts is paid on every tool call. This test holds the number of
// programs one call starts. It counts processes, not milliseconds, so it does
// not depend on how busy the machine is.
//
// scripts/measure-guard-hook.mjs does the counting: it puts a folder of
// wrappers on the hook's PATH, one per program the hook may call, and each
// wrapper writes its name down before it runs the real program. The test runs
// it over one command in four of fixtures/guard-corpus.txt, on the hook init
// writes, with python3 and without.
//
// Measured on that sample when the bounds were set: a median of 7 programs per
// call with python3 (cat once, python3 five times, and one more for a command
// a rule has to quote) and 5 without. Before the hook stopped starting grep
// for a text that cannot match a rule, the median was 29 with python3. The
// bounds are the measured medians plus one.
//
// A change that makes the hook start more programs per call fails here. Look
// for a program started for every command, and start it only for a command
// that needs it; raise a bound only for a rule that cannot be checked
// otherwise, and say so in the change.
const MEDIAN_BOUND_WITH_PYTHON3 = 8;
const MEDIAN_BOUND_WITHOUT_PYTHON3 = 6;

const SCRIPT = path.join(__dirname, '..', 'scripts', 'measure-guard-hook.mjs');

const hasPython3 = (() => {
  try { execSync('command -v python3', { stdio: 'ignore' }); return true; } catch { return false; }
})();

interface Counts { calls: number; python3: boolean; medianChildren: number; maxChildren: number }

function measure(hook: string, extra: string[]): Promise<Counts> {
  return new Promise((resolve, reject) => {
    execFile(
      process.execPath,
      [SCRIPT, '--hook', hook, '--counts-only', '--json', '--every', '4', '--jobs', '4', ...extra],
      { encoding: 'utf-8', maxBuffer: 1 << 20 },
      (error, stdout, stderr) => {
        if (error) reject(new Error(`measure-guard-hook failed: ${stderr || error.message}`));
        else resolve(JSON.parse(stdout) as Counts);
      },
    );
  });
}

describe('programs the guard hook starts per call', () => {
  let dir = '';
  let hook = '';

  beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-guard-count-'));
    init(dir);
    hook = path.join(dir, '.claude', 'hooks', 'secretless-guard.sh');
  });

  afterAll(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  (hasPython3 ? it : it.skip)('with python3, the median stays at the measured figure plus one', { timeout: 300_000 }, async () => {
    const counts = await measure(hook, []);
    expect(counts.python3, 'python3 must be on the PATH of this run').toBe(true);
    expect(counts.calls).toBeGreaterThanOrEqual(150);
    // A count of zero would mean the wrappers were not reached.
    expect(counts.medianChildren).toBeGreaterThanOrEqual(1);
    expect(
      counts.medianChildren,
      'the guard hook starts more programs per call than it did; see the comment at the top of this file',
    ).toBeLessThanOrEqual(MEDIAN_BOUND_WITH_PYTHON3);
  });

  it('without python3, the median stays at the measured figure plus one', { timeout: 300_000 }, async () => {
    const counts = await measure(hook, ['--no-python']);
    expect(counts.python3, 'python3 must not be on the PATH of this run').toBe(false);
    expect(counts.calls).toBeGreaterThanOrEqual(150);
    expect(counts.medianChildren).toBeGreaterThanOrEqual(1);
    expect(
      counts.medianChildren,
      'the guard hook starts more programs per call than it did; see the comment at the top of this file',
    ).toBeLessThanOrEqual(MEDIAN_BOUND_WITHOUT_PYTHON3);
  });
});
