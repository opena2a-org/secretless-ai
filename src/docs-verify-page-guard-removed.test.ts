import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks, normalize } from './docs-pages.test-support';

/**
 * Section 10 of docs/use-cases/verify-reports-a-problem.md removes the guard
 * script, and then the deny patterns, and says for each what is left in
 * place. This test builds both states with the built CLI, in a temporary
 * project with its own temporary HOME, and holds the section to them:
 *
 * - With the guard script removed, the deny patterns are still in
 *   `.claude/settings.json`, where Claude Code applies them. The section has
 *   to give their count, as `"denyRuleCount": N`, the same number the file
 *   holds and `status --json` reports, and may not say that Claude Code is
 *   only asked not to read credential files.
 * - With the deny patterns removed, the settings still run the guard script.
 *
 * The lines of `status` the section shows for each state have to be printed
 * there. A verdict is compared without its count of observations, which on
 * the page includes a transcript of an earlier section.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const PAGE = path.join(REPO_ROOT, 'docs', 'use-cases', 'verify-reports-a-problem.md');
const describeIfBuilt = fs.existsSync(CLI_PATH) && process.platform !== 'win32' ? describe : describe.skip;
const WALK_TIMEOUT_MS = 180_000;

const HEADING = '## 10. ';
const GUARD_PART = '**The guard hook.**';
const DENY_PART = '**The deny patterns.**';
const HOOK_MISSING = '⚠ Claude Code hook not installed';
const HOOK_WITHOUT_COUNT = '  ✓ Claude Code hook installed (.claude/settings.json)';
const ONLY_ASKED = /\bonly asked\b/;
const COUNT = /"denyRuleCount": (\d+)/;

/** What the tool and the settings file say in one of the two states. */
interface State {
  /** The entries of `permissions.deny` in `.claude/settings.json`. */
  denyInFile: number;
  /** `denyRuleCount` of `status --json`. */
  denyReported: number | null;
  /** `hookWired` of `status --json`: the settings run a guard script that is there. */
  guardRuns: boolean;
  /** The output of `status`. */
  status: string;
}

/** A verdict without its count: `  Protected (3 observations need attention)` is `  Protected`. */
const withoutCount = (line: string): string => line.replace(/ \(\d+ [^)]*\)$/, '');

/** Everything in section 10 that the two states do not bear out; empty when the section holds. */
function sectionProblems(page: string, guardRemoved: State, denyRemoved: State): string[] {
  const { lines, blocks } = fencedBlocks(page);
  const from = lines.findIndex(l => l.startsWith(HEADING));
  if (from < 0) return [`no heading begins "${HEADING}"`];
  const after = lines.findIndex((l, i) => i > from && l.startsWith('## '));
  const to = after < 0 ? lines.length : after;
  const guardAt = lines.findIndex((l, i) => i > from && i < to && l.startsWith(GUARD_PART));
  const denyAt = lines.findIndex((l, i) => i > from && i < to && l.startsWith(DENY_PART));
  if (guardAt < 0 || denyAt < guardAt) return [`section 10 does not have "${GUARD_PART}" and then "${DENY_PART}"`];

  const fenced = new Set(blocks.flatMap(b => Array.from({ length: b.body.length + 2 }, (_, i) => b.start + i)));
  const prose = (start: number, end: number): string =>
    lines.filter((_, i) => i >= start && i < end && !fenced.has(i)).join('\n');
  const shown = (start: number, end: number): { at: number; text: string }[] =>
    blocks
      .filter(b => b.start > start && b.start < end && b.language !== 'bash')
      .flatMap(b => b.body.map((text, n) => ({ at: b.start + 1 + n, text })));
  const problems: string[] = [];

  // The guard script removed.
  const guardProse = prose(guardAt, denyAt);
  const named = guardProse.match(COUNT);
  if (guardRemoved.denyInFile > 0) {
    if (ONLY_ASKED.test(guardProse)) {
      problems.push(`the guard part says Claude Code is only asked, and .claude/settings.json still holds ${guardRemoved.denyInFile} deny patterns`);
    }
    if (!named) {
      problems.push(`the guard part does not give the deny patterns left in place, as "denyRuleCount": ${guardRemoved.denyInFile}`);
    } else if (Number(named[1]) !== guardRemoved.denyInFile || Number(named[1]) !== guardRemoved.denyReported) {
      problems.push(`the guard part gives ${named[1]} deny patterns: the file holds ${guardRemoved.denyInFile} and status --json reports ${guardRemoved.denyReported}`);
    }
  } else if (named) {
    problems.push(`the guard part gives ${named[1]} deny patterns, and .claude/settings.json holds none`);
  }
  const printedGuard = new Set(guardRemoved.status.split('\n').map(withoutCount));
  const missing = shown(guardAt, denyAt).filter(l => l.text.includes(HOOK_MISSING));
  if (missing.length === 0) problems.push(`the guard part shows no line of status with "${HOOK_MISSING}"`);
  for (const [n, line] of missing.entries()) {
    // The verdict that comes with the line is the next one shown that is not `...` or a rule.
    const verdict = shown(guardAt, denyAt).filter(l => l.at > line.at && /^ {2}[A-Z]/.test(l.text))[0];
    for (const l of n === 0 && verdict ? [line, verdict] : [line]) {
      if (!printedGuard.has(withoutCount(l.text))) {
        problems.push(`line ${l.at + 1}: with the guard script removed, status does not print "${l.text.trim()}". It printed:\n${guardRemoved.status}`);
      }
    }
  }

  // The deny patterns removed.
  const denyProse = prose(denyAt, to);
  if (/\bthe hook is in place\b/.test(denyProse) && !denyRemoved.guardRuns) {
    problems.push('the deny part says the hook is in place, and the settings do not run the guard script');
  }
  const printedDeny = new Set(denyRemoved.status.split('\n').map(withoutCount));
  const hookLine = shown(denyAt, to).find(l => l.text === HOOK_WITHOUT_COUNT);
  if (!hookLine) {
    problems.push(`the deny part does not show the line "${HOOK_WITHOUT_COUNT.trim()}"`);
  } else {
    const verdict = shown(denyAt, to).filter(l => l.at > hookLine.at && /^ {2}[A-Z]/.test(l.text))[0];
    for (const l of verdict ? [hookLine, verdict] : [hookLine]) {
      if (!printedDeny.has(withoutCount(l.text))) {
        problems.push(`line ${l.at + 1}: with the deny patterns removed, status does not print "${l.text.trim()}". It printed:\n${denyRemoved.status}`);
      }
    }
  }
  return problems;
}

describeIfBuilt('docs/use-cases/verify-reports-a-problem.md, section 10: what is left when the hook or the deny patterns are removed', () => {
  const page = fs.readFileSync(PAGE, 'utf-8');
  let root = '';
  let guardRemoved: State;
  let denyRemoved: State;

  beforeAll(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'slverify10-'));

    /** A project holding an empty `.claude/`, set up by `init`, changed by `undo`, and read. */
    const build = (name: string, undo: (project: string) => void): State => {
      const home = path.join(root, `home-${name}`);
      const project = path.join(root, `project-${name}`);
      fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
      fs.mkdirSync(path.join(project, '.claude'), { recursive: true });
      // Built from nothing, so no key variable or configuration of this
      // machine reaches a run. The OS keychain stays closed and no usage
      // event is sent.
      const env: NodeJS.ProcessEnv = {
        HOME: home,
        PATH: process.env.PATH ?? '',
        SHELL: '/bin/zsh',
        TMPDIR: root,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        SECRETLESS_OS_KEYCHAIN: 'off',
      };
      const run = (...args: string[]): string => {
        const { status, stdout, stderr } = spawnSync(process.execPath, [CLI_PATH, ...args], {
          cwd: project, env, encoding: 'utf-8', timeout: 30_000,
        });
        if (status !== 0) throw new Error(`\`secretless-ai ${args.join(' ')}\` exited ${status}:\n${stdout}${stderr}`);
        return stdout;
      };
      run('backend', 'set', 'local');
      run('init');
      undo(project);
      const settings = JSON.parse(fs.readFileSync(path.join(project, '.claude', 'settings.json'), 'utf-8'));
      const json = JSON.parse(run('status', '--json'));
      return {
        denyInFile: Array.isArray(settings.permissions?.deny) ? settings.permissions.deny.length : 0,
        denyReported: json.denyRuleCount ?? null,
        guardRuns: json.hookWired === true,
        status: normalize(run('status'), home),
      };
    };

    guardRemoved = build('guard', (project) => {
      fs.rmSync(path.join(project, '.claude', 'hooks', 'secretless-guard.sh'));
    });
    denyRemoved = build('deny', (project) => {
      const file = path.join(project, '.claude', 'settings.json');
      const settings = JSON.parse(fs.readFileSync(file, 'utf-8'));
      delete settings.permissions.deny;
      fs.writeFileSync(file, `${JSON.stringify(settings, null, 2)}\n`);
    });
  }, WALK_TIMEOUT_MS);

  afterAll(() => {
    if (root) fs.rmSync(root, { recursive: true, force: true });
  });

  it('removing the guard script leaves the deny patterns in .claude/settings.json', () => {
    expect(guardRemoved.denyInFile).toBeGreaterThan(0);
    expect(guardRemoved.denyReported).toBe(guardRemoved.denyInFile);
    expect(guardRemoved.guardRuns).toBe(false);
  });

  it('removing the deny patterns leaves the settings running the guard script', () => {
    expect(denyRemoved.denyInFile).toBe(0);
    expect(denyRemoved.guardRuns).toBe(true);
  });

  it('the section says what is left in each state, and shows the lines status prints there', () => {
    expect(sectionProblems(page, guardRemoved, denyRemoved)).toEqual([]);
  });

  it('a section that says Claude Code is only asked, with the deny patterns in place, is reported', () => {
    const lines = page.split('\n');
    const at = lines.findIndex(l => COUNT.test(l) && !l.startsWith(' '));
    expect(at, 'the page has a line of prose that gives the count').toBeGreaterThan(-1);
    lines[at] = 'Without the hook, Claude Code is only asked not to read credential files. Put it back:';
    const problems = sectionProblems(lines.join('\n'), guardRemoved, denyRemoved);
    expect(problems).toHaveLength(2);
    expect(problems[0]).toContain('only asked');
    expect(problems[1]).toContain(`"denyRuleCount": ${guardRemoved.denyInFile}`);
  });

  it('a count that is not the one the file holds is reported', () => {
    const wrong = page.replace(COUNT, `"denyRuleCount": ${guardRemoved.denyInFile + 1}`);
    expect(sectionProblems(wrong, guardRemoved, denyRemoved)).toEqual([
      `the guard part gives ${guardRemoved.denyInFile + 1} deny patterns: the file holds ${guardRemoved.denyInFile} and status --json reports ${guardRemoved.denyReported}`,
    ]);
  });

  it('a line of status the tool does not print in that state is reported', () => {
    const wrong = page.replace(HOOK_WITHOUT_COUNT, `${HOOK_WITHOUT_COUNT.slice(0, -1)} — 1 deny pattern)`);
    expect(sectionProblems(wrong, guardRemoved, denyRemoved)).toEqual([
      `the deny part does not show the line "${HOOK_WITHOUT_COUNT.trim()}"`,
    ]);
  });
});
