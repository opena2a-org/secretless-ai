import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks, normalize } from './docs-pages.test-support';
import { shellQuote } from './env';

/**
 * docs/first-run-checklist.md gives a new user the checks to run after `init`
 * and the line that confirms each one. This test walks the page: it runs `init`
 * and then each command the page shows, as the page writes it, against the
 * built CLI in a fresh project under a temporary HOME, and holds the output to
 * the lines the page shows for it.
 *
 * The page carries an HTML comment above each output block that shows a check
 * confirming:
 *
 *     <!-- check: status in a project holding .cursor/ -->
 *
 * `status` is the command: the one line of the section's bash blocks that
 * begins `secretless-ai status`. The project holds `.claude/` unless the
 * comment names another directory. Every line of the block has to be in the
 * output, or only its last one when the comment ends with `, last line`, for a
 * block whose other lines name the machine it was captured on. A sentence that
 * begins "The line that confirms this step is" is held to the output too, and
 * so is the section's exit code.
 *
 * The blocks under "If it does not confirm" are not run here.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const PAGE = path.join(REPO_ROOT, 'docs', 'first-run-checklist.md');
const describeIfBuilt = fs.existsSync(CLI_PATH) && process.platform !== 'win32' ? describe : describe.skip;
const WALK_TIMEOUT_MS = 180_000;

interface NotRun { check: string; reason: string }

/**
 * The checks a test cannot run, because they need a Claude Code session, an OS
 * keychain or a terminal. `check` is the name in the page's comment and
 * `reason` is one sentence. Every check on the page runs today.
 */
const NOT_RUN: NotRun[] = [];

/** What a check needs that the page describes in prose: a command before it, and what is typed. */
const NEEDS: Record<string, { before: string; stdin: string }> = {
  // The page's own setup for step 4 with the keychain off, and a plain five-letter word.
  'secret set': { before: 'secretless-ai backend set local', stdin: 'plain\n' },
};

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

/** A line of the page, by its 0-based number. */
interface PageLine { at: number; text: string }

interface Check {
  /** The name in the page's comment, such as `status in a project holding .claude/`. */
  name: string;
  /** The words of the command it names, such as `secret set`. */
  verb: string;
  command: string;
  projectDir: string;
  confirming: PageLine[];
}

interface Section {
  heading: string;
  checks: Check[];
  /** The text the section's "The line that confirms this step is" sentence quotes. */
  quoted: PageLine[];
  exitCode: number | null;
}

const MARKER = /^<!-- check: ((.+?)(?: in a project holding (\.[a-z]+)\/)?)(, last line)? -->$/;

/** The sections of the page that show a command or a check, and what is wrong with their layout. */
function readPage(page: string): { sections: Section[]; problems: string[] } {
  const { lines, blocks } = fencedBlocks(page);
  const fenced = new Set(blocks.flatMap(b => Array.from({ length: b.body.length + 2 }, (_, i) => b.start + i)));
  const prose = lines.map((text, at) => ({ at, text })).filter(l => !fenced.has(l.at));
  const headings = prose.filter(l => l.text.startsWith('## '));
  const sections: Section[] = [];
  const problems: string[] = [];

  headings.forEach(({ at: from, text: heading }, i) => {
    const to = headings[i + 1]?.at ?? lines.length;
    const text = prose.filter(l => l.at > from && l.at < to);
    const inside = blocks.filter(b => b.start > from && b.start < to);
    const commands = inside.filter(b => b.language === 'bash').flatMap(b => b.body).filter(l => l.trim() !== '');
    const outputs = inside.filter(b => b.language !== 'bash');
    const markers = text.filter(l => l.text.startsWith('<!-- check:'));
    if (!/^## \d+\. /.test(heading) && commands.length === 0 && markers.length === 0) return;

    const unconfirmed = text.find(l => l.text.startsWith('If it does not confirm'))?.at ?? to;
    const marked = new Set<number>();
    const checks: Check[] = [];
    for (const { at, text: comment } of markers) {
      const m = comment.match(MARKER);
      const block = outputs.find(b => b.start > at);
      if (!m || !block || lines.slice(at + 1, block.start).some(l => l.trim() !== '')) {
        problems.push(`line ${at + 1}: \`${comment}\` is not a check comment directly above an output block`);
        continue;
      }
      const [, name, verb, projectDir = '.claude', lastLine] = m;
      const named = commands.filter(c => `${c} `.startsWith(`secretless-ai ${verb} `));
      if (named.length !== 1) {
        problems.push(`line ${at + 1}: ${named.length} commands under "${heading}" begin \`secretless-ai ${verb}\`, not one`);
        continue;
      }
      const shown = block.body.map((l, n) => ({ at: block.start + 1 + n, text: l })).filter(l => l.text.trim() !== '');
      if (shown.length === 0) problems.push(`line ${block.start + 1}: no confirming line for \`${name}\``);
      marked.add(block.start);
      checks.push({ name, verb, command: named[0], projectDir, confirming: lastLine ? shown.slice(-1) : shown });
    }

    if (commands.length === 0) problems.push(`"${heading}" shows no command to run`);
    for (const command of commands) {
      if (!checks.some(c => c.command === command)) {
        problems.push(`\`${command}\` is neither run nor listed: no check comment names it`);
      }
    }
    for (const block of outputs) {
      if (block.start < unconfirmed && !marked.has(block.start)) {
        problems.push(`line ${block.start + 1}: the output block is neither run nor listed: no check comment above it`);
      }
    }

    const confirmed = text.filter(l => l.at < unconfirmed);
    const quoted = confirmed
      .filter(l => /^The lines? that confirms? this step /.test(l.text))
      .flatMap(l => [...l.text.split('Exit code:')[0].matchAll(/`([^`]+)`/g)].map(m => ({ at: l.at, text: m[1] })));
    const exit = confirmed.map(l => l.text.match(/Exit code: (?:the command's own, here )?(\d+)/)).find(m => m);
    sections.push({ heading, checks, quoted, exitCode: exit ? Number(exit[1]) : null });
  });

  const names = sections.flatMap(s => s.checks.map(c => c.name));
  for (const name of new Set(names.filter((n, i) => names.indexOf(n) !== i))) {
    problems.push(`two check comments name \`${name}\``);
  }
  return { sections, problems };
}

// ---------------------------------------------------------------------------
// Comparing the page with the runs
// ---------------------------------------------------------------------------

interface Run { status: number | null; output: string }

/** Everything on the page that the runs do not bear out; empty when the page holds. */
function pageProblems(page: string, runs: Map<string, Run>, notRun: NotRun[]): string[] {
  const { sections, problems } = readPage(page);
  const listed = new Set(notRun.map(n => n.check));

  for (const { heading, checks, quoted, exitCode } of sections) {
    const outputs: string[] = [];
    for (const { name, confirming } of checks) {
      if (listed.has(name)) continue;
      const run = runs.get(name);
      if (!run) {
        problems.push(`\`${name}\` is neither run nor listed`);
        continue;
      }
      outputs.push(run.output);
      const printed = new Set(run.output.split('\n'));
      for (const line of confirming) {
        if (!printed.has(line.text)) {
          problems.push(`line ${line.at + 1}: \`${name}\` does not print "${line.text.trim()}". It printed:\n${run.output}`);
        }
      }
      if (run.status !== exitCode) {
        problems.push(`"${heading}" gives exit code ${exitCode}; \`${name}\` exited ${run.status}`);
      }
    }
    if (outputs.length < checks.length) continue;
    for (const { at, text } of quoted) {
      if (!outputs.some(o => o.includes(text))) {
        problems.push(`line ${at + 1}: no check under "${heading}" prints "${text}"`);
      }
    }
  }

  const names = new Set(sections.flatMap(s => s.checks.map(c => c.name)));
  for (const { check, reason } of notRun) {
    if (!names.has(check)) problems.push(`\`${check}\` is listed as not run but is no longer on the page`);
    if (reason.trim() === '') problems.push(`\`${check}\` is listed as not run without a reason`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Running the checks
// ---------------------------------------------------------------------------

/** Run each check that is not listed, in the page's order, in one temporary HOME under `root`. */
function walkPage(page: string, root: string, notRun: NotRun[]): Map<string, Run> {
  const home = path.join(root, 'home');
  const bin = path.join(root, 'bin');
  fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
  fs.mkdirSync(bin);
  // The page's commands name `secretless-ai`, as a global install does.
  fs.writeFileSync(
    path.join(bin, 'secretless-ai'),
    `#!/bin/sh\nexec ${shellQuote(process.execPath)} ${shellQuote(CLI_PATH)} "$@"\n`,
    { mode: 0o755 },
  );
  // The page was captured on macOS, where the default store is the keychain
  // and `status` counts the biometric session. Naming the keychain in the
  // config gives the same count on Linux; SECRETLESS_OS_KEYCHAIN=off keeps
  // both from opening one.
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), JSON.stringify({ backend: 'keychain' }));

  // Built from nothing, so no key variable, vault address or configuration
  // directory of this machine reaches a check: each one falls under HOME.
  const env: NodeJS.ProcessEnv = {
    HOME: home,
    PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
    SHELL: '/bin/zsh',
    TMPDIR: root,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    SECRETLESS_OS_KEYCHAIN: 'off',
  };
  const outFile = path.join(root, 'output');
  // stdout and stderr share one file, so their order is the terminal's. `exec`
  // makes the CLI the child itself, which is what the timeout ends.
  const run = (command: string, cwd: string, stdin = ''): Run => {
    const fd = fs.openSync(outFile, 'w');
    try {
      const { status } = spawnSync('/bin/sh', ['-c', `exec ${command}`], {
        cwd, env, input: stdin, stdio: ['pipe', fd, fd], timeout: 30_000,
      });
      return { status, output: normalize(fs.readFileSync(outFile, 'utf-8'), home) };
    } finally {
      fs.closeSync(fd);
    }
  };
  const setUp = (command: string, cwd: string): void => {
    const { status, output } = run(command, cwd);
    if (status !== 0) throw new Error(`\`${command}\` exited ${status}:\n${output}`);
  };

  const listed = new Set(notRun.map(n => n.check));
  const projects = new Map<string, string>();
  const runs = new Map<string, Run>();
  for (const { name, verb, command, projectDir } of readPage(page).sections.flatMap(s => s.checks)) {
    if (listed.has(name)) continue;
    let project = projects.get(projectDir);
    if (!project) {
      project = path.join(root, `project-${projects.size + 1}`);
      fs.mkdirSync(path.join(project, projectDir), { recursive: true });
      setUp('secretless-ai init', project);
      projects.set(projectDir, project);
    }
    const needs = NEEDS[verb];
    if (needs) setUp(needs.before, project);
    runs.set(name, run(command, project, needs?.stdin));
  }
  return runs;
}

describeIfBuilt('docs/first-run-checklist.md', () => {
  const page = fs.readFileSync(PAGE, 'utf-8');
  const { sections } = readPage(page);
  const checks = sections.flatMap(s => s.checks);
  let root = '';
  let runs = new Map<string, Run>();

  beforeAll(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'slfirst-'));
    runs = walkPage(page, root, NOT_RUN);
  }, WALK_TIMEOUT_MS);

  afterAll(() => {
    if (root) fs.rmSync(root, { recursive: true, force: true });
  });

  /** The page with line `at` (0-based) replaced, or removed when `text` is null. */
  const withLine = (at: number, text: string | null): string => {
    const lines = page.split('\n');
    lines.splice(at, 1, ...(text === null ? [] : [text]));
    return lines.join('\n');
  };
  const lineOf = (text: string): number => {
    const at = page.split('\n').indexOf(text);
    expect(at, `the page has the line "${text}"`).toBeGreaterThan(-1);
    return at;
  };

  it('each check prints the lines the page shows and exits with the code it gives', () => {
    expect(checks.length).toBeGreaterThan(0);
    expect(pageProblems(page, runs, NOT_RUN)).toEqual([]);
  });

  it('fails when any one confirming line on the page is changed', () => {
    for (const { name, confirming } of checks) {
      if (NOT_RUN.some(n => n.check === name)) continue;
      for (const { at, text } of confirming) {
        const problems = pageProblems(withLine(at, `${text} changed`), runs, NOT_RUN);
        expect(problems.join('\n'), `line ${at + 1}`).toContain(`line ${at + 1}: \`${name}\` does not print`);
      }
    }
    const quoted = sections.flatMap(s => s.quoted);
    expect(quoted.length).toBeGreaterThan(0);
    for (const { at, text } of quoted) {
      const changed = page.split('\n')[at].replace(`\`${text}\``, `\`${text} changed\``);
      expect(pageProblems(withLine(at, changed), runs, NOT_RUN).join('\n')).toContain(`prints "${text} changed"`);
    }
  });

  it('fails when a check on the page is neither run nor listed', () => {
    // A command and a step added without a comment, a comment removed, and a check nothing ran.
    const scan = lineOf('secretless-ai scan');
    expect(pageProblems(withLine(scan, 'secretless-ai scan\nsecretless-ai backend'), runs, NOT_RUN))
      .toEqual([expect.stringContaining('`secretless-ai backend` is neither run nor listed')]);
    expect(pageProblems(`${page}\n## 7. Another check\n`, runs, NOT_RUN))
      .toContainEqual(expect.stringContaining('"## 7. Another check" shows no command'));
    expect(pageProblems(withLine(lineOf('<!-- check: status in a project holding .cursor/ -->'), null), runs, NOT_RUN))
      .toEqual([expect.stringContaining('the output block is neither run nor listed')]);
    const without = new Map([...runs].filter(([name]) => name !== 'scan'));
    expect(pageProblems(page, without, NOT_RUN)).toEqual(['`scan` is neither run nor listed']);
  });

  it('accepts a check listed with a reason, and fails when a listed check is no longer on the page', () => {
    const without = new Map([...runs].filter(([name]) => name !== 'scan'));
    const listed = (check: string, reason: string): NotRun[] => [...NOT_RUN, { check, reason }];
    expect(pageProblems(page, without, listed('scan', 'It needs a terminal.'))).toEqual([]);
    expect(pageProblems(page, without, listed('scan', ''))).toEqual(['`scan` is listed as not run without a reason']);
    expect(pageProblems(page, runs, listed('warm', 'It needs an OS keychain.')))
      .toEqual(['`warm` is listed as not run but is no longer on the page']);
  });
});
