import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks, normalize } from './docs-pages.test-support';
import { shellQuote } from './env';

/**
 * docs/first-run-checklist.md gives, under "If it does not confirm" in each
 * step, the line a check prints when something is wrong and the page to open
 * next. first-run-checklist.test.ts holds the confirming half of the page to
 * the tool; this test holds the other half.
 *
 * The page carries an HTML comment above each output block that shows a check
 * not confirming:
 *
 *     <!-- does not confirm: status, init was not run -->
 *
 * `status` is the command: the one line of the section's bash blocks that
 * begins `secretless-ai status`. The words after the comma name the state, and
 * STATES below builds it, in a new temporary project with its own temporary
 * HOME. The command is then run there against the built CLI, as the page
 * writes it, and every line of the block has to be in its output. The lines
 * are read from the page; this file keeps no copy of them.
 *
 * The first line of prose under the block names the page to open next, as
 * `See [title](file.md#heading)`. That file has to exist.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const DOCS = path.join(REPO_ROOT, 'docs');
const PAGE = path.join(DOCS, 'first-run-checklist.md');
const describeIfBuilt = fs.existsSync(CLI_PATH) && process.platform !== 'win32' ? describe : describe.skip;
const WALK_TIMEOUT_MS = 180_000;

interface NotRun { check: string; reason: string }

/**
 * The checks that cannot be run where the test is running. `check` is the name
 * in the page's comment and `reason` is one sentence.
 */
const NOT_RUN: NotRun[] = process.platform === 'darwin' ? [] : [{
  check: 'secret set, no backend set',
  reason: 'The line names /usr/bin/security, which is the default store only on a Mac; elsewhere no backend set means the local file, which stores the word.',
}];

// ---------------------------------------------------------------------------
// The states
// ---------------------------------------------------------------------------

/** One check's own folders, and the page's commands run in them. */
interface World {
  home: string;
  project: string;
  /** Run a command that has to exit 0, as part of building the state. */
  setUp(command: string): void;
}

interface State {
  build(world: World): void;
  /** What is typed at the command's prompt. */
  stdin?: string;
}

// A value with the shape of a credential is joined from fragments when the
// test runs, so no file of the repository holds one.
const madeUpGitHubToken = (): string => ['gh', 'p_', 'a1B2c3D4e5F6'.repeat(3)].join('');
const madeUpAnthropicKey = (): string => ['sk', 'ant', 'api03', 'x9Y8z7W6'.repeat(6)].join('-');

const initIn = (dir: string) => (world: World): void => {
  fs.mkdirSync(path.join(world.project, dir));
  world.setUp('secretless-ai init');
};

/**
 * How to bring about each state the page names. The key is the name in the
 * page's comment. Every project starts as an empty folder, and every HOME
 * holds only an empty `.secretless-ai/`, so no backend is set.
 */
const STATES: Record<string, State> = {
  'status, init was not run': { build: () => {} },
  'status, a project set up for Cursor only': {
    build: (world) => {
      // The page's count was captured on macOS, where the default store is the
      // keychain and `status` counts the biometric session. Naming the keychain
      // in the config gives the same count on Linux.
      fs.writeFileSync(path.join(world.home, '.secretless-ai', 'config.json'), JSON.stringify({ backend: 'keychain' }));
      initIn('.cursor')(world);
    },
  },
  'verify, a made-up token in CLAUDE.md': {
    build: (world) => {
      initIn('.claude')(world);
      fs.appendFileSync(path.join(world.project, 'CLAUDE.md'), `\n${madeUpGitHubToken()}\n`);
    },
  },
  'scan, a made-up token in app.js': {
    build: (world) => {
      initIn('.claude')(world);
      fs.writeFileSync(path.join(world.project, 'app.js'), `const t = "${madeUpGitHubToken()}";\n`);
    },
  },
  // A plain five-letter word, as the page's step 4 asks for.
  'secret set, no backend set': { build: initIn('.claude'), stdin: 'plain\n' },
  'secret list, no backend set': { build: initIn('.claude') },
  'run, nothing stored under the name': {
    build: (world) => {
      initIn('.claude')(world);
      world.setUp('secretless-ai backend set local');
    },
  },
  'doctor, ~/.zshrc alone exports ANTHROPIC_API_KEY': {
    build: (world) => {
      fs.writeFileSync(path.join(world.home, '.zshrc'), `export ANTHROPIC_API_KEY=${madeUpAnthropicKey()}\n`);
    },
  },
};

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

/** A line of the page, by its 0-based number. */
interface PageLine { at: number; text: string }

interface Check {
  /** The name in the page's comment, such as `status, init was not run`. */
  name: string;
  command: string;
  /** The lines of the block under the comment. */
  shown: PageLine[];
  /** The link target of the page to open next, such as `troubleshooting.md#status-says-not-protected`. */
  next: PageLine | null;
}

const MARKER_START = '<!-- does not confirm:';
const MARKER = /^<!-- does not confirm: ((.+?), .+) -->$/;
const UNCONFIRMED = /^If it does not confirm\b/;
const NEXT_PAGE = /\bSee \[[^\]]*\]\(([^)\s]+)\)/;

/** The checks the page shows not confirming, and what is wrong with its layout. */
function readPage(page: string): { checks: Check[]; problems: string[] } {
  const { lines, blocks } = fencedBlocks(page);
  const fenced = new Set(blocks.flatMap(b => Array.from({ length: b.body.length + 2 }, (_, i) => b.start + i)));
  const prose = lines.map((text, at) => ({ at, text })).filter(l => !fenced.has(l.at));
  const headings = prose.filter(l => l.text.startsWith('## '));
  const checks: Check[] = [];
  const problems: string[] = [];

  headings.forEach(({ at: from, text: heading }, i) => {
    const to = headings[i + 1]?.at ?? lines.length;
    const text = prose.filter(l => l.at > from && l.at < to);
    const inside = blocks.filter(b => b.start > from && b.start < to);
    const commands = inside.filter(b => b.language === 'bash').flatMap(b => b.body).filter(l => l.trim() !== '');
    const outputs = inside.filter(b => b.language !== 'bash');
    const markers = text.filter(l => l.text.startsWith(MARKER_START));
    const unconfirmed = text.find(l => UNCONFIRMED.test(l.text))?.at ?? to;

    const marked = new Set<number>();
    for (const { at, text: comment } of markers) {
      const m = comment.match(MARKER);
      const block = outputs.find(b => b.start > at);
      if (!m || !block || block.start < unconfirmed || lines.slice(at + 1, block.start).some(l => l.trim() !== '')) {
        problems.push(`line ${at + 1}: \`${comment}\` is not a comment naming a command and a state, directly above an output block under "If it does not confirm"`);
        continue;
      }
      const [, name, verb] = m;
      marked.add(block.start);
      const named = commands.filter(c => `${c} `.startsWith(`secretless-ai ${verb} `));
      if (named.length !== 1) {
        problems.push(`line ${at + 1}: ${named.length} commands under "${heading}" begin \`secretless-ai ${verb}\`, not one`);
        continue;
      }
      const shown = block.body.map((l, n) => ({ at: block.start + 1 + n, text: l })).filter(l => l.text.trim() !== '');
      if (shown.length === 0) problems.push(`line ${block.start + 1}: no line for \`${name}\``);
      const after = text.find(l => l.at > block.start + block.body.length + 1 && l.text.trim() !== '');
      const link = after?.text.match(NEXT_PAGE);
      if (!after || !link) {
        problems.push(`line ${block.start + block.body.length + 2}: the line under the block of \`${name}\` names no page to open next, as \`See [title](file.md)\``);
      }
      checks.push({ name, command: named[0], shown, next: after && link ? { at: after.at, text: link[1] } : null });
    }

    for (const block of outputs) {
      if (block.start > unconfirmed && !marked.has(block.start)) {
        problems.push(`line ${block.start + 1}: the output block under "If it does not confirm" is not run: no \`does not confirm\` comment above it names its command and state`);
      }
    }
  });

  const names = checks.map(c => c.name);
  for (const name of new Set(names.filter((n, i) => names.indexOf(n) !== i))) {
    problems.push(`two comments name \`${name}\``);
  }
  return { checks, problems };
}

// ---------------------------------------------------------------------------
// Comparing the page with the runs
// ---------------------------------------------------------------------------

interface Run { status: number | null; output: string }

/** Everything on the page that the runs and the files under `docs` do not bear out; empty when the page holds. */
function pageProblems(page: string, runs: Map<string, Run>, notRun: NotRun[], docs = DOCS): string[] {
  const { checks, problems } = readPage(page);
  const listed = new Set(notRun.map(n => n.check));

  for (const { name, shown, next } of checks) {
    if (next) {
      const file = next.text.split('#')[0];
      if (file !== '' && !fs.existsSync(path.resolve(docs, file))) {
        problems.push(`line ${next.at + 1}: the page to open next for \`${name}\`, ${next.text}, is a file that does not exist`);
      }
    }
    if (listed.has(name)) continue;
    const run = runs.get(name);
    if (!run) {
      problems.push(`\`${name}\` is neither run nor listed`);
      continue;
    }
    const printed = new Set(run.output.split('\n'));
    for (const line of shown) {
      if (!printed.has(line.text)) {
        problems.push(`line ${line.at + 1}: \`${name}\` does not print "${line.text.trim()}". It printed:\n${run.output}`);
      }
    }
  }

  const names = new Set(checks.map(c => c.name));
  for (const { check, reason } of notRun) {
    if (!names.has(check)) problems.push(`\`${check}\` is listed as not run but is no longer on the page`);
    if (reason.trim() === '') problems.push(`\`${check}\` is listed as not run without a reason`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Running the checks
// ---------------------------------------------------------------------------

/** Build the state of each check that has one and is not listed, under `root`, and run its command there. */
function runChecks(page: string, root: string, notRun: NotRun[]): Map<string, Run> {
  const bin = path.join(root, 'bin');
  fs.mkdirSync(bin);
  // The page's commands name `secretless-ai`, as a global install does.
  fs.writeFileSync(
    path.join(bin, 'secretless-ai'),
    `#!/bin/sh\nexec ${shellQuote(process.execPath)} ${shellQuote(CLI_PATH)} "$@"\n`,
    { mode: 0o755 },
  );
  const outFile = path.join(root, 'output');

  const listed = new Set(notRun.map(n => n.check));
  const runs = new Map<string, Run>();
  readPage(page).checks.forEach(({ name, command }, i) => {
    const state = STATES[name];
    if (!state || listed.has(name)) return;
    const home = path.join(root, `home-${i + 1}`);
    const project = path.join(root, `project-${i + 1}`);
    fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
    fs.mkdirSync(project);

    // Built from nothing, so no key variable, vault address or configuration
    // directory of this machine reaches a check: each one falls under HOME.
    // SECRETLESS_OS_KEYCHAIN=off keeps the OS keychain closed, and with
    // OPENA2A_TELEMETRY=off no usage event is sent.
    const env: NodeJS.ProcessEnv = {
      HOME: home,
      PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
      SHELL: '/bin/zsh',
      TMPDIR: root,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      SECRETLESS_OS_KEYCHAIN: 'off',
    };
    // stdout and stderr share one file, so their order is the terminal's.
    // `exec` makes the CLI the child itself, which is what the timeout ends.
    const run = (line: string, stdin = ''): Run => {
      const fd = fs.openSync(outFile, 'w');
      try {
        const { status } = spawnSync('/bin/sh', ['-c', `exec ${line}`], {
          cwd: project, env, input: stdin, stdio: ['pipe', fd, fd], timeout: 30_000,
        });
        return { status, output: normalize(fs.readFileSync(outFile, 'utf-8'), home) };
      } finally {
        fs.closeSync(fd);
      }
    };
    const setUp = (line: string): void => {
      const { status, output } = run(line);
      if (status !== 0) throw new Error(`\`${line}\`, run to build "${name}", exited ${status}:\n${output}`);
    };

    state.build({ home, project, setUp });
    runs.set(name, run(command, state.stdin));
  });
  return runs;
}

describeIfBuilt('docs/first-run-checklist.md, where a check does not confirm', () => {
  const page = fs.readFileSync(PAGE, 'utf-8');
  const { checks } = readPage(page);
  let root = '';
  let runs = new Map<string, Run>();

  beforeAll(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'slfirstnot-'));
    runs = runChecks(page, root, NOT_RUN);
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
  const isRun = (name: string): boolean => !NOT_RUN.some(n => n.check === name);

  it('every step of the page says what its check prints when it does not confirm', () => {
    const steps = page.split('\n').filter(l => /^## \d+\. /.test(l));
    expect(steps.length).toBeGreaterThan(0);
    for (const step of steps) {
      const from = page.indexOf(`${step}\n`);
      const end = page.indexOf('\n## ', from);
      const section = page.slice(from, end === -1 ? undefined : end);
      expect(section, step).toMatch(/^If it does not confirm\b/m);
      expect(section, step).toContain(MARKER_START);
    }
  });

  it('each check prints, in the state the page names, the lines the page shows, and the page to open next exists', () => {
    expect(checks.length).toBeGreaterThan(0);
    expect(pageProblems(page, runs, NOT_RUN)).toEqual([]);
    // A state the page no longer names is removed from this file with it.
    expect(Object.keys(STATES).sort()).toEqual(checks.map(c => c.name).sort());
  });

  it('fails when any one line the page shows under "If it does not confirm" is changed', () => {
    for (const { name, shown } of checks.filter(c => isRun(c.name))) {
      for (const { at, text } of shown) {
        const problems = pageProblems(withLine(at, `${text} changed`), runs, NOT_RUN);
        expect(problems, `line ${at + 1}`).toEqual([expect.stringContaining(`line ${at + 1}: \`${name}\` does not print`)]);
      }
    }
  });

  it('fails when the page to open next is a file that does not exist, or is not named', () => {
    for (const { name, next } of checks) {
      expect(next, name).not.toBeNull();
      const { at, text } = next!;
      const [file, heading] = text.split('#');
      const missing = `no-such-page.md${heading === undefined ? '' : `#${heading}`}`;
      expect(file, name).not.toBe('');
      const renamed = page.split('\n')[at].replace(`](${text})`, `](${missing})`);
      expect(pageProblems(withLine(at, renamed), runs, NOT_RUN), name)
        .toEqual([`line ${at + 1}: the page to open next for \`${name}\`, ${missing}, is a file that does not exist`]);
      const unnamed = page.split('\n')[at].replace(`](${text})`, '');
      expect(pageProblems(withLine(at, unnamed), runs, NOT_RUN), name)
        .toEqual([expect.stringContaining(`\`${name}\` names no page to open next`)]);
    }
    // The file is looked for beside the page, not in the folder the test runs in.
    const empty = fs.mkdtempSync(path.join(root, 'docs-'));
    expect(pageProblems(page, runs, NOT_RUN, empty).filter(p => p.includes('is a file that does not exist')))
      .toHaveLength(checks.length);
  });

  it('fails when a block under "If it does not confirm" is not run', () => {
    // A comment removed, a block added without one, a state this file does not build, and a check nothing ran.
    const comment = lineOf('<!-- does not confirm: scan, a made-up token in app.js -->');
    expect(pageProblems(withLine(comment, null), runs, NOT_RUN))
      .toEqual([expect.stringContaining('the output block under "If it does not confirm" is not run')]);
    const see = lineOf('Exit code: 1. Each finding names its file and line and carries a `Fix:` line. `scan` also exits 1 when it could not read every file. See [Scan coverage and exit codes](scanning.md).');
    expect(pageProblems(withLine(see, `${page.split('\n')[see]}\n\n\`\`\`\n  Another line\n\`\`\``), runs, NOT_RUN))
      .toEqual([expect.stringContaining('the output block under "If it does not confirm" is not run')]);
    expect(pageProblems(withLine(comment, '<!-- does not confirm: scan, a state nothing builds -->'), runs, NOT_RUN))
      .toEqual(['`scan, a state nothing builds` is neither run nor listed']);
    expect(pageProblems(withLine(comment, '<!-- does not confirm: backend, a made-up token in app.js -->'), runs, NOT_RUN))
      .toEqual([expect.stringContaining('0 commands under "## 3. `secretless-ai scan`" begin `secretless-ai backend`, not one')]);
    const without = new Map([...runs].filter(([name]) => name !== 'scan, a made-up token in app.js'));
    expect(pageProblems(page, without, NOT_RUN)).toEqual(['`scan, a made-up token in app.js` is neither run nor listed']);
  });

  it('accepts a check listed with a reason, and fails when a listed check is no longer on the page', () => {
    const name = 'scan, a made-up token in app.js';
    const without = new Map([...runs].filter(([run]) => run !== name));
    const listed = (check: string, reason: string): NotRun[] => [...NOT_RUN, { check, reason }];
    expect(pageProblems(page, without, listed(name, 'It needs a terminal.'))).toEqual([]);
    expect(pageProblems(page, without, listed(name, ''))).toEqual([`\`${name}\` is listed as not run without a reason`]);
    expect(pageProblems(page, runs, listed('warm, no session', 'It needs an OS keychain.')))
      .toEqual(['`warm, no session` is listed as not run but is no longer on the page']);
  });
});
