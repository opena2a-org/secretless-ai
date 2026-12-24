import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks } from './docs-pages.test-support';
import { shellQuote } from './env';

/**
 * The Upgrade section of docs/install.md says a pre-commit hook stays on the
 * version of secretless-ai that wrote it, and gives the steps that move it to
 * the version now running. This test follows those steps: a hook the build
 * wrote is set back to an older version, the steps are carried out, and the
 * hook has to pin the version of the build afterwards.
 *
 * The steps are read from the page and not kept here: they are the command
 * lines of the bash block directly below the paragraph of the section that
 * begins "To move the hook". The words after a `#` on such a line are a
 * comment and are not run, so the `npx secretless-ai@latest` form the page
 * names there, which would fetch a package, is not started.
 *
 * A hook holds a version number only when the copy that wrote it runs from
 * npm's npx cache (`src/hook-prefix.ts`), so the build is copied under a
 * directory named `_npx` in a temporary folder and `secretless-ai` in a step
 * means that copy. One more case runs the steps from the build where it sits,
 * as an installed copy does, which writes two paths in place of a version.
 *
 * The hook is only read, never run. Each step is started without a shell,
 * under a temporary HOME, with telemetry and the OS keychain off.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const PAGE = path.join(REPO_ROOT, 'docs', 'install.md');
const describeIfBuilt = fs.existsSync(CLI_PATH) && process.platform !== 'win32' ? describe : describe.skip;

/** The name the page's commands give the tool, as a global install does. */
const TOOL = 'secretless-ai';
/** The line of a hook that runs the scanner ends in this. */
const SUBCOMMAND = ' scan-staged';
/** A word of a step that means the same with and without a shell. */
const PLAIN_WORD = /^[A-Za-z0-9_@%+=:,.\/-]+$/;

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

/**
 * The steps the Upgrade section gives for moving the hook: the command lines
 * of the bash block directly below its paragraph that begins "To move the
 * hook", each without its trailing comment. Throws when the section has no
 * such block, so a rewrite of the page that drops it fails here by name.
 */
function movingSteps(page: string): string[] {
  const { lines, blocks } = fencedBlocks(page);
  const fenced = new Set(blocks.flatMap(b => Array.from({ length: b.body.length + 2 }, (_, i) => b.start + i)));
  const isHeading = (at: number): boolean => !fenced.has(at) && lines[at].startsWith('## ');
  const from = lines.findIndex((line, at) => isHeading(at) && line === '## Upgrade');
  if (from === -1) throw new Error('docs/install.md has no "## Upgrade" section');
  const next = lines.findIndex((_, at) => at > from && isHeading(at));
  const to = next === -1 ? lines.length : next;

  const leads = lines
    .map((text, at) => ({ at, text }))
    .filter(l => l.at > from && l.at < to && !fenced.has(l.at) && l.text.startsWith('To move the hook'));
  if (leads.length !== 1) {
    throw new Error(`the Upgrade section has ${leads.length} paragraphs that begin "To move the hook", not one`);
  }
  const block = blocks.find(b => b.start > leads[0].at && b.start < to);
  if (!block || block.language !== 'bash' || lines.slice(leads[0].at + 1, block.start).some(l => l.trim() !== '')) {
    throw new Error(`line ${leads[0].at + 1}: no bash block directly below the paragraph that begins "To move the hook"`);
  }
  const steps = block.body.map(l => l.replace(/(^|\s+)#.*$/, '').trim()).filter(l => l !== '');
  if (steps.length === 0) throw new Error(`line ${block.start + 1}: the block of steps holds no command line`);
  return steps;
}

/**
 * The arguments of a step for the tool. Only a line that starts the tool with
 * plain words is carried out: the test starts no other program a page names,
 * and no shell reads the page's text.
 */
function toolArguments(step: string): string[] {
  const [program, ...args] = step.split(/\s+/);
  if (program !== TOOL || !args.every(a => PLAIN_WORD.test(a))) {
    throw new Error(`\`${step}\` is not \`${TOOL}\` with plain arguments, and the test runs nothing else`);
  }
  return args;
}

// ---------------------------------------------------------------------------
// Reading the hook
// ---------------------------------------------------------------------------

/** The line of the hook that runs the scanner: its last one. */
function scanLine(hook: string): string {
  const last = hook.split('\n').filter(l => l.trim() !== '').pop() ?? '';
  if (!last.endsWith(SUBCOMMAND)) throw new Error(`the hook does not end in a line that runs${SUBCOMMAND}:\n${hook}`);
  return last;
}

/** Every version the hook names for the package, in the order written. */
function pins(hook: string): string[] {
  return [...hook.matchAll(new RegExp(`${TOOL}@([^\\s'"]+)`, 'g'))].map(m => m[1]);
}

/** A version below `version`, in the form a hook carries. */
function olderThan(version: string): string {
  const [major, minor, patch] = version.split(/[.+-]/).map(Number);
  if (patch > 0) return `${major}.${minor}.${patch - 1}`;
  if (minor > 0) return `${major}.${minor - 1}.0`;
  if (major > 0) return `${major - 1}.0.0`;
  throw new Error(`no version is below ${version}`);
}

// ---------------------------------------------------------------------------
// The runs
// ---------------------------------------------------------------------------

describeIfBuilt('docs/install.md Upgrade: moving the pre-commit hook to the version now running', () => {
  const page = fs.readFileSync(PAGE, 'utf-8');
  let root = '';
  /** The CLI of the copy of the build under `_npx`. */
  let cached = '';
  let env: NodeJS.ProcessEnv = {};
  let version = '';
  let older = '';
  let projects = 0;

  const start = (cli: string, args: string[], cwd: string): string => {
    const { status, stdout, stderr } = spawnSync(process.execPath, [cli, ...args], {
      cwd, env, encoding: 'utf-8', timeout: 30_000,
    });
    const output = `${stdout}${stderr}`;
    if (status !== 0) throw new Error(`\`${TOOL} ${args.join(' ')}\` exited ${status}:\n${output}`);
    return output;
  };

  /** A new git repository whose pre-commit hook the copy under `_npx` wrote; the path of the hook. */
  const projectWithHook = (): { project: string; hookPath: string } => {
    const project = path.join(root, `project-${++projects}`);
    fs.mkdirSync(project);
    const init = spawnSync('git', ['init', '-q', project], { env, encoding: 'utf-8', timeout: 30_000 });
    expect(init.status, `git init: ${init.stderr}`).toBe(0);
    start(cached, ['hook', 'install'], project);
    return { project, hookPath: path.join(project, '.git', 'hooks', 'pre-commit') };
  };

  /**
   * The hook of a new project after its scan line is rewritten by `rewrite`
   * and `steps` are carried out there with `cli` as the tool.
   */
  const hookAfter = (steps: string[], cli: string, rewrite: (line: string) => string): string => {
    const { project, hookPath } = projectWithHook();
    const written = fs.readFileSync(hookPath, 'utf-8');
    expect(pins(written), `the hook the build wrote:\n${written}`).toEqual([version]);
    const before = written.replace(scanLine(written), rewrite(scanLine(written)));
    expect(before).not.toBe(written);
    fs.writeFileSync(hookPath, before);
    for (const step of steps) start(cli, toolArguments(step), project);
    return fs.readFileSync(hookPath, 'utf-8');
  };

  const toOlderPin = (line: string): string => line.replace(`${TOOL}@${version}`, `${TOOL}@${older}`);

  beforeAll(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'slhookpin-')));
    const home = path.join(root, 'home');
    fs.mkdirSync(home);
    // Built from nothing, so no setting of this machine reaches a step, and
    // git reads no configuration but the repository's own.
    env = {
      HOME: home,
      PATH: process.env.PATH ?? '',
      TMPDIR: root,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      SECRETLESS_OS_KEYCHAIN: 'off',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: os.devNull,
    };

    // The build as npx keeps a package: under `_npx`, beside its package.json,
    // finding the packages it needs through a link to this repository's.
    const pkg = path.join(root, '_npx', 'build', 'node_modules', TOOL);
    fs.mkdirSync(pkg, { recursive: true });
    fs.cpSync(path.join(REPO_ROOT, 'dist'), path.join(pkg, 'dist'), {
      recursive: true,
      filter: src => !/\.(map|d\.ts)$/.test(src),
    });
    fs.copyFileSync(path.join(REPO_ROOT, 'package.json'), path.join(pkg, 'package.json'));
    fs.symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(pkg, 'node_modules'), 'dir');
    cached = path.join(pkg, 'dist', 'cli.js');

    // The version of the build under test is the one it prints.
    version = start(CLI_PATH, ['--version'], root).split('\n')[0].replace(`${TOOL} `, '');
    expect(version).toMatch(/^\d+\.\d+\.\d+/);
    expect(start(cached, ['--version'], root).split('\n')[0]).toBe(`${TOOL} ${version}`);
    older = olderThan(version);
  });

  afterAll(() => {
    if (root) fs.rmSync(root, { recursive: true, force: true });
  });

  it('the section gives steps the test can carry out', () => {
    const steps = movingSteps(page);
    expect(steps.map(toolArguments).every(args => args.length > 0)).toBe(true);
  });

  it('a hook pinned to an older version pins the version of the build after the steps', () => {
    const hook = hookAfter(movingSteps(page), cached, toOlderPin);
    expect(pins(hook), `after the steps the page gives:\n${hook}`).toEqual([version]);
    expect(scanLine(hook)).toMatch(new RegExp(`${TOOL}@${version.replace(/[.+]/g, '\\$&')}${SUBCOMMAND}$`));
  });

  it('the hook stays on the older version when a step that does not write it runs in their place', () => {
    // What the test above would read if the page gave steps that do not move the hook.
    const hook = hookAfter([`${TOOL} hook status`], cached, toOlderPin);
    expect(pins(hook)).toEqual([older]);
  });

  it('a hook with no pin, as an earlier version wrote it, pins the version of the build after the steps', () => {
    const hook = hookAfter(movingSteps(page), cached, () => `npx ${TOOL}${SUBCOMMAND}`);
    expect(pins(hook), `after the steps the page gives:\n${hook}`).toEqual([version]);
  });

  it('the steps run from the build where it sits leave no older version, and the hook names that build', () => {
    const hook = hookAfter(movingSteps(page), CLI_PATH, toOlderPin);
    expect(pins(hook).filter(pin => pin !== version), `after the steps the page gives:\n${hook}`).toEqual([]);
    const line = scanLine(hook);
    expect(line.endsWith(`${shellQuote(CLI_PATH)}${SUBCOMMAND}`) || line.endsWith(`${TOOL}@${version}${SUBCOMMAND}`), line)
      .toBe(true);
  });

  it('a step is taken without its comment, and a page without the steps fails by name', () => {
    const steps = movingSteps(page);
    const first = page.split('\n').findIndex(l => l.replace(/\s+#.*$/, '') === steps[0]);
    expect(first).toBeGreaterThan(-1);
    const withLine = (at: number, text: string): string => {
      const lines = page.split('\n');
      lines.splice(at, 1, text);
      return lines.join('\n');
    };
    expect(movingSteps(withLine(first, `${TOOL} hook status   # a note`))).toEqual([`${TOOL} hook status`, ...steps.slice(1)]);
    expect(() => movingSteps(page.replace('\nTo move the hook', '\nMoving the hook'))).toThrow(/0 paragraphs/);
    expect(() => movingSteps(page.replace('## Upgrade\n', '## Newer versions\n'))).toThrow(/no "## Upgrade" section/);
  });

  it('refuses a step that starts another program or needs a shell', () => {
    expect(() => toolArguments(`npx ${TOOL}@latest hook install`)).toThrow(/runs nothing else/);
    expect(() => toolArguments(`${TOOL} hook install && rm -rf "$HOME"`)).toThrow(/runs nothing else/);
    expect(toolArguments(`${TOOL} hook install`)).toEqual(['hook', 'install']);
  });
});
