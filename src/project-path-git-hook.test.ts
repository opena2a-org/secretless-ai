// The git side of the built CLI in a project folder whose name holds a space,
// an apostrophe or a non-ASCII letter: the pre-commit hook `hook install`
// writes, the staged scan that hook runs, and `scan` of the project.
//
// A hook that breaks on such a path either refuses every commit or lets a
// credential through, so the hook is never started by hand here: git starts it
// in a real `git commit`, and a refusal counts only with the tool's own finding
// line, since a hook that died would refuse the commit too.
//
// Not repeated here: src/project-path-characters.test.ts holds `init`, `verify`
// and the Claude Code hooks in such folders and the whole path `scan` shows
// from outside one; src/pre-commit-regressions.test.ts holds which CLI copy the
// hook runs; src/scan-staged-fail-closed.test.ts holds staged files whose own
// name git prints quoted. The planted file's name is plain for that reason.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { git, githubToken, leaksRun, makeSandbox, removeSandbox, runCli, write, type Run, type Sandbox } from './mcp-env-secret.test-support';

// Made when the test runs, so no file holds it whole. It is not a credential.
const PLANTED = githubToken(5447);
const PLANTED_FILE = 'deploy/settings.js';
const CLEAN_FILE = 'notes.txt';

/** One folder name per character, so the case that fails names it. */
const FOLDERS: ReadonlyArray<readonly [holds: string, name: string]> = [
  ['a space', 'My Projects'],
  ['an apostrophe', "Sam's-code"],
  ['a non-ASCII letter', 'caf\u00e9'],
];

/** What a shell, or a program it started, says of a path that was split or not found. */
const SHELL_ERROR = /No such file or directory|not found|syntax error|unexpected (?:EOF|token)|unterminated|Permission denied|not a directory|cannot (?:open|execute|run)/i;

/** The lines of `out` without the space around each. */
function linesOf(out: string): string[] {
  return out.split('\n').map((line) => line.trim());
}

describe.each(FOLDERS)('the built CLI in a git repository whose path holds %s (%s)', (_holds, name) => {
  let sb: Sandbox;

  beforeEach(() => {
    sb = makeSandbox();
    sb.project = path.join(sb.root, name);
    fs.mkdirSync(sb.project);
    const temp = path.join(sb.root, 'temp');
    fs.mkdirSync(temp);
    sb.env.TMPDIR = temp;

    // A git configuration of the test's own, in place of the machine's. Its
    // empty template gives the repository no hooks folder, and git starts no
    // upkeep that could outlive the commit.
    const template = path.join(sb.root, 'template');
    fs.mkdirSync(template);
    sb.env.GIT_CONFIG_NOSYSTEM = '1';
    sb.env.GIT_CONFIG_GLOBAL = write(sb.root, 'gitconfig', [
      '[init]', `\ttemplateDir = ${template}`,
      '[maintenance]', '\tauto = false',
      '[gc]', '\tauto = 0',
      '',
    ].join('\n'));

    gitOk('init', '-q');
  });

  afterEach(() => {
    removeSandbox(sb);
  });

  /** No shell error, and no part of the planted value. */
  function expectClean(ran: Run, step: string): Run {
    expect(ran.out, step).not.toMatch(SHELL_ERROR);
    expect(leaksRun(ran.out, [PLANTED], 12), `${step}: 12 characters of the made-up value are in the output`).toBe(false);
    return ran;
  }

  function cli(...args: string[]): Run {
    return expectClean(runCli(sb, args), args.join(' '));
  }

  /** A git command that is not the one under test, and has to work. */
  function gitOk(...args: string[]): string {
    const ran = git(sb, args);
    expect(ran.code, `git ${args.join(' ')}: ${ran.out}`).toBe(0);
    return ran.stdout;
  }

  function stage(file: string, content: string): void {
    write(sb.project, file, content);
    gitOk('add', '--', file);
  }

  function stagePlanted(): void {
    stage(PLANTED_FILE, `const token = "${PLANTED}";\n`);
  }

  function installHook(): void {
    const ran = cli('hook', 'install');
    expect(ran.code, ran.out).toBe(0);
    expect(linesOf(ran.out)).toContain('Pre-commit hook installed.');
  }

  function commit(): Run {
    return expectClean(git(sb, ['commit', '-m', 'test']), 'git commit');
  }

  it('hook install succeeds and writes an executable hook', () => {
    installHook();

    const hook = fs.statSync(path.join(sb.project, '.git', 'hooks', 'pre-commit'));
    expect(hook.isFile()).toBe(true);
    // The owner's bit: a strict umask takes the others away.
    expect(hook.mode & 0o100).toBe(0o100);
  });

  it('git commit of a credential is refused by the hook, which names the file', () => {
    installHook();
    stagePlanted();

    const ran = commit();

    expect(ran.code, ran.out).not.toBe(0);
    expect(linesOf(ran.out)).toContain(`! GitHub Token in ${PLANTED_FILE}:1`);
    expect(gitOk('rev-list', '--all'), 'a commit was made').toBe('');
  });

  it('git commit of a clean file goes through with the hook in place', () => {
    installHook();
    stage(CLEAN_FILE, 'nothing to hide\n');

    const ran = commit();

    expect(ran.code, ran.out).toBe(0);
    expect(gitOk('ls-tree', '-r', '--name-only', 'HEAD')).toBe(`${CLEAN_FILE}\n`);
  });

  it('scan names the file of a planted credential, and scan-staged names it once it is staged', () => {
    write(sb.project, PLANTED_FILE, `const token = "${PLANTED}";\n`);

    const unstaged = cli('scan-staged');
    expect(unstaged.code, unstaged.out).toBe(0);
    const scan = cli('scan');
    expect(scan.code, scan.out).toBe(1);
    expect(scan.out).toContain('1 credential found');
    expect(linesOf(scan.out).map((line) => line.replace(/^│ /, ''))).toContain(`${PLANTED_FILE}:1`);

    stagePlanted();
    const staged = cli('scan-staged');
    expect(staged.code, staged.out).toBe(1);
    expect(linesOf(staged.out)).toContain(`! GitHub Token in ${PLANTED_FILE}:1`);
  });
});
