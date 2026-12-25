/**
 * `scan-staged` fails closed on staged content it did not scan (#191): a
 * staged file git cannot print, a staged file over 5 MB and a line over 4096
 * characters are each reported, and the command exits 1 unless
 * `--allow-skipped` is given. Each case runs the built entry point
 * (`dist/cli.js`) in a real repository.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { MAX_STAGED_FILE_BYTES, MAX_STAGED_LINE_LENGTH } from './scan-staged';

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');
const hasGit = spawnSync('git', ['--version']).status === 0;
const itIfGit = hasGit ? it : it.skip;

// Assembled so no credential shape is spelled out in this file.
const PAT = ['gh', 'p_', 'R1T2Y3U4I5O6P7A8S9D0F1G2H3J4K5L6Z7X8'].join('');

describe('scan-staged reports what it did not scan and exits non-zero (#191)', () => {
  let tmp: string;
  let repo: string;

  function env(): NodeJS.ProcessEnv {
    const e: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: tmp,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_TERMINAL_PROMPT: '0',
      GIT_CEILING_DIRECTORIES: tmp,
      GIT_AUTHOR_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.invalid',
      GIT_COMMITTER_NAME: 'Test',
      GIT_COMMITTER_EMAIL: 'test@example.invalid',
    };
    for (const name of ['XDG_CONFIG_HOME', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM', 'GIT_CONFIG_COUNT',
      'GIT_CONFIG_PARAMETERS', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'SECRETLESS_CLI_PREFIX']) {
      delete e[name];
    }
    return e;
  }

  function git(...args: string[]): string {
    const r = spawnSync('git', args, { cwd: repo, env: env(), encoding: 'utf-8' });
    expect(r.status, `git ${args.join(' ')}: ${r.stderr}`).toBe(0);
    return r.stdout;
  }

  function stage(name: string, content: string | Buffer): void {
    fs.mkdirSync(path.dirname(path.join(repo, name)), { recursive: true });
    fs.writeFileSync(path.join(repo, name), content);
    git('add', '--', name);
  }

  function scanStaged(...flags: string[]) {
    const r = spawnSync(process.execPath, [CLI_PATH, 'scan-staged', ...flags], {
      cwd: repo, env: env(), encoding: 'utf-8', timeout: 60_000,
    });
    return { status: r.status, stderr: r.stderr, out: r.stdout + r.stderr };
  }

  beforeEach(() => {
    tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-staged-skip-')));
    repo = path.join(tmp, 'repo');
    fs.mkdirSync(repo);
    git('init', '-q');
  });
  afterEach(() => fs.rmSync(tmp, { recursive: true, force: true }));

  itIfGit('a staged file over 5 MB is named and the command exits 1', () => {
    stage('src/app.js', 'const x = 1;\n');
    stage('data/big.txt', `${'0123456789abcde\n'.repeat(MAX_STAGED_FILE_BYTES / 16)}tail\n`);

    const r = scanStaged();
    expect(r.out).toContain('data/big.txt: over 5 MB, not read');
    expect(r.out).toContain('Blocked commit');
    expect(r.out).not.toContain('src/app.js');
    expect(r.status).toBe(1);
  });

  itIfGit('--allow-skipped still names the file over 5 MB and exits 0', () => {
    stage('data/big.txt', `${'0123456789abcde\n'.repeat(MAX_STAGED_FILE_BYTES / 16)}tail\n`);

    const r = scanStaged('--allow-skipped');
    expect(r.out).toContain('data/big.txt: over 5 MB, not read');
    expect(r.out).not.toContain('Blocked commit');
    expect(r.status).toBe(0);
  });

  itIfGit('a line over 4096 characters is named by file and line and the command exits 1', () => {
    stage('min.js', `const a = 1;\nconst b = "${'x'.repeat(MAX_STAGED_LINE_LENGTH)}";\nconst c = 3;\n`);

    const r = scanStaged();
    expect(r.out).toContain(`min.js:2: a line over ${MAX_STAGED_LINE_LENGTH} characters, not scanned`);
    expect(r.status).toBe(1);

    const allowed = scanStaged('--allow-skipped');
    expect(allowed.out).toContain('min.js:2: a line over');
    expect(allowed.status).toBe(0);
  });

  itIfGit('a line of exactly 4096 characters is scanned and nothing is reported', () => {
    stage('edge.js', `${'y'.repeat(MAX_STAGED_LINE_LENGTH)}\n`);

    const r = scanStaged();
    expect(r.out).toBe('');
    expect(r.status).toBe(0);
  });

  itIfGit('the other lines of a file with long lines are scanned, and --allow-skipped does not pass a finding', () => {
    const long = 'z'.repeat(MAX_STAGED_LINE_LENGTH + 1);
    stage('mixed.js', `${long}\nconst t = "${PAT}";\n${long}\n`);

    const r = scanStaged('--allow-skipped');
    expect(r.out).toContain('GitHub Token in mixed.js:2');
    expect(r.out).toContain(`mixed.js:1: 2 lines, the first here, over ${MAX_STAGED_LINE_LENGTH} characters, not scanned`);
    expect(r.out).not.toContain(PAT);
    expect(r.status).toBe(1);
  });

  itIfGit('a staged file git cannot print is named and the command exits 1', () => {
    stage('src/app.js', 'const x = 1;\n');
    stage('src/lost.js', 'const y = 2;\n');
    const id = git('rev-parse', ':src/lost.js').trim();
    fs.rmSync(path.join(repo, '.git', 'objects', id.slice(0, 2), id.slice(2)));

    const r = scanStaged();
    expect(r.out).toContain('src/lost.js: git could not print the staged file, not read');
    expect(r.status).toBe(1);

    const allowed = scanStaged('--allow-skipped');
    expect(allowed.out).toContain('src/lost.js: git could not print the staged file, not read');
    expect(allowed.status).toBe(0);
  });

  itIfGit('a staged submodule, which has no content to read, is not reported', () => {
    stage('src/app.js', 'const x = 1;\n');
    git('update-index', '--add', '--cacheinfo', `160000,${'1'.repeat(40)},vendor/lib`);
    expect(git('diff', '--cached', '--name-only')).toContain('vendor/lib');

    const r = scanStaged();
    expect(r.out).toBe('');
    expect(r.status).toBe(0);
  });

  itIfGit('a file whose name git prints quoted is read: clean it passes, with a token it is a finding', () => {
    stage('docs/café.txt', 'nothing here\n');
    expect(git('diff', '--cached', '--name-only')).toContain('"docs/caf\\303\\251.txt"');

    const clean = scanStaged();
    expect(clean.out).toBe('');
    expect(clean.status).toBe(0);

    stage('docs/café.txt', `token: ${PAT}\n`);
    const found = scanStaged();
    expect(found.out).toContain('GitHub Token in "docs/caf\\303\\251.txt":1');
    expect(found.status).toBe(1);
  });

  itIfGit('a file under secrets/ whose name git prints quoted is still refused by name', () => {
    stage('test/secrets/é.txt', 'nothing here\n');

    const r = scanStaged();
    expect(r.out).toContain('Secret files staged for commit:');
    expect(r.out).toContain('"test/secrets/\\303\\251.txt"');
    expect(r.status).toBe(1);

    expect(scanStaged('--allow-skipped').status).toBe(1);
  });

  itIfGit('a clean staged set prints nothing and exits 0, with or without --allow-skipped', () => {
    stage('src/app.js', 'const x = 1;\n');

    for (const r of [scanStaged(), scanStaged('--allow-skipped')]) {
      expect(r.out).toBe('');
      expect(r.status).toBe(0);
    }
  });
});
