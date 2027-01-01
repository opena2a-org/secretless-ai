// What the built CLI does in a project folder it cannot write: a read-only
// checkout, a container mount without write access, a folder another user owns.
//
// The home and the temporary folder are writable folders of the test, so the
// project is the only thing a run cannot write. The same question for those
// two is held by src/unwritable-home-and-temp.test.ts.
//
// The project is made read-only with chmod, which does not bind every user:
// root writes there all the same. Each case asks, after the chmod, whether
// this process can still write, and where it can the case is reported as
// skipped with that reason, never as passed. Two cases bind everyone, root
// included: the comparison in a writable project, and a `.claude` that is a
// regular file, below which no one can make a path (ENOTDIR).
//
// Not repeated here: src/init.refused-paths.test.ts holds `init` on a single
// rule file it cannot write (.cursorrules, .windsurfrules) in a project that
// is writable otherwise, by calling init() and not the built CLI.
import { describe, it, expect, beforeEach, afterEach, type TestContext } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { CLI_PATH, githubToken, leaksRun, makeSandbox, removeSandbox, runCli, write, type Run, type Sandbox } from './mcp-env-secret.test-support';

// Made when the test runs, so no file holds one whole. Neither is a credential.
const IN_SOURCE = githubToken(5399);
const IN_ENV = githubToken(95399);

/** A stack-trace line. */
const STACK_LINE = /^[ \t]+at /m;

/** The lines `init` prints for work done. The comparison case holds them to the product's text. */
const CONFIGURED = /^\s*Configured: (?!none)/m;
const ENFORCED = /^\s*Enforced:/m;

/** What `init` lists under `Created:`, as paths from the project. */
function createdEntries(out: string): string[] {
  const lines = out.split('\n');
  const start = lines.findIndex((line) => line.trim() === 'Created:');
  if (start < 0) return [];
  const entries: string[] = [];
  for (const line of lines.slice(start + 1)) {
    const entry = /^\s*\+ (\S+)/.exec(line);
    if (!entry) break;
    entries.push(entry[1]);
  }
  return entries;
}

/** Every path of the project, the root as `.`, with its mode and, for a file, its content. */
function listing(project: string, name = '.'): string[] {
  const full = path.join(project, name);
  const stat = fs.lstatSync(full);
  const mode = (stat.mode & 0o777).toString(8);
  if (!stat.isDirectory()) return [`${name} ${mode} ${fs.readFileSync(full, 'base64')}`];
  return [`${name} ${mode}`, ...fs.readdirSync(full).sort().flatMap((entry) => listing(project, path.join(name, entry)))];
}

/** The project root and every path below it. */
function everyPath(dir: string): string[] {
  const below = fs.readdirSync(dir, { withFileTypes: true });
  return [dir, ...below.flatMap((entry) => (entry.isDirectory() ? everyPath(path.join(dir, entry.name)) : [path.join(dir, entry.name)]))];
}

function canWrite(target: string): boolean {
  try {
    fs.accessSync(target, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Takes the write permission from `targets`, runs `body`, and gives each its
 * mode back, whatever `body` did. Skips the case, with the reason, where this
 * process can write one of them all the same.
 */
function withoutWrite(ctx: TestContext, targets: string[], body: () => void): void {
  const modes = targets.map((target) => fs.statSync(target).mode & 0o777);
  try {
    targets.forEach((target, i) => fs.chmodSync(target, modes[i] & 0o555));
    const stillWritable = targets.filter(canWrite);
    if (stillWritable.length > 0) {
      ctx.skip(`not measured: this process can write ${stillWritable[0]} at a mode without write permission, as root can`);
    }
    body();
  } finally {
    targets.forEach((target, i) => fs.chmodSync(target, modes[i]));
  }
}

const describeIfBuilt = fs.existsSync(CLI_PATH) && process.platform !== 'win32' ? describe : describe.skip;

describeIfBuilt('the built CLI in a project folder that cannot be written', () => {
  let sb: Sandbox;

  beforeEach(() => {
    sb = makeSandbox();
    const temp = path.join(sb.root, 'temp');
    fs.mkdirSync(temp);
    sb.env.TMPDIR = temp;
  });

  afterEach(() => {
    removeSandbox(sb);
  });

  /** No stack-trace line, and neither of the made-up values. */
  function expectClean(ran: Run): void {
    expect(leaksRun(ran.out, [IN_SOURCE, IN_ENV], 12), 'a made-up value, or 12 characters of one, is in the output').toBe(false);
    expect(ran.out).not.toMatch(STACK_LINE);
  }

  /** `init` exits 1, names a path of the project, and says nothing was set up that was not. */
  function expectRefused(ran: Run): void {
    expectClean(ran);
    // 1, and not only nonzero: a run that was ended has no exit code at all.
    expect(ran.code, ran.out).toBe(1);
    expect(ran.out).toContain(sb.project);
    expect(ran.out).not.toMatch(CONFIGURED);
    expect(ran.out).not.toMatch(ENFORCED);
    expect(createdEntries(ran.out).filter((entry) => !fs.existsSync(path.join(sb.project, entry)))).toEqual([]);
  }

  it('comparison: in a writable project init exits 0 and prints the lines the cases below look for', () => {
    const ran = runCli(sb, ['init']);

    expectClean(ran);
    expect(ran.code, ran.out).toBe(0);
    expect(ran.out).toMatch(CONFIGURED);
    expect(ran.out).toMatch(ENFORCED);
    const created = createdEntries(ran.out);
    expect(created).toContain('.claude/settings.json');
    for (const entry of created) expect(fs.existsSync(path.join(sb.project, entry)), entry).toBe(true);
  });

  it('init where .claude is a regular file, so that no one can write below it: exits 1, names the path, changes nothing', () => {
    write(sb.project, '.claude', 'not a folder\n');
    const before = listing(sb.project);

    const ran = runCli(sb, ['init']);

    expectRefused(ran);
    expect(listing(sb.project)).toEqual(before);
  });

  it('init where the root and an empty .claude are read-only: exits 1, names the path, claims nothing, changes nothing', (ctx) => {
    const claudeDir = path.join(sb.project, '.claude');
    fs.mkdirSync(claudeDir);
    fs.chmodSync(sb.project, 0o755);
    fs.chmodSync(claudeDir, 0o755);

    withoutWrite(ctx, [claudeDir, sb.project], () => {
      const before = listing(sb.project);
      expect(before).toEqual(['. 555', '.claude 555']);

      const ran = runCli(sb, ['init']);

      expectRefused(ran);
      expect(listing(sb.project)).toEqual(before);
    });
  });

  it('init where .claude/settings.json and its folder are read-only: exits 1, names the path, leaves the file as it was', (ctx) => {
    const settings = write(sb.project, '.claude/settings.json', '{"permissions":{"allow":["Read"]}}');
    const before = fs.readFileSync(settings);

    withoutWrite(ctx, [settings, path.dirname(settings)], () => {
      const ran = runCli(sb, ['init']);

      expectRefused(ran);
      expect(fs.readFileSync(settings).equals(before)).toBe(true);
    });
  });

  it('verify, status and scan in a set-up project made read-only throughout: the exit codes and output they gave before', (ctx) => {
    const init = runCli(sb, ['init']);
    expect(init.code, init.out).toBe(0);
    // One finding for `scan` and one key for `verify`, so each has a verdict
    // that a project it failed to read would not give.
    write(sb.project, 'src/config.js', `const token = "${IN_SOURCE}";\n`);
    sb.env.GITHUB_TOKEN = IN_ENV;
    const read = (): Record<string, Run> => ({
      verify: runCli(sb, ['verify']),
      status: runCli(sb, ['status']),
      scan: runCli(sb, ['scan']),
    });

    const before = read();
    for (const ran of Object.values(before)) expectClean(ran);
    expect(before.verify.out).toMatch(/files read:.*\.claude\/settings\.json/);
    expect(before.verify.out).toMatch(/^\s*PASS /m);
    expect(before.verify.code).toBe(0);
    expect(before.status.out).toContain('Claude Code hook installed');
    expect(before.status.out).toMatch(/^\s*Protected\b/m);
    expect(before.status.code).toBe(0);
    expect(before.scan.out).toContain('src/config.js:1');
    expect(before.scan.code).toBe(1);

    withoutWrite(ctx, everyPath(sb.project), () => {
      const files = listing(sb.project);

      const after = read();

      for (const ran of Object.values(after)) expectClean(ran);
      // The whole output, which holds the verdict lines checked above.
      expect(after).toEqual(before);
      expect(listing(sb.project)).toEqual(files);
    });
  });
});
