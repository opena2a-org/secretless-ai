import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { FIRST_BINDING_VERSION, LAST_RELEASE_BEFORE_BINDING, wrapperOfUnreleasedVersion } from './protect';

/**
 * An entry whose wrapper, at a path other than this build's, reads a version
 * that was never released: above the last release without the binding check
 * and below the first with it. Such a wrapper was built from source between
 * the two, and its version does not say whether it checks its binding.
 *
 * mcp-status computes no binding state and no start verdict for it. Its line
 * says so in those words and gives the reason, and a footer counts the
 * entries left unchecked. It is never printed as on a wrapper that does not
 * check its binding, which is not known, and never dropped.
 *
 * mcp-status runs from the build (`dist/`), with HOME set to a scratch
 * directory and the local backend configured. No secret is stored.
 */

const CLI_PATH = path.resolve(__dirname, '..', '..', 'dist', 'cli.js');

const NOT_CHECKED = (name: string, version: string) =>
  `    ? ${name}: protected, but its binding state and start verdict were not checked: its wrapper reads version ${version}, which was never released, and a build with that version may or may not check its binding`;
const FOOTER = (count: number) =>
  `  ${count} protected server(s) were left unchecked: each runs through a wrapper of a version that was never released, so its binding state and start verdict were not checked, and no count above includes it.`;
const OLD_LINE = 'it runs through a wrapper that does not check its binding';
const REPOINTS = /^; `[^`]+ protect-mcp` re-points it to this version's wrapper$/;
const NOT_REWRITTEN = '; protect-mcp does not rewrite this config, so it does not re-point it';
const OWN_VERSION_UNREAD = "; this build's own version could not be read, so protect-mcp does not re-point it";

let home: string;
let project: string;
let scratch: string;

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-unreleased-wrapper-home-'));
  project = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-unreleased-wrapper-proj-'));
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-unreleased-wrapper-scratch-'));
  write(path.join(home, '.secretless-ai', 'config.json'), { backend: 'local' });
});

afterEach(() => {
  for (const dir of [home, project, scratch]) fs.rmSync(dir, { recursive: true, force: true });
});

function write(fullPath: string, content: unknown): void {
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  fs.writeFileSync(fullPath, JSON.stringify(content, null, 2));
}

/** A scratch wrapper file that reads `version` as an installed copy does (wrapper-version.json beside it). */
function scratchWrapper(label: string, version: string): string {
  const file = path.join(scratch, label, 'mcp-wrapper.js');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, '// a scratch wrapper: never started\n');
  fs.writeFileSync(path.join(path.dirname(file), 'wrapper-version.json'), JSON.stringify({ version }));
  return file;
}

/** An entry on `wrapper` that reads the pair cursor/server. */
const onWrapper = (wrapper: string, server: string) => ({
  command: wrapper,
  args: ['--server', server, '--client', 'cursor', '--', process.execPath, '-e', '0'],
});

/**
 * A copy of this build whose package.json gives a version that is not one,
 * so the CLI run from it cannot read its own version: dist/ copied, the
 * package's node_modules linked. Its cli.js.
 */
function unversionedBuild(): string {
  const root = path.join(scratch, 'secretless-ai-unversioned');
  fs.cpSync(path.dirname(CLI_PATH), path.join(root, 'dist'), { recursive: true });
  write(path.join(root, 'package.json'), { name: 'secretless-ai', version: 'unreleased' });
  fs.symlinkSync(path.resolve(__dirname, '..', '..', 'node_modules'), path.join(root, 'node_modules'));
  return path.join(root, 'dist', 'cli.js');
}

function mcpStatus(cli: string = CLI_PATH): { status: number | null; stdout: string; stderr: string } {
  const run = spawnSync(process.execPath, [cli, 'mcp-status'], {
    encoding: 'utf-8',
    cwd: project,
    env: { PATH: process.env.PATH, HOME: home, SECRETLESS_OS_KEYCHAIN: 'off', OPENA2A_TELEMETRY: 'off' },
  });
  return { status: run.status, stdout: run.stdout, stderr: run.stderr };
}

/** The line mcp-status prints for `name`. */
function lineOf(output: string, name: string): string {
  const line = output.split('\n').find((row) => row.startsWith(`    + ${name}: `) || row.startsWith(`    ? ${name}: `));
  expect(line, `no line for ${name} in:\n${output}`).toBeDefined();
  return line!;
}

describe('mcp-status on an entry whose wrapper reads a version that was never released', () => {
  it('says on the entry\'s line that its binding state and start verdict were not checked, and why, and counts it in a footer', () => {
    const pre = scratchWrapper('pre', '0.23.1');
    write(path.join(home, '.cursor', 'mcp.json'), { mcpServers: { alpha: onWrapper(pre, 'alpha') } });
    write(path.join(project, '.cursor', 'mcp.json'), { mcpServers: { beta: onWrapper(pre, 'beta') } });

    const { status, stdout, stderr } = mcpStatus();

    expect(stderr).toBe('');
    expect(status).toBe(0);
    // In a config protect-mcp rewrites, the line ends with the command that re-points the entry.
    const alpha = lineOf(stdout, 'alpha');
    expect(alpha.startsWith(NOT_CHECKED('alpha', '0.23.1')), alpha).toBe(true);
    expect(REPOINTS.test(alpha.slice(NOT_CHECKED('alpha', '0.23.1').length)), alpha).toBe(true);
    // In one it does not rewrite, with why nothing re-points it.
    expect(lineOf(stdout, 'beta')).toBe(NOT_CHECKED('beta', '0.23.1') + NOT_REWRITTEN);
    // Whether such a wrapper checks its binding is not known, so no line says it does not.
    expect(stdout).not.toContain(OLD_LINE);
    expect(stdout.split('\n')).toContain(FOOTER(2));
  });

  it('counts only such entries: one on a released wrapper below the binding check, and one on a wrapper that checks it, keep their own lines', () => {
    const entries: Record<string, string> = {
      released: LAST_RELEASE_BEFORE_BINDING,
      patch: '0.23.1',
      later: '0.23.9',
      candidate: `${FIRST_BINDING_VERSION}-rc.1`,
      first: FIRST_BINDING_VERSION,
    };
    write(path.join(home, '.cursor', 'mcp.json'), {
      mcpServers: Object.fromEntries(Object.entries(entries).map(([name, version]) => [name, onWrapper(scratchWrapper(name, version), name)])),
    });

    const { status, stdout } = mcpStatus();

    expect(status).toBe(0);
    for (const name of ['patch', 'later', 'candidate']) {
      const line = lineOf(stdout, name);
      expect(line.startsWith(NOT_CHECKED(name, entries[name])), line).toBe(true);
    }
    // 0.23.0 was released without the check: its line is the one for such a wrapper.
    expect(lineOf(stdout, 'released')).toContain(OLD_LINE);
    // A wrapper at the first version that checks is checked: an entry with no binding is reported as not bound.
    const first = lineOf(stdout, 'first');
    expect(first).not.toContain('were not checked');
    expect(first).not.toContain(OLD_LINE);
    expect(stdout).toContain('  1 protected server(s) are not bound, so the wrapper does not start them.');
    expect(stdout.split('\n')).toContain(FOOTER(3));
  });

  it('says and counts the same from a build that cannot read its own version, with why protect-mcp does not re-point the entry', () => {
    const pre = scratchWrapper('pre', '0.23.1');
    write(path.join(home, '.cursor', 'mcp.json'), { mcpServers: { alpha: onWrapper(pre, 'alpha') } });
    write(path.join(project, '.cursor', 'mcp.json'), { mcpServers: { beta: onWrapper(pre, 'beta') } });

    const { status, stdout } = mcpStatus(unversionedBuild());

    expect(status).toBe(0);
    expect(lineOf(stdout, 'alpha')).toBe(NOT_CHECKED('alpha', '0.23.1') + OWN_VERSION_UNREAD);
    expect(lineOf(stdout, 'beta')).toBe(NOT_CHECKED('beta', '0.23.1') + NOT_REWRITTEN);
    expect(stdout).not.toContain(OLD_LINE);
    expect(stdout.split('\n')).toContain(FOOTER(2));
  }, 60_000);

  it('has no such line and no such footer where no entry is on such a wrapper', () => {
    write(path.join(home, '.cursor', 'mcp.json'), {
      mcpServers: { old: onWrapper(scratchWrapper('old', '0.0.1'), 'old'), first: onWrapper(scratchWrapper('first', FIRST_BINDING_VERSION), 'first') },
    });

    const { stdout } = mcpStatus();

    expect(lineOf(stdout, 'old')).toContain(OLD_LINE);
    expect(stdout).not.toContain('were not checked');
    expect(stdout).not.toContain('left unchecked');
  });
});

describe('wrapperOfUnreleasedVersion', () => {
  const at = (version: string) => ({ build: 'version', version }) as const;

  it('holds for a version above the last release without the check and below the first with it, read by a build at or above the first', () => {
    const verdicts = (own: string | null) =>
      ['0.22.1', '0.23.0', '0.23.1', '0.23.9', '0.24.0-rc.1', '0.24.0', '0.25.0'].filter((v) => wrapperOfUnreleasedVersion(at(v), own));
    expect(verdicts('0.24.0')).toEqual(['0.23.1', '0.23.9', '0.24.0-rc.1']);
    expect(verdicts('0.25.0')).toEqual(['0.23.1', '0.23.9', '0.24.0-rc.1']);
    // A build that cannot read its own version compares with none.
    expect(verdicts(null)).toEqual(['0.23.1', '0.23.9', '0.24.0-rc.1']);
  });

  it('does not hold for this build\'s own file or a wrapper whose version is not read', () => {
    expect(wrapperOfUnreleasedVersion({ build: 'this' }, '0.24.0')).toBe(false);
    expect(wrapperOfUnreleasedVersion({ build: 'unread' }, '0.24.0')).toBe(false);
  });
});
