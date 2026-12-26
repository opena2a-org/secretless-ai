/**
 * The two ways src/shared-catalog.ts loads `@opena2a/credential-patterns`.
 *
 * The package is an ES module and this tool is CommonJS. Node 21 and Node 22.0
 * to 22.11 refuse to `require()` an ES module, and package.json admits them,
 * so on those the catalog comes through a worker thread. A CLI that could not
 * load its catalog there would stop before any command ran: the prompt check
 * would end with a hook's non-blocking exit code and a prompt holding a
 * credential would be sent. These cases start the built CLI on a Node that
 * refuses, and expect the same refusal of the prompt as anywhere else.
 */
import { describe, it, expect, beforeAll, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { loadByRequire, loadByWorker, loadSharedPatterns, requireWarns, type SharedPattern } from './shared-catalog';

const DIST = path.resolve(__dirname, '..', 'dist');
const CLI = path.join(DIST, 'cli.js');
const LOADER = path.join(DIST, 'shared-catalog.js');

/**
 * What makes a child Node refuse to `require()` an ES module, as Node 21 and
 * 22.0 to 22.11 do unasked. A Node that reports no such feature refuses
 * already and takes no flag.
 */
const requireWorksHere = (process.features as { require_module?: boolean }).require_module === true;
const REFUSE_REQUIRE: readonly string[] = requireWorksHere ? ['--no-experimental-require-module'] : [];

const GH_TOKEN = ['ghp', '_', 'Q7wZk2Lm9Rt4'.repeat(3)].join('');

const dirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function node(args: readonly string[], options: { input?: string; home?: string } = {}) {
  const home = options.home ?? tempDir('shared-catalog-home-');
  const res = spawnSync(process.execPath, [...args], {
    input: options.input ?? '',
    env: { ...process.env, HOME: home, NO_COLOR: '1' },
    encoding: 'utf-8',
    timeout: 30_000,
  });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

const shape = (p: SharedPattern) =>
  ({ id: p.id, name: p.name, source: p.regex.source, flags: p.regex.flags, envPrefix: p.envPrefix, category: p.category });

describe('loading the shared catalog in this process', () => {
  it('the worker gives the list import() gives: same order, ids, names and expressions', async () => {
    const pkg = await import('@opena2a/credential-patterns');
    const viaWorker = loadByWorker();
    expect(viaWorker.map(shape)).toEqual(pkg.CREDENTIAL_PATTERNS.map(shape));
    for (const p of viaWorker) expect(p.regex, p.id).toBeInstanceOf(RegExp);
  });

  it('require() gives the same list where this Node allows it, and null where it does not', async () => {
    const pkg = await import('@opena2a/credential-patterns');
    const viaRequire = loadByRequire();
    if (requireWorksHere) {
      expect(viaRequire).not.toBeNull();
      expect(viaRequire!.map(shape)).toEqual(pkg.CREDENTIAL_PATTERNS.map(shape));
      expect(loadSharedPatterns().source).toBe(requireWarns() ? 'worker' : 'require');
    } else {
      expect(viaRequire).toBeNull();
      expect(loadSharedPatterns().source).toBe('worker');
    }
  });
});

describe('the Node releases whose require() of an ES module prints a warning', () => {
  it('are 22.12 and 23.0 to 23.4, and no release that refuses or loads quietly', () => {
    for (const version of ['22.12.0', '23.0.0', '23.4.0']) expect(requireWarns(version), version).toBe(true);
    for (const version of ['20.19.0', '20.19.5', '21.7.3', '22.11.0', '22.13.0', '22.20.0', '23.5.0', '24.0.0', '26.13.1']) {
      expect(requireWarns(version), version).toBe(false);
    }
  });

  it('the built CLI prints nothing on stderr for a prompt it lets through', () => {
    const res = node([CLI, 'hook', '--check-prompt'], { input: JSON.stringify({ prompt: 'list the files here' }) });
    expect(res).toEqual({ status: 0, stdout: '', stderr: '' });
  });
});

describe('the built CLI on a Node that refuses to require() an ES module', () => {
  beforeAll(() => {
    if (!fs.existsSync(CLI)) {
      throw new Error(`dist/cli.js is missing at ${CLI}; run \`npm run build\` first.`);
    }
  });

  it('that Node does refuse, and the loader answers through the worker with the whole catalog', async () => {
    const pkg = await import('@opena2a/credential-patterns');
    const probe = [
      'let refused = "";',
      'try { require("@opena2a/credential-patterns"); } catch (err) { refused = err.code; }',
      `const loaded = require(${JSON.stringify(LOADER)}).loadSharedPatterns();`,
      'console.log(JSON.stringify({ refused, source: loaded.source, ids: loaded.patterns.map((p) => p.id) }));',
    ].join('\n');
    const res = node([...REFUSE_REQUIRE, '-e', probe]);
    expect(res.stderr).toBe('');
    expect(res.status).toBe(0);
    expect(JSON.parse(res.stdout)).toEqual({
      refused: 'ERR_REQUIRE_ESM',
      source: 'worker',
      ids: pkg.CREDENTIAL_PATTERNS.map((p) => p.id),
    });
  });

  it('the prompt check still refuses a prompt with a credential: exit 2, block decision, no value', () => {
    const res = node([...REFUSE_REQUIRE, CLI, 'hook', '--check-prompt'], {
      input: JSON.stringify({ hook_event_name: 'UserPromptSubmit', prompt: `deploy with ${GH_TOKEN}` }),
    });
    expect(res.status).toBe(2);
    const lines = res.stdout.split('\n').filter((l) => l !== '');
    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0])).toEqual({ decision: 'block', reason: res.stderr.trimEnd() });
    expect(res.stderr).toContain('GitHub Token');
    expect(res.stdout + res.stderr).not.toContain(GH_TOKEN);
  });

  it('the prompt check lets a prompt with no credential through with exit 0 and no output', () => {
    const res = node([...REFUSE_REQUIRE, CLI, 'hook', '--check-prompt'], {
      input: JSON.stringify({ prompt: 'read $GITHUB_TOKEN from the environment' }),
    });
    expect(res).toEqual({ status: 0, stdout: '', stderr: '' });
  });

  it('scan reports the same credential there as on a Node that allows require()', () => {
    const project = tempDir('shared-catalog-project-');
    fs.writeFileSync(path.join(project, 'deploy.js'), `const token = '${GH_TOKEN}';\n`);
    const args = [CLI, 'scan', project, '--json'];
    const refused = node([...REFUSE_REQUIRE, ...args]);
    const allowed = node(args);
    expect(refused.stdout).toContain('github-pat');
    expect(refused.stdout).not.toContain(GH_TOKEN);
    expect({ status: refused.status, stdout: refused.stdout }).toEqual({ status: allowed.status, stdout: allowed.stdout });
  });
});
