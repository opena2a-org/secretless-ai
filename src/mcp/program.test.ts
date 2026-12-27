import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { MAX_NESTED_COMMANDS, resolveMcpProgram } from './program';

/**
 * Which program a server's command names, form by form: the files hashed, the
 * packages read, or the reason it cannot be pinned. Nothing here is started.
 */

let dir: string;
let bin: string;
let script: string;

const sha256 = (file: string) => `sha256:${crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')}`;

beforeAll(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-program-')));
  bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  for (const name of ['my-server', 'node', 'npx', 'python3', 'uv', 'uvx', 'docker', 'bash', 'env', 'deno', 'bun', 'java', 'npm', 'pipx']) {
    fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n# ${name}\n`, { mode: 0o755 });
  }
  script = path.join(dir, 'server.js');
  for (const name of ['server.js', 'server.py', 'start.sh', 'server.jar', 'preload.js']) fs.writeFileSync(path.join(dir, name), `${name}\n`);
});
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

const resolve = (command: string, args: string[] = [], baseDir?: string) =>
  resolveMcpProgram(command, args, { env: { PATH: bin }, ...(baseDir === undefined ? {} : { baseDir }) });

describe('a command that names a program file', () => {
  const cases: Array<[string, () => [string, string[]], () => string[]]> = [
    ['a program on PATH', () => ['my-server', ['--port', '1']], () => [path.join(bin, 'my-server')]],
    ['a program by path', () => [path.join(bin, 'my-server'), []], () => [path.join(bin, 'my-server')]],
    ['node and a script', () => ['node', ['--enable-source-maps', '--env-file', '.env', script, 'arg']], () => [script]],
    ['node by path and a script', () => [path.join(bin, 'node'), [script]], () => [path.join(bin, 'node'), script]],
    ['node with a preloaded file', () => ['node', ['-r', path.join(dir, 'preload.js'), script]], () => [path.join(dir, 'preload.js'), script]],
    ['python and a script', () => ['python3', ['-uB', path.join(dir, 'server.py'), '-c', 'x']], () => [path.join(dir, 'server.py')]],
    ['a shell script', () => ['bash', [path.join(dir, 'start.sh'), '-c']], () => [path.join(dir, 'start.sh')]],
    ['uv run in a directory', () => ['uv', ['--directory', dir, 'run', 'server.py']], () => [path.join(dir, 'server.py')]],
    ['env before the command', () => ['env', ['MODE=x', 'node', script]], () => [script]],
    ['a jar', () => ['java', ['-jar', path.join(dir, 'server.jar')]], () => [path.join(dir, 'server.jar')]],
  ];
  it.each(cases)('%s', (_name, command, files) => {
    const program = resolve(...command());
    expect(program.unpinnable).toBeUndefined();
    expect(program.files).toEqual(files().map((file) => ({ path: file, sha256: sha256(file) })));
    expect(program.packages).toEqual([]);
  });

  it('records the executable started, and says a runtime found through PATH is not compared', () => {
    const program = resolve('node', [script]);
    expect(program.executable).toEqual({ path: path.join(bin, 'node'), sha256: sha256(path.join(bin, 'node')) });
    expect(program.notCompared).toEqual(['node, found through PATH']);
  });

  it('reads a relative script from the project directory, and pins none without one', () => {
    expect(resolve('node', ['./server.js'], dir).files.map((file) => file.path)).toEqual([script]);
    expect(resolve('node', ['./server.js']).unpinnable).toContain('relative path');
  });
});

describe('a package runner', () => {
  const digest = `sha256:${'a1'.repeat(32)}`;
  it.each([
    ['npx', ['-y', '@scope/pkg@1.2.3', '--flag'], [{ name: '@scope/pkg', version: '1.2.3' }]],
    ['npx', ['--package=pkg@2.0.0-rc.1', 'cmd'], [{ name: 'pkg', version: '2.0.0-rc.1' }]],
    ['npm', ['exec', '--', 'pkg@1.0.0'], [{ name: 'pkg', version: '1.0.0' }]],
    ['uvx', ['mcp-server-git==2025.1.14'], [{ name: 'mcp-server-git', version: '2025.1.14' }]],
    ['uvx', ['--from', 'pkg[cli]==1.0', 'cmd'], [{ name: 'pkg', version: '1.0' }]],
    ['uv', ['tool', 'run', 'pkg@1.0.1'], [{ name: 'pkg', version: '1.0.1' }]],
    ['pipx', ['run', 'pkg==3.1'], [{ name: 'pkg', version: '3.1' }]],
    ['deno', ['run', '-A', 'npm:pkg@1.0.0'], [{ name: 'pkg', version: '1.0.0' }]],
    ['docker', ['run', '-i', '--rm', '-e', 'NAME', `ghcr.io/a/b@${digest}`], [{ name: 'ghcr.io/a/b', version: digest }]],
  ])('%s %j is pinned to an exact version', (command, args, packages) => {
    const program = resolve(command, args);
    expect(program.unpinnable).toBeUndefined();
    expect(program.packages).toEqual(packages);
  });

  it.each([
    ['npx', ['-y', 'pkg'], 'npx is given pkg with no version'],
    ['npx', ['pkg@latest'], 'npx is given pkg with latest'],
    ['npx', ['pkg@^1.2.0'], 'npx is given pkg with ^1.2.0'],
    ['npx', ['pkg@1.2'], 'npx is given pkg with 1.2'],
    ['npx', ['-p', 'a@1.0.0', '-p', 'b', 'cmd'], 'npx is given b with no version'],
    ['npx', ['--unheard-of', 'pkg@1.0.0'], 'an option this version does not know'],
    ['npx', ['-c', 'pkg'], 'a shell line'],
    ['npm', ['start'], 'by name'],
    ['uvx', ['pkg'], 'uvx is given pkg with no version'],
    ['uvx', ['pkg==1.*'], 'not one exact version'],
    ['uvx', ['--with', 'other', 'pkg==1.0'], 'uvx is given other with no version'],
    ['uv', ['run', 'my-command'], 'by name'],
    ['docker', ['run', '-i', 'mcp/github:1.0'], 'without its @sha256: digest'],
    ['docker', ['mcp', 'gateway'], 'without `run`'],
  ])('%s %j cannot be pinned', (command, args, reason) => {
    expect(resolve(command, args).unpinnable).toContain(reason);
  });
});

describe('a command that leaves its program open', () => {
  it.each([
    ['python3', ['-m', 'server'], 'finds its module when it starts'],
    ['bash', ['-c', 'npx pkg'], 'a shell line'],
    ['bash', ['-lc', 'npx pkg'], 'a shell line'],
    ['node', ['-e', '1'], 'names no program file'],
    ['bun', ['run', 'start'], 'by name'],
    ['deno', ['run', 'https://example.com/x.ts'], 'a URL'],
    ['not-installed', [], 'not found on PATH'],
    ['${HOME}/server', [], 'variable the client fills in'],
  ])('%s %j', (command, args, reason) => {
    expect(resolve(command, args).unpinnable).toContain(reason);
  });

  it('names a script that is not there by its error, not its path', () => {
    expect(resolve('node', [path.join(dir, 'gone.js')]).unpinnable).toBe('the script could not be read (ENOENT)');
  });

  it('quotes no argument: a credential in a URL or after an unknown option is not in the reason', () => {
    const planted = `planted${crypto.randomBytes(12).toString('hex')}`;
    for (const [command, args] of [
      ['npx', [`git+https://user:${planted}@example.com/a.git`]],
      ['npx', [`pkg@${planted}`]],
      ['npx', [`--token=${planted}`, 'pkg@1.0.0']],
      ['uvx', ['--from', `git+https://${planted}@example.com/a`, 'cmd']],
      ['docker', ['run', '-e', `KEY=${planted}`, 'image']],
      ['node', [`--${planted}`]],
      ['deno', ['run', `https://${planted}@example.com/x.ts`]],
    ] as Array<[string, string[]]>) {
      expect(JSON.stringify(resolve(command, args)), command).not.toContain(planted);
    }
  });
});

describe('a command that starts another, env or cmd /c inside the next', () => {
  const NOT_READ = `its command starts another through more than ${MAX_NESTED_COMMANDS} env or cmd commands, one inside the other`;
  const envs = (count: number) => Array.from({ length: count }, () => 'env');

  it('is read through as many as the bound allows', () => {
    // `env` is the command, so the arguments hold one fewer.
    const program = resolve('env', [...envs(MAX_NESTED_COMMANDS - 1), 'node', script]);
    expect(program.unpinnable).toBeUndefined();
    expect(program.files).toEqual([{ path: script, sha256: sha256(script) }]);
  });

  it('is not read past the bound, and names no file', () => {
    const program = resolve('env', [...envs(MAX_NESTED_COMMANDS), 'node', script]);
    expect(program.unpinnable).toBe(NOT_READ);
    expect(program.files).toEqual([]);
    const mixed = resolve('cmd', ['/c', ...envs(MAX_NESTED_COMMANDS - 1), 'cmd', '/C', 'node', script]);
    expect(mixed.unpinnable).toBe(NOT_READ);
  });

  // Read one command inside the next to its end, each of these needs more
  // stack than a process has: without the bound the call throws a RangeError.
  it.each([
    ['env', () => envs(20_000)],
    ['env with a name set', () => envs(20_000).flatMap((env) => ['MODE=x', env])],
    ['cmd /c', () => envs(20_000).flatMap(() => ['/c', 'cmd'])],
  ])('a chain of %s longer than the stack is given its reason, not thrown', (_name, chain) => {
    const args = [...chain(), 'node', script];
    let program: ReturnType<typeof resolve> | undefined;
    expect(() => { program = resolve(args[0] === '/c' ? 'cmd' : 'env', args); }).not.toThrow();
    expect(program?.unpinnable).toBe(NOT_READ);
    expect(program?.files).toEqual([]);
    expect(program?.notCompared.length).toBeLessThanOrEqual(MAX_NESTED_COMMANDS + 1);
  });
});
