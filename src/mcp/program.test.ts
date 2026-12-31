import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { MAX_NESTED_COMMANDS, READERS, resolveMcpProgram } from './program';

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
    ['a program on PATH', () => ['my-server', []], () => [path.join(bin, 'my-server')]],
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
    ['npx', ['--package=pkg@2.0.0-rc.1', 'run-it'], [{ name: 'pkg', version: '2.0.0-rc.1' }]],
    ['npm', ['exec', '--', 'pkg@1.0.0'], [{ name: 'pkg', version: '1.0.0' }]],
    ['uvx', ['mcp-server-git==2025.1.14'], [{ name: 'mcp-server-git', version: '2025.1.14' }]],
    ['uvx', ['--from', 'pkg[cli]==1.0', 'run-it'], [{ name: 'pkg', version: '1.0' }]],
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
    ['npx', ['-p', 'a@1.0.0', '-p', 'b', 'run-it'], 'npx is given b with no version'],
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
      ['uvx', ['--from', `git+https://${planted}@example.com/a`, 'run-it']],
      ['docker', ['run', '-e', `KEY=${planted}`, 'image']],
      ['node', [`--${planted}`]],
      ['deno', ['run', `https://${planted}@example.com/x.ts`]],
    ] as Array<[string, string[]]>) {
      expect(JSON.stringify(resolve(command, args)), command).not.toContain(planted);
    }
  });
});

describe('a command no reader knows', () => {
  // Each is on PATH, so its own file could be hashed: the reason is not that it was not found.
  const unknown = ['go', 'op', 'doppler', 'sudo', 'make', 'lua', 'dnx', 'dotnet', 'pwsh', 'my-launcher', 'my-runner'];
  const NO_READER = 'its command is not one this version knows, and it is given arguments, which can name another program to start';
  beforeAll(() => {
    for (const name of unknown) fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n# ${name}\n`, { mode: 0o755 });
    fs.mkdirSync(path.join(dir, 'go'));
    fs.mkdirSync(path.join(dir, 'python'));
  });

  it.each([
    ['go', ['run', 'example.com/pkg/cmd@latest']],
    ['go', ['run', 'example.com/pkg/cmd@v1.2.3']],
    ['dnx', ['Pkg', '--yes']],
    ['dnx', ['NuGet.Mcp.Server', '--source', 'https://api.nuget.org/v3/index.json', '--yes']],
    ['dotnet', ['tool', 'run', 'NuGet.Mcp.Server']],
    ['dotnet', ['tool', 'exec', 'NuGet.Mcp.Server@1.2.3']],
    ['op', ['run', '--', 'npx', '-y', 'pkg']],
    ['op', ['run', '--', 'npx', '-y', 'pkg@1.2.3']],
    ['pwsh', ['-Command', 'npx -y pkg']],
    ['doppler', ['run', '--', 'node', 'server.js']],
    ['sudo', ['-u', 'mcp', 'node', 'server.js']],
    ['make', ['serve']],
    ['lua', ['server.lua']],
    ['my-server', ['--port', '1']],
    ['my-server', ['stdio']],
    ['my-server', ['--api-url', 'https://api.example.com/v1', '--read-only']],
    ['my-launcher', ['some-mcp-server']],
    ['my-launcher', ['--profile', 'a', '--', 'server', '--port', '1']],
    ['my-launcher', ['@scope/pkg@1.2.3']],
    ['my-launcher', ['--quiet', 'node', 'server.js']],
    ['my-launcher', ['run', 'pkg']],
    ['my-launcher', ['--profile', 'a', 'exec', 'server']],
    ['my-launcher', ['pkg@latest']],
    ['my-launcher', ['pkg@^1.2.0']],
    ['my-launcher', ['@scope/pkg']],
    ['my-launcher', ['example.com/pkg/cmd@v1.2.3']],
    ['my-launcher', ['pkg==1.0']],
    ['my-launcher', ['pkg>=1.0']],
    ['my-launcher', ['npx', '-y', 'pkg']],
    ['my-launcher', ['--user', 'someone@example.com']],
    ['my-launcher', ['--version=1.2.3']],
    ['my-runner', ['some-mcp-server', '--yes']],
    ['my-runner', ['-y', 'some-mcp-server']],
    ['my-runner', ['Some.Mcp.Server', '--source', 'https://example.com/v3/index.json']],
    ['my-runner', ['--index-url=https://example.com/simple', 'some-mcp-server']],
    ['my-runner', ['--from', 'some-package', 'some-mcp-server']],
    ['my-runner', ['--prerelease', 'Some.Mcp.Server']],
    ['my-runner', ['git+https://example.com/some/mcp-server']],
    ['my-runner', ['npm:some-mcp-server']],
    ['my-runner', ['docker://example.com/mcp/some-server']],
    ['my-runner', ['https://example.com/some/server.js', '--port', '1']],
    ['my-runner', ['--script=https://example.com/some/server.py?ref=main']],
    ['my-runner', ['https://example.com/some-mcp-server-1.0.0.tgz']],
    ['my-server', ['--endpoint=https://api.example.com/v3/index.json']],
    ['my-server', ['https://example.com/sse']],
    ['my-server', ['--yes-to-all', '--sources', 'a,b', '--with-color']],
    ['my-runner', ['']],
  ])('%s %j is given an argument, and is not pinned to its own file', (command, args) => {
    for (const named of [command, path.join(bin, command), `${command}.exe`]) {
      const program = resolve(named, args);
      expect(program.unpinnable, named).toBe(NO_READER);
      expect(program.files, named).toEqual([]);
      expect(program.packages, named).toEqual([]);
    }
  });

  it('is not pinned when an argument is the path of a runtime or of a directory', () => {
    for (const args of [[path.join(bin, 'node'), script], [path.join(bin, 'go'), 'build'], [path.join(dir, 'go')], [path.join(dir, 'python'), '--read-only'], ['--repository', script, '--verbose']]) {
      expect(resolve('my-launcher', args).unpinnable, args.join(' ')).toBe(NO_READER);
    }
    expect(resolve('my-launcher', ['./bin/npx', 'pkg'], dir).unpinnable).toBe(NO_READER);
  });

  it('with no argument is pinned to its own file, whatever its name', () => {
    for (const command of ['my-server', ...unknown]) {
      const own = [{ path: path.join(bin, command), sha256: sha256(path.join(bin, command)) }];
      for (const named of [command, path.join(bin, command)]) {
        const program = resolve(named);
        expect(program.unpinnable, named).toBeUndefined();
        expect(program.files, named).toEqual(own);
        expect(program.packages, named).toEqual([]);
      }
    }
  });

  it('quotes no argument in its reason', () => {
    const planted = `planted${crypto.randomBytes(12).toString('hex')}`;
    for (const [command, args] of [
      ['go', ['run', `example.com/${planted}@latest`]],
      ['op', ['run', '--', 'npx', `pkg@${planted}`]],
      ['my-launcher', ['run', planted]],
      ['my-launcher', [`--token=${planted}`, '--', 'npx', 'pkg']],
      ['my-launcher', [`${planted}@latest`]],
      ['my-launcher', [`@${planted}/pkg`]],
      ['my-launcher', ['node', planted]],
      [path.join(bin, 'my-launcher'), [`${planted}==1.0`]],
      ['dnx', [planted, '--source', `https://user:${planted}@example.com/v3/index.json`, '--yes']],
      ['dotnet', ['tool', 'exec', planted, '--add-source', `https://${planted}@example.com/index.json`]],
      ['my-runner', [`--registry=https://user:${planted}@example.com/`, planted]],
      ['my-runner', [`git+https://user:${planted}@example.com/a.git`]],
      ['my-runner', [`https://user:${planted}@example.com/${planted}.js`]],
      ['my-runner', [`npm:${planted}`]],
    ] as Array<[string, string[]]>) {
      const program = resolve(command, args);
      expect(program.unpinnable, command).toBeDefined();
      expect(JSON.stringify({ ...program, executable: undefined }), command).not.toContain(planted);
    }
  });
});

describe('the words after a script, a package, a jar or an image', () => {
  const digest = `sha256:${'b2'.repeat(32)}`;
  const IMG = `ghcr.io/a/b@${digest}`;
  const FLOATING = 'npx is given pkg with no version, so each start can run another release';
  const NO_READER = 'its arguments start a command this version does not know, with arguments of its own, which can name another program to start';
  const LINE = 'one of its arguments is a line that begins with the name of a runtime, a runner or another command, which can start any program';
  const INLINE = 'its code is in its arguments, which can start any program, and it names no program file';
  const abs = (name: string) => path.join(dir, name);
  const hashed = (...files: string[]) => files.map((file) => ({ path: file, sha256: sha256(file) }));

  beforeAll(() => {
    fs.mkdirSync(abs('lib'));
    for (const name of ['npx', 'npx-cli.js', 'npm-cli.js', 'pnpm.cjs', 'yarn.js', 'pipx', 'w.js', 's.ts']) fs.writeFileSync(path.join(abs('lib'), name), `// ${name}\n`);
    for (const name of ['dnx', 'tool']) fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n# ${name}\n`, { mode: 0o755 });
    fs.writeFileSync(abs('data.json'), '{}\n');
  });

  const unpinned = (command: string, args: string[], reason: string, baseDir?: string) => {
    const program = resolve(command, args, baseDir);
    expect(program.unpinnable, [command, ...args].join(' ')).toBe(reason);
  };

  it('a runner that is itself a script is read as that runner, at each name it has', () => {
    const node = path.join(bin, 'node');
    for (const [runtime, file] of [[node, 'npx'], ['node', 'npx-cli.js'], [node, 'npx-cli.js']]) {
      unpinned(runtime, [path.join(abs('lib'), file), '-y', 'pkg'], FLOATING);
      const program = resolve(runtime, [path.join(abs('lib'), file), '-y', 'pkg@1.2.3']);
      expect(program.unpinnable, file).toBeUndefined();
      expect(program.files, file).toEqual(hashed(...(runtime === node ? [node] : []), path.join(abs('lib'), file)));
      expect(program.packages, file).toEqual([{ name: 'pkg', version: '1.2.3' }]);
    }
    unpinned('node', [path.join(abs('lib'), 'npm-cli.js'), 'exec', 'pkg'], 'npm exec is given pkg with no version, so each start can run another release');
    unpinned('node', [path.join(abs('lib'), 'npm-cli.js'), 'start'], 'npm starts a script or command by name, which it finds when it starts');
    unpinned('node', [path.join(abs('lib'), 'pnpm.cjs'), 'dlx', 'pkg@latest'], 'pnpm dlx is given pkg with latest, not one exact version, so each start can run another release');
    unpinned('node', [path.join(abs('lib'), 'yarn.js'), 'dlx', 'pkg'], 'yarn dlx is given pkg with no version, so each start can run another release');
    unpinned('python3', [path.join(abs('lib'), 'pipx'), 'run', 'pkg'], 'pipx run is given pkg with no version, so each start can run another release');
  });

  it('a package that is a runner or a runtime of the table is read by its row', () => {
    unpinned('npx', ['-y', 'pnpm@9.0.0', 'dlx', 'pkg'], 'pnpm dlx is given pkg with no version, so each start can run another release');
    unpinned('npx', ['-y', 'npm@10.0.0', 'exec', 'pkg@latest'], 'npm exec is given pkg with latest, not one exact version, so each start can run another release');
    unpinned('uvx', ['pipx==1.7.1', 'run', 'pkg'], 'pipx run is given pkg with no version, so each start can run another release');
    unpinned('deno', ['run', '-A', 'npm:npx@10.0.0', '-y', 'pkg'], FLOATING);
    const script = path.join(abs('lib'), 's.ts');
    const program = resolve('npx', ['-y', 'tsx@4.0.0', script]);
    expect(program.unpinnable).toBeUndefined();
    expect(program.files).toEqual(hashed(script));
    expect(program.packages).toEqual([{ name: 'tsx', version: '4.0.0' }]);
    const both = resolve('npx', ['-y', 'pnpm@9.0.0', 'dlx', 'pkg@1.2.3']);
    expect(both.unpinnable).toBeUndefined();
    expect(both.packages).toEqual([{ name: 'pnpm', version: '9.0.0' }, { name: 'pkg', version: '1.2.3' }]);
  });

  it('the word after NAME=value words, or after --, is a command whatever it is', () => {
    unpinned('npx', ['-y', 'cross-env@7.0.3', 'MODE=x', 'npx', '-y', 'pkg'], FLOATING);
    unpinned('npx', ['-y', 'cross-env@7.0.3', 'MODE=x', 'LEVEL=y', 'npx', '-y', 'pkg'], FLOATING);
    unpinned('npx', ['-y', 'cross-env@7.0.3', 'MODE=x', 'dnx', 'Pkg'], NO_READER);
    unpinned('npx', ['-y', 'cross-env@7.0.3', 'MODE=x', 'not-installed'], 'a command its arguments start was not found on PATH');
    unpinned('npx', ['-y', 'gw@1.0.0', '--', 'npx', '-y', 'pkg'], FLOATING);
    unpinned('node', [script, '--', 'dnx', 'Pkg'], NO_READER);
    unpinned('uvx', ['gw==1.0', '--', 'tool', 'some-mcp-server'], NO_READER);
    const both = resolve('npx', ['-y', 'cross-env@7.0.3', 'MODE=x', 'npx', '-y', 'pkg@1.2.3']);
    expect(both.unpinnable).toBeUndefined();
    expect(both.packages).toEqual([{ name: 'cross-env', version: '7.0.3' }, { name: 'pkg', version: '1.2.3' }]);
    // A program with no argument, found after `--`, is hashed as the command it is.
    const own = resolve('npx', ['-y', 'gw@1.0.0', '--', 'tool']);
    expect(own.unpinnable).toBeUndefined();
    expect(own.files).toEqual(hashed(path.join(bin, 'tool')));
  });

  it('after -p, --package, --from or --spec a NAME=value word or -- is not the program: the word after it is a command', () => {
    const named: Array<[string, string[]]> = [
      ['npx', ['-p', 'a@1.0.0']],
      ['npx', ['--package=a@1.0.0']],
      ['pnpx', ['--package', 'a@1.0.0']],
      ['bunx', ['-p', 'a@1.0.0']],
      ['npm', ['exec', '--package', 'a@1.0.0']],
      ['pnpm', ['dlx', '--package', 'a@1.0.0']],
      ['yarn', ['dlx', '-p', 'a@1.0.0']],
      ['bun', ['x', '-p', 'a@1.0.0']],
      ['uvx', ['--from', 'a==1.0']],
      ['uv', ['tool', 'run', '--from', 'a==1.0']],
      ['pipx', ['run', '--spec', 'a==1.0']],
    ];
    for (const [command, args] of named) {
      unpinned(command, [...args, 'MODE=x', 'dnx', 'Pkg'], NO_READER);
      unpinned(command, [...args, 'MODE=x', 'LEVEL=y', 'dnx', 'Pkg', '--yes'], NO_READER);
      unpinned(command, [...args, 'MODE=x', '--', 'dnx', 'Pkg'], NO_READER);
      unpinned(command, [...args, 'MODE=/usr/x', 'dnx', 'Pkg'], NO_READER);
      // The runner takes the first `--` as the end of its own options; the next one is a word.
      unpinned(command, [...args, '--', '--', 'dnx', 'Pkg'], NO_READER);
      unpinned(command, [...args, '--', 'MODE=x', 'dnx', 'Pkg'], NO_READER);
      unpinned(command, [...args, 'MODE=x', 'npx', '-y', 'pkg'], FLOATING);
      unpinned(command, [...args, 'MODE=x', 'not-installed'], 'a command its arguments start was not found on PATH');
      unpinned('docker', ['run', '-i', IMG, command, ...args, 'MODE=x', 'dnx', 'Pkg'], NO_READER);
      // A command of the table after the words is read, and one found on PATH with no argument is hashed.
      const both = resolve(command, [...args, 'MODE=x', 'npx', '-y', 'pkg@1.2.3']);
      expect(both.unpinnable, command).toBeUndefined();
      expect(both.packages.map((pkg) => pkg.name), command).toEqual(['a', 'pkg']);
      const own = resolve(command, [...args, 'MODE=x', 'tool']);
      expect(own.unpinnable, command).toBeUndefined();
      expect(own.files, command).toEqual(hashed(path.join(bin, 'tool')));
      // A plain first word stays a program of the packages named, after the runner's own `--` too.
      for (const words of [['run-it', '--port', '1'], ['--', 'run-it', '--port', '1']]) {
        const program = resolve(command, [...args, ...words]);
        expect(program.unpinnable, command).toBeUndefined();
        expect(program.packages.map((pkg) => pkg.name), command).toEqual(['a']);
        expect(program.files, command).toEqual([]);
      }
    }
  });

  it('a word that names a command of the table is read as that command', () => {
    unpinned('npx', ['-p', 'a@1.0.0', 'npx', '-y', 'pkg'], FLOATING);
    unpinned('npx', ['--package=a@1.0.0', path.join(bin, 'npx'), '-y', 'pkg'], FLOATING);
    unpinned('uvx', ['--from', 'a==1.0', 'npx', '-y', 'pkg'], FLOATING);
    unpinned('pipx', ['run', '--spec', 'a==1.0', 'npx', '-y', 'pkg'], FLOATING);
    unpinned('node', [path.join(abs('lib'), 'w.js'), 'npx', '-y', 'pkg'], FLOATING);
    unpinned('node', [path.join(abs('lib'), 'w.js'), 'serve', path.join(bin, 'npx'), '-y', 'pkg'], FLOATING);
    unpinned('node', [path.join(abs('lib'), 'w.js'), path.join(bin, 'dnx'), 'Pkg'], NO_READER);
    unpinned('node', ['lib/w.js', './bin/npx', '-y', 'pkg'], FLOATING, dir);
    unpinned('java', ['-jar', abs('server.jar'), 'npx', '-y', 'pkg'], FLOATING);
    unpinned('bash', [abs('start.sh'), 'uvx', 'pkg'], 'uvx is given pkg with no version, so each start can run another release');
    unpinned('npx', ['-y', 'gw@1.0.0', '--stdio', 'npx -y pkg'], LINE);
    unpinned('npx', ['-y', 'gw@1.0.0', `${path.join(bin, 'npx')} -y pkg`], LINE);
    unpinned('npx', ['-p', 'a@1.0.0', 'npx -y pkg'], LINE);
    unpinned('npx', ['-y', 'gw@1.0.0', '--port=1', 'npx', '-y', 'pkg'], FLOATING);
    unpinned('npx', ['-p', 'a@1.0.0'], 'npx is given packages and no command');
    const program = resolve('npx', ['-p', 'a@1.0.0', 'npx', '-y', 'pkg@1.2.3']);
    expect(program.unpinnable).toBeUndefined();
    expect(program.packages).toEqual([{ name: 'a', version: '1.0.0' }, { name: 'pkg', version: '1.2.3' }]);
  });

  it('a word that follows an option is its value, and a word that names no command is an argument', () => {
    const pkg = [{ name: '@scope/pkg', version: '1.2.3' }];
    for (const args of [
      ['--runtime', 'node', '/some/dir'],
      ['--shell', path.join(bin, 'bash')],
      [path.join(dir, 'python'), path.join(dir, 'go'), abs('data.json')],
      ['stdio', '--toolsets', 'all', 'https://example.com/npx'],
      ['a line of words', '--note', 'another line'],
      ['--exec', 'other-tool'],
      ['--exec', 'npx'],
    ]) {
      const program = resolve('npx', ['-y', '@scope/pkg@1.2.3', ...args]);
      expect(program.unpinnable, args.join(' ')).toBeUndefined();
      expect(program.packages, args.join(' ')).toEqual(pkg);
      expect(program.files, args.join(' ')).toEqual([]);
    }
    const program = resolve('node', [script, '--port', '1']);
    expect(program.unpinnable).toBeUndefined();
    expect(program.files).toEqual(hashed(script));
    const named = resolve('npx', ['--package', 'a@1.0.0', 'run-it', '--port', '1']);
    expect(named.unpinnable).toBeUndefined();
    expect(named.packages).toEqual([{ name: 'a', version: '1.0.0' }]);
  });

  it('the command of a container is read for runners and floating versions, and its files are not hashed', () => {
    unpinned('docker', ['run', '-i', IMG, 'npx', '-y', 'pkg'], FLOATING);
    unpinned('docker', ['run', '--entrypoint', 'npx', IMG, '-y', 'pkg'], FLOATING);
    unpinned('docker', ['run', '--entrypoint=/usr/local/bin/npx', IMG, '-y', 'pkg'], FLOATING);
    unpinned('podman', ['run', '-i', IMG, '/usr/local/bin/uvx', 'pkg'], 'uvx is given pkg with no version, so each start can run another release');
    unpinned('docker', ['run', '-i', IMG, 'node', '/usr/lib/node_modules/npm/bin/npx-cli.js', '-y', 'pkg'], FLOATING);
    unpinned('docker', ['run', '-i', IMG, 'sh', '-c', 'npx -y pkg'], 'sh -c runs a shell line, which can start any program');
    unpinned('docker', ['run', '-i', IMG, '--', 'dnx', 'Pkg'], NO_READER);
    for (const args of [
      ['run', '-i', IMG, 'node', '/app/server.js'],
      ['run', '-i', '--rm', IMG, 'stdio', '--toolsets', 'all'],
      ['run', '--entrypoint', '/app/server', IMG],
      ['run', '-i', IMG, 'npx', '-y', 'pkg@1.2.3'],
    ]) {
      const program = resolve('docker', args);
      expect(program.unpinnable, args.join(' ')).toBeUndefined();
      expect(program.files, args.join(' ')).toEqual([]);
      expect(program.packages[0], args.join(' ')).toEqual({ name: 'ghcr.io/a/b', version: digest });
      expect(program.notCompared, args.join(' ')).toEqual(['docker, found through PATH']);
    }
  });

  it('a line is not read where a command stands, nor among the words of a command found, in a container too', () => {
    // Inside an image no file is looked for, so only the line itself can give the reason.
    for (const words of [
      ['--', 'npx -y pkg'],
      ['--', 'npx -y pkg@1.2.3'],
      ['--', '/usr/local/bin/npx -y pkg'],
      ['MODE=x', 'npx -y pkg'],
      ['MODE=x', 'LEVEL=y', '--', 'npx -y pkg'],
      ['env', 'npx -y pkg'],
      ['env', 'MODE=x', 'npx -y pkg'],
      ['cmd', '/c', 'npx -y pkg'],
      ['stdio', '--', 'uvx pkg'],
      ['node', 'npx -y pkg'],
      ['node', '/app/server.js', '--', 'npx -y pkg'],
      ['node', '--require', 'npx -y pkg', '/app/server.js'],
      ['java', '-jar', 'npx -y pkg'],
      ['npx', '-y', 'gw@1.0.0', 'MODE=x', 'npx -y pkg'],
      ['npx', '-p', 'a@1.0.0', 'node', 'npx -y pkg'],
      ['npx', '-p', 'a@1.0.0', 'MODE=x', 'npx -y pkg'],
      ['node', '/usr/lib/node_modules/npm/bin/npx-cli.js', '--registry', 'npx -y pkg', 'pkg@1.2.3'],
    ]) {
      unpinned('docker', ['run', '-i', IMG, ...words], LINE);
    }
    unpinned('docker', ['run', '--entrypoint', 'npx -y pkg', IMG], LINE);
    unpinned('podman', ['run', '--entrypoint', 'env', IMG, 'MODE=x', 'npx -y pkg'], LINE);
    // On this machine the same words give the same reason, not that a file of that name was not found.
    unpinned('node', [script, '--', 'npx -y pkg'], LINE);
    unpinned('npx', ['-y', 'cross-env@7.0.3', 'MODE=x', 'npx -y pkg'], LINE);
    unpinned('npx', ['-y', 'gw@1.0.0', '--', `${path.join(bin, 'npx')} -y pkg`], LINE);
    unpinned('java', ['-jar', abs('server.jar'), 'env', 'MODE=x', 'npx -y pkg'], LINE);
    unpinned('env', ['MODE=x', 'npx -y pkg'], LINE);
    unpinned('cmd', ['/c', 'npx -y pkg@1.2.3'], LINE);
    unpinned('node', [script, 'node', '--title', 'npx -y pkg', script], LINE);
    unpinned('node', [path.join(abs('lib'), 'npx-cli.js'), '--registry', 'npx -y pkg', 'pkg@1.2.3'], LINE);
    unpinned('npx', ['-p', 'a@1.0.0', 'node', '--title', 'npx -y pkg', script], LINE);
    // A line of other words is an argument, as before.
    for (const args of [['run', '-i', IMG, 'node', '/app/server.js', '--note', 'a line of words'], ['run', '-i', IMG, 'stdio', '--title', 'my server']]) {
      const program = resolve('docker', args);
      expect(program.unpinnable, args.join(' ')).toBeUndefined();
      expect(program.packages, args.join(' ')).toEqual([{ name: 'ghcr.io/a/b', version: digest }]);
    }
    const program = resolve('node', [script, 'node', '--title', 'my server', script]);
    expect(program.unpinnable).toBeUndefined();
    expect(program.files).toEqual(hashed(script));
  });

  it('a host path a container is given is said not to be compared, and a named volume is not', () => {
    const LINE_OF = 'the files of this machine that docker mounts into the container';
    for (const option of [['-v', `${dir}:/data`], ['--volume', './data:/data'], ['--mount', `type=bind,source=${dir},target=/data`], ['--mount', `src=${dir},dst=/data`]]) {
      const program = resolve('docker', ['run', '-i', ...option, IMG]);
      expect(program.unpinnable, option.join(' ')).toBeUndefined();
      expect(program.notCompared, option.join(' ')).toContain(LINE_OF);
      expect(JSON.stringify(program.notCompared), option.join(' ')).not.toContain(dir);
    }
    for (const option of [['-v', 'data:/data'], ['--mount', 'type=volume,source=data,target=/data']]) {
      expect(resolve('docker', ['run', '-i', ...option, IMG]).notCompared, option.join(' ')).not.toContain(LINE_OF);
    }
  });

  it('code in the arguments is not pinned, also when the runtime is named by path', () => {
    for (const [name, option] of [['node', '-e'], ['node', '--eval'], ['node', '-p'], ['python3', '-c'], ['bun', '-e']]) {
      for (const named of [name, path.join(bin, name)]) unpinned(named, [option, '1'], INLINE);
    }
    for (const name of ['ruby', 'perl', 'php']) fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n# ${name}\n`, { mode: 0o755 });
    for (const [name, option] of [['ruby', '-e'], ['perl', '-e'], ['php', '-r']]) unpinned(path.join(bin, name), [option, '1'], INLINE);
    unpinned(path.join(bin, 'bash'), ['-c', 'npx -y pkg'], 'bash -c runs a shell line, which can start any program');
  });

  it('uv run reads --with, --with-editable and --with-requirements as uvx does', () => {
    const server = abs('server.py');
    unpinned('uv', ['run', '--with', 'other', server], 'uv run is given other with no version, so each start can run another release');
    unpinned('uv', ['run', '--with-editable', dir, server], 'uv run adds packages from a directory or a requirements file');
    unpinned('uv', ['run', '--with-requirements', abs('requirements.txt'), server], 'uv run adds packages from a directory or a requirements file');
    const program = resolve('uv', ['run', '--with', 'other==1.0', server]);
    expect(program.unpinnable).toBeUndefined();
    expect(program.files).toEqual(hashed(server));
    expect(program.packages).toEqual([{ name: 'other', version: '1.0' }]);
  });

  it('commands named one inside the other are not read past the bound', () => {
    const chain = (count: number) => Array.from({ length: count }, () => ['-y', 'npx@10.0.0']).flat();
    const within = resolve('npx', [...chain(MAX_NESTED_COMMANDS), '-y', 'pkg@1.2.3']);
    expect(within.unpinnable).toBeUndefined();
    expect(within.packages).toHaveLength(MAX_NESTED_COMMANDS + 1);
    const reason = `its command names more than ${MAX_NESTED_COMMANDS} commands, one inside the other`;
    unpinned('npx', [...chain(MAX_NESTED_COMMANDS + 1), '-y', 'pkg@1.2.3'], reason);
    let program: ReturnType<typeof resolve> | undefined;
    expect(() => { program = resolve('npx', [...chain(20_000), '-y', 'pkg@1.2.3']); }).not.toThrow();
    expect(program?.unpinnable).toBe(reason);
    expect(() => { program = resolve('node', [script, ...Array.from({ length: 20_000 }, () => ['--', 'node', script]).flat()]); }).not.toThrow();
    expect(program?.unpinnable).toBe(reason);
  });

  it('quotes no argument in its reason', () => {
    const planted = `planted${crypto.randomBytes(12).toString('hex')}`;
    for (const [command, args] of [
      ['npx', ['-y', 'gw@1.0.0', '--stdio', `npx -y ${planted}`]],
      ['npx', ['-y', 'gw@1.0.0', `TOKEN=${planted}`, planted, planted]],
      ['npx', ['-y', 'gw@1.0.0', '--', planted, planted]],
      ['npx', ['-p', 'a@1.0.0', `./${planted}`, planted]],
      ['node', [script, 'npx', `pkg@${planted}`]],
      ['docker', ['run', '-v', `/${planted}:/data`, '--entrypoint', planted, IMG, 'npx', `git+https://${planted}@example.com/a`]],
      ['uv', ['run', '--with', `git+https://${planted}@example.com/a`, abs('server.py')]],
      [path.join(bin, 'node'), ['-e', planted]],
    ] as Array<[string, string[]]>) {
      const program = resolve(command, args);
      expect(program.unpinnable, command).toBeDefined();
      expect(JSON.stringify(program), command).not.toContain(planted);
    }
  });
});

describe('each row of the table, given a command that leaves its program open', () => {
  // One command for each row of READERS that leaves its program open: no version, no digest, no file.
  const open: Array<[string, string[], string]> = [
    ['node', ['-e', '1'], 'names no program file'],
    ['python3', ['-m', 'some_mcp_server'], 'finds its module when it starts'],
    ['bash', ['-c', 'npx some-mcp-server'], 'a shell line'],
    ['npx', ['-y', 'some-mcp-server'], 'npx is given some-mcp-server with no version'],
    ['pnpx', ['some-mcp-server@latest'], 'pnpx is given some-mcp-server with latest'],
    ['bunx', ['some-mcp-server'], 'bunx is given some-mcp-server with no version'],
    ['npm', ['exec', 'some-mcp-server'], 'npm exec is given some-mcp-server with no version'],
    ['pnpm', ['dlx', 'some-mcp-server'], 'pnpm dlx is given some-mcp-server with no version'],
    ['yarn', ['dlx', 'some-mcp-server'], 'yarn dlx is given some-mcp-server with no version'],
    ['uvx', ['some-mcp-server'], 'uvx is given some-mcp-server with no version'],
    ['uv', ['tool', 'run', 'some-mcp-server'], 'uv tool run is given some-mcp-server with no version'],
    ['pipx', ['run', 'some-mcp-server'], 'pipx run is given some-mcp-server with no version'],
    ['docker', ['run', '-i', '--rm', 'mcp/some-server:latest'], 'docker run is given an image without its @sha256: digest'],
    ['podman', ['run', '-i', '--rm', 'mcp/some-server'], 'podman run is given an image without its @sha256: digest'],
    ['bun', ['x', 'some-mcp-server'], 'bun x is given some-mcp-server with no version'],
    ['deno', ['run', '-A', 'npm:some-mcp-server'], 'deno run is given some-mcp-server with no version'],
    ['java', ['com.example.Server'], 'java is given a class name, not a jar'],
    ['ruby', ['-e', '1'], 'names no program file'],
    ['env', ['MODE=x', 'npx', '-y', 'some-mcp-server'], 'npx is given some-mcp-server with no version'],
    ['cmd', ['/c', 'npx', '-y', 'some-mcp-server'], 'npx is given some-mcp-server with no version'],
  ];

  it('has a case here for each row of READERS', () => {
    for (const { names } of READERS) expect(open.filter(([command]) => names.test(command)), String(names)).not.toEqual([]);
    for (const [command] of open) expect(READERS.filter(({ names }) => names.test(command)), command).toHaveLength(1);
  });

  it.each(open)('%s %j is not pinned', (command, args, reason) => {
    const program = resolve(command, args);
    expect(program.unpinnable).toContain(reason);
    expect(program.files).toEqual([]);
    expect(program.packages).toEqual([]);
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
