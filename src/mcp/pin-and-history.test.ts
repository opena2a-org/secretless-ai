import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { HISTORY_FILE, HISTORY_MAX_BYTES, HISTORY_OLDER_FILE, readHistory, recordHandOver } from './history';
import type { HandOver } from './history';

/**
 * The record of each hand-over and the pin of each server's program, through
 * the built CLI and the built wrapper: a start writes a line with names and
 * no value, a changed program is not started, and a planted value is in no
 * file and no output of either.
 */

const DIST = path.resolve(__dirname, '..', '..', 'dist');
const CLI = path.join(DIST, 'cli.js');
const WRAPPER = path.join(DIST, 'mcp-wrapper.js');
const NAMES = ['DEMO_API_KEY', 'OTHER_SERVICE_TOKEN'];

let root: string;
let home: string;
let project: string;
let server: string;
let sentinel: string;
/** Made for each test, and in no file of this repository. */
let values: string[];
/** Everything the commands and the wrapper printed in this test. */
let printed: string;

const dataDir = () => path.join(home, '.secretless-ai');
const configFile = () => path.join(home, '.cursor', 'mcp.json');
const sha256 = (data: string | Buffer) => crypto.createHash('sha256').update(data).digest('hex');

/** A server that writes the environment it was given to `sentinel`. */
const serverSource = (note = '') =>
  `// ${note}\nrequire('fs').writeFileSync(${JSON.stringify(sentinel)}, JSON.stringify(process.env));\n`;

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-pin-')));
  [home, project] = ['home', 'project'].map((name) => path.join(root, name));
  for (const dir of [home, project, dataDir()]) fs.mkdirSync(dir, { recursive: true });
  // As `backend set local` leaves it: `local` is the encrypted file.
  fs.writeFileSync(path.join(dataDir(), 'config.json'), JSON.stringify({ backend: 'local' }));
  server = path.join(root, 'server.js');
  sentinel = path.join(root, 'started.json');
  fs.writeFileSync(server, serverSource());
  values = NAMES.map(() => ['planted', crypto.randomBytes(20).toString('hex')].join(''));
  printed = '';
});
afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

/** `first`: directories looked in before the ones of PATH. */
function run(file: string, args: string[], cwd = project, first: string[] = []) {
  const res = spawnSync(process.execPath, [file, ...args], {
    cwd,
    encoding: 'utf-8',
    timeout: 60_000,
    env: { PATH: [...first, process.env.PATH].join(path.delimiter), HOME: home, USER: 'demo', SECRETLESS_OS_KEYCHAIN: 'off', OPENA2A_TELEMETRY: 'off' },
  });
  printed += res.stdout + res.stderr;
  return { status: res.status, out: res.stdout + res.stderr };
}
const cli = (...args: string[]) => run(CLI, args);

function writeConfig(entry: { command: string; args: string[] }, name = 'demo', file = configFile()): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const env = Object.fromEntries(NAMES.map((key, i) => [key, values[i]]));
  fs.writeFileSync(file, JSON.stringify({ mcpServers: { [name]: { ...entry, env } } }));
}

/** Start the protected entry as a client does: its command and args, as the config holds them. */
function start(name = 'demo', file = configFile(), cwd = project, first: string[] = []) {
  const entry = JSON.parse(fs.readFileSync(file, 'utf-8')).mcpServers[name] as { command: string; args: string[] };
  expect(entry.command).toBe(WRAPPER);
  return run(WRAPPER, entry.args, cwd, first);
}

/** Take the binding's id out of the protected entry, and leave its command and arguments as they are. */
function dropBindingId(name = 'demo', file = configFile()): void {
  const config = JSON.parse(fs.readFileSync(file, 'utf-8'));
  const args = config.mcpServers[name].args as string[];
  const at = args.indexOf('--binding');
  expect(at).toBeGreaterThan(-1);
  expect(at).toBeLessThan(args.indexOf('--'));
  config.mcpServers[name].args = [...args.slice(0, at), ...args.slice(at + 2)];
  fs.writeFileSync(file, JSON.stringify(config));
}

const started = (): Record<string, string> | undefined =>
  fs.existsSync(sentinel) ? JSON.parse(fs.readFileSync(sentinel, 'utf-8')) as Record<string, string> : undefined;
const historyText = () => fs.readFileSync(path.join(dataDir(), HISTORY_FILE), 'utf-8');

/** Each form of a planted value that must not be written: itself, encodings of it, hashes of it. */
function forms(value: string): string[] {
  return [
    value,
    Buffer.from(value).toString('base64').replace(/=+$/, ''),
    Buffer.from(value).toString('hex'),
    ...['sha256', 'sha1', 'md5', 'sha512'].flatMap((name) => (['hex', 'base64'] as const).map((as) =>
      crypto.createHash(name).update(value).digest(as).replace(/=+$/, ''))),
    // A part of it is a leak too.
    value.slice(0, 16),
    value.slice(-12),
  ];
}

/** The places a planted value was found, by name: empty when it is nowhere. */
function leaks(places: Record<string, string>): string[] {
  return Object.entries(places).flatMap(([place, text]) =>
    values.flatMap((value, i) => (forms(value).some((form) => text.includes(form)) ? [`${NAMES[i]} in ${place}`] : [])));
}

describe('the record of a hand-over', () => {
  it('a start appends one line with the names of the secrets and the program, and nothing of a value', () => {
    writeConfig({ command: 'node', args: [server] });
    expect(cli('protect-mcp').status).toBe(0);
    const before = Date.now();
    expect(start().status).toBe(0);

    // The server got the values, so the record is of a real hand-over.
    expect(NAMES.map((name) => started()?.[name])).toEqual(values);
    const lines = historyText().split('\n').filter(Boolean);
    expect(lines).toHaveLength(1);
    const record = JSON.parse(lines[0]) as HandOver;
    // Every field, so one added later is looked at here.
    expect(Object.keys(record).sort()).toEqual(['client', 'config', 'packages', 'pin', 'program', 'schema', 'secrets', 'server', 'time']);
    expect(record).toMatchObject({ schema: 1, config: configFile(), client: 'cursor', server: 'demo', secrets: NAMES, packages: [], pin: 'pinned' });
    expect(Date.parse(record.time)).toBeGreaterThanOrEqual(before);
    expect(record.program[1]).toEqual({ path: server, sha256: `sha256:${sha256(fs.readFileSync(server))}` });
    expect(path.basename(record.program[0].path)).toBe('node');
    expect(fs.statSync(path.join(dataDir(), HISTORY_FILE)).mode & 0o777).toBe(0o600);

    expect(start().status).toBe(0);
    const history = cli('mcp-status', '--history');
    expect(history.status).toBe(0);
    expect(history.out).toContain('2 start(s) recorded.');
    expect(history.out).toContain(`secrets: ${NAMES.join(', ')}`);
    expect(history.out).toContain(`config:  ${configFile()}`);
  });

  it('PLANTED FAULT: a planted value is in no output and no file the record or the pins write', () => {
    writeConfig({ command: 'node', args: [server] });
    cli('protect-mcp');
    start();
    cli('mcp-status');
    fs.writeFileSync(server, serverSource('changed'));
    start();
    cli('mcp-status');
    cli('mcp-pin', 'demo');
    start();
    cli('mcp-status', '--history');
    cli('inventory');
    cli('inventory', '--json');

    const files = Object.fromEntries(
      fs.readdirSync(dataDir()).map((name) => path.join(dataDir(), name)).filter((file) => fs.statSync(file).isFile())
        .map((file) => [path.basename(file), fs.readFileSync(file, 'utf-8')]),
    );
    expect(Object.keys(files)).toEqual(expect.arrayContaining([HISTORY_FILE, 'mcp-pins.json', 'instruction-files.json']));
    expect(printed).toContain('start(s) recorded');
    expect(leaks({ ...files, 'the output': printed })).toEqual([]);

    // The same search finds each form of a value put there, so an empty list means it is not there.
    for (const form of forms(values[1])) {
      expect(leaks({ ...files, [HISTORY_FILE]: `${files[HISTORY_FILE]}{"x":"${form}"}\n` })).toContain(`${NAMES[1]} in ${HISTORY_FILE}`);
      expect(leaks({ 'the output': `${printed}${form}` })).toContain(`${NAMES[1]} in the output`);
    }
  });

  it('hands nothing over when the line cannot be written', () => {
    writeConfig({ command: 'node', args: [server] });
    cli('protect-mcp');
    fs.mkdirSync(path.join(dataDir(), HISTORY_FILE));
    const res = start();
    expect(res.status).toBe(1);
    expect(res.out).toContain('could not be written');
    expect(started()).toBeUndefined();
    expect(cli('mcp-status', '--history').status).toBe(1);
  });

  it('is kept to its bound, with the newest starts in two files', () => {
    const dir = path.join(root, 'bounded');
    const record = (n: number): HandOver => ({
      schema: 1, time: new Date(n).toISOString(), config: 'c'.repeat(64 * 1024), client: 'cursor', server: `s${n}`,
      secrets: ['NAME'], program: [], packages: [], pin: 'unpinned',
    });
    for (let n = 0; n < 60; n++) recordHandOver(dir, record(n));
    for (const name of [HISTORY_FILE, HISTORY_OLDER_FILE]) {
      expect(fs.statSync(path.join(dir, name)).size).toBeLessThanOrEqual(HISTORY_MAX_BYTES);
    }
    expect(fs.readdirSync(dir).sort()).toEqual([HISTORY_OLDER_FILE, HISTORY_FILE].sort());
    const kept = readHistory(dir).records.map((r) => Number(r.server.slice(1)));
    expect(kept[kept.length - 1]).toBe(59);
    expect(kept).toEqual(Array.from({ length: kept.length }, (_, i) => 60 - kept.length + i));
  });

  it('says that a line is not a start, and exits 1', () => {
    fs.writeFileSync(path.join(dataDir(), HISTORY_FILE), '{"schema":1}\nnot json\n');
    const res = cli('mcp-status', '--history');
    expect(res.status).toBe(1);
    expect(res.out).toContain('2 line(s) of the record are not a start');
  });
});

describe('the pin of a server', () => {
  it('a changed program is not started and gets no secret, until mcp-pin accepts it', () => {
    writeConfig({ command: 'node', args: [server] });
    const protectedRun = cli('protect-mcp');
    expect(protectedRun.out).toContain('1 server(s) pinned to the program they start:');
    const before = sha256(fs.readFileSync(server));
    expect(cli('mcp-status').out).toContain(`program pinned: ${server} sha256:${before}`);

    fs.writeFileSync(server, serverSource('another program'));
    const after = sha256(fs.readFileSync(server));
    const refused = start();
    expect(refused.status).toBe(1);
    expect(started()).toBeUndefined();
    expect(fs.existsSync(path.join(dataDir(), HISTORY_FILE))).toBe(false);
    expect(refused.out).toContain('is not the one it is pinned to, so no secret was read. The server was not started.');
    expect(refused.out).toContain(`pinned: ${server} sha256:${before}`);
    expect(refused.out).toContain(`now: ${server} sha256:${after}`);
    expect(refused.out).toContain('mcp-pin cursor/demo');

    const status = cli('mcp-status').out;
    expect(status).toContain('! demo: protected and bound, but its program is not the one it is pinned to, so the wrapper does not start it');
    expect(status).toContain('program changed since it was pinned:');

    // protect-mcp run again does not accept the change.
    expect(cli('protect-mcp').out).toContain('1 server(s) do not start');
    expect(start().status).toBe(1);
    expect(started()).toBeUndefined();

    const pinned = cli('mcp-pin', 'cursor/demo');
    expect(pinned.status).toBe(0);
    expect(pinned.out).toContain(`now: ${server} sha256:${after}`);
    expect(start().status).toBe(0);
    expect(started()?.[NAMES[0]]).toBe(values[0]);
  });

  it('a program that is gone is refused as changed', () => {
    writeConfig({ command: 'node', args: [server] });
    cli('protect-mcp');
    fs.rmSync(server);
    const res = start();
    expect(res.status).toBe(1);
    expect(res.out).toContain('now: the script could not be read (ENOENT)');
  });

  it('a floating version is shown as not pinnable with the reason, and an exact one as pinned', () => {
    writeConfig({ command: 'npx', args: ['-y', 'some-mcp-server'] });
    writeConfig({ command: 'npx', args: ['-y', 'some-mcp-server@1.2.3'] }, 'exact', path.join(home, '.windsurf', 'mcp.json'));
    const out = cli('protect-mcp').out;
    expect(out).toContain('1 server(s) cannot be pinned');
    const status = cli('mcp-status').out;
    expect(status).toContain('program cannot be pinned: npx is given some-mcp-server with no version, so each start can run another release');
    expect(status).toContain('program pinned: some-mcp-server@1.2.3');
    const pin = cli('mcp-pin', 'demo');
    expect(pin.status).toBe(1);
    expect(pin.out).toContain('not pinned: npx is given some-mcp-server with no version');
  });

  /**
   * Protect the servers of the project's .mcp.json and start each as a client
   * does. Every command they name is a file of `bin` or of `root` that does
   * nothing, so nothing is fetched and no real runner is started.
   */
  function protectAndStart(servers: Record<string, { command: string; args: string[] }>, bin: string) {
    const file = path.join(project, '.mcp.json');
    const env = Object.fromEntries(NAMES.map((key, i) => [key, values[i]]));
    fs.writeFileSync(file, JSON.stringify({ mcpServers: Object.fromEntries(Object.entries(servers).map(([name, entry]) => [name, { ...entry, env }])) }));
    const protect = run(CLI, ['protect-mcp'], project, [bin]).out;
    const status = run(CLI, ['mcp-status'], project, [bin]).out;
    for (const name of Object.keys(servers)) expect(start(name, file, project, [bin]).status, name).toBe(0);
    const lines = historyText().split('\n').filter(Boolean).map((line) => JSON.parse(line) as HandOver);
    expect(lines.map((line) => line.server)).toEqual(Object.keys(servers));
    // The planted values are in the config's env: none is in the record or in what was printed.
    expect(leaks({ history: historyText(), printed })).toEqual([]);
    return { protect, status, records: Object.fromEntries(lines.map((line) => [line.server, line])) };
  }

  function fakePrograms(names: string[]): { bin: string; lib: string } {
    const [bin, lib] = ['bin', 'lib'].map((name) => path.join(root, name));
    fs.mkdirSync(bin);
    fs.mkdirSync(lib);
    for (const name of names) fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n# ${name}\n`, { mode: 0o755 });
    for (const name of ['npx', 'npx-cli.js']) fs.writeFileSync(path.join(lib, name), `// ${name}\n`);
    return { bin, lib };
  }

  const NO_READER = 'its command is not one this version knows, and it is given arguments, which can name another program to start';
  const NO_VERSION = 'npx is given some-mcp-server with no version, so each start can run another release';

  it('a command with no reader that is given an argument is shown as not pinnable, not as pinned to its own file', () => {
    const { bin } = fakePrograms(['go', 'dnx', 'op', 'pwsh', 'my-server', 'npx']);
    const servers = {
      go: { command: 'go', args: ['run', 'example.com/some/mcp-server@latest'] },
      dnx: { command: 'dnx', args: ['Some.Mcp.Server', '--yes'] },
      op: { command: 'op', args: ['run', '--', 'npx', '-y', 'some-mcp-server'] },
      pwsh: { command: 'pwsh', args: ['-Command', 'npx -y some-mcp-server'] },
      local: { command: path.join(bin, 'my-server'), args: ['--port', '1'] },
    };
    const { protect, status, records } = protectAndStart(servers, bin);
    expect(protect).toContain('5 server(s) cannot be pinned');
    expect(status.match(/program cannot be pinned: (.*)/g)).toEqual(Object.keys(servers).map(() => `program cannot be pinned: ${NO_READER}`));
    expect(status).not.toContain('program pinned:');
    for (const name of Object.keys(servers)) expect(records[name], name).toMatchObject({ pin: 'unpinnable', unpinnable: NO_READER, packages: [] });
    const pinsFile = path.join(dataDir(), 'mcp-pins.json');
    if (fs.existsSync(pinsFile)) expect(JSON.parse(fs.readFileSync(pinsFile, 'utf-8')).pins).toEqual([]);
    const pin = run(CLI, ['mcp-pin', '--all'], project, [bin]);
    expect(pin.status).toBe(1);
    expect(pin.out.match(/not pinned: (.*)/g)).toEqual(Object.keys(servers).map(() => `not pinned: ${NO_READER}`));
  });

  it('a program with no argument is pinned to its own file, and a start of it is recorded as pinned', () => {
    const { bin } = fakePrograms(['my-server']);
    const own = path.join(bin, 'my-server');
    const { status, records } = protectAndStart({ byName: { command: 'my-server', args: [] }, byPath: { command: own, args: [] } }, bin);
    const line = `program pinned: ${own} sha256:${sha256(fs.readFileSync(own))}`;
    expect(status.match(/program pinned: .*/g)).toEqual([line, line]);
    expect(status).not.toContain('cannot be pinned');
    for (const name of ['byName', 'byPath']) expect(records[name], name).toMatchObject({ pin: 'pinned', program: [{ path: own }] });
  });

  it('npx started as a script of node is read as npx: a floating version is not pinnable, an exact one is pinned', () => {
    const { bin, lib } = fakePrograms(['npx']);
    const [node, npx, cli] = [process.execPath, path.join(lib, 'npx'), path.join(lib, 'npx-cli.js')];
    const floating = protectAndStart({
      byPath: { command: node, args: [npx, '-y', 'some-mcp-server'] },
      byName: { command: 'node', args: [cli, '-y', 'some-mcp-server'] },
    }, bin);
    expect(floating.status.match(/program cannot be pinned: (.*)/g)).toEqual([`program cannot be pinned: ${NO_VERSION}`, `program cannot be pinned: ${NO_VERSION}`]);
    expect(floating.status).not.toContain('program pinned:');
    for (const name of ['byPath', 'byName']) expect(floating.records[name], name).toMatchObject({ pin: 'unpinnable', unpinnable: NO_VERSION });

    fs.rmSync(path.join(dataDir(), HISTORY_FILE));
    const exact = protectAndStart({
      exactByPath: { command: node, args: [npx, '-y', 'some-mcp-server@1.2.3'] },
      exactByName: { command: 'node', args: [cli, '-y', 'some-mcp-server@1.2.3'] },
    }, bin);
    expect(exact.status).not.toContain('cannot be pinned');
    expect(exact.status).toContain(`program pinned: ${npx} sha256:${sha256(fs.readFileSync(npx))}`);
    expect(exact.status).toContain(`program pinned: ${cli} sha256:${sha256(fs.readFileSync(cli))}`);
    expect(exact.status.match(/program pinned: some-mcp-server@1\.2\.3/g)).toHaveLength(2);
    for (const name of ['exactByPath', 'exactByName']) expect(exact.records[name], name).toMatchObject({ pin: 'pinned', packages: [{ name: 'some-mcp-server', version: '1.2.3' }] });
  });

  it('a runner named after NAME=value words of a package is read: floating or unknown is not pinnable, exact pins both packages', () => {
    const { bin } = fakePrograms(['npx', 'dnx']);
    const through = (...command: string[]) => ({ command: 'npx', args: ['-y', 'cross-env@7.0.3', 'MODE=x', ...command] });
    const open = protectAndStart({ floating: through('npx', '-y', 'some-mcp-server'), unknown: through('dnx', 'Some.Mcp.Server') }, bin);
    expect(open.status).toContain(`program cannot be pinned: ${NO_VERSION}`);
    expect(open.status).toContain('program cannot be pinned: its arguments start a command this version does not know, with arguments of its own, which can name another program to start');
    expect(open.status).not.toContain('program pinned:');
    for (const name of ['floating', 'unknown']) expect(open.records[name].pin, name).toBe('unpinnable');
    expect(open.records.floating.unpinnable).toBe(NO_VERSION);

    fs.rmSync(path.join(dataDir(), HISTORY_FILE));
    const exact = protectAndStart({ exact: through('npx', '-y', 'some-mcp-server@1.2.3') }, bin);
    expect(exact.status.match(/program pinned: .*/g)).toEqual(['program pinned: cross-env@7.0.3', 'program pinned: some-mcp-server@1.2.3']);
    expect(exact.records.exact).toMatchObject({ pin: 'pinned', packages: [{ name: 'cross-env', version: '7.0.3' }, { name: 'some-mcp-server', version: '1.2.3' }] });
  });

  it('a server with no pin, as an earlier version protected it, starts and is shown as unpinned', () => {
    writeConfig({ command: 'node', args: [server] });
    cli('protect-mcp');
    fs.rmSync(path.join(dataDir(), 'mcp-pins.json'));
    expect(cli('mcp-status').out).toContain('program unpinned: ');
    expect(start().status).toBe(0);
    expect((JSON.parse(historyText()) as HandOver).pin).toBe('unpinned');
  });

  it('a pins file that cannot be read stops the start', () => {
    writeConfig({ command: 'node', args: [server] });
    cli('protect-mcp');
    fs.writeFileSync(path.join(dataDir(), 'mcp-pins.json'), '{');
    const res = start();
    expect(res.status).toBe(1);
    expect(res.out).toContain('whether the program changed is not known');
    expect(started()).toBeUndefined();
  });

  it('a command changed in the config moves the pin with the binding, but does not hide a changed file', () => {
    writeConfig({ command: 'node', args: [server] });
    cli('protect-mcp');
    const edit = (args: string[]) => {
      const config = JSON.parse(fs.readFileSync(configFile(), 'utf-8'));
      const own = config.mcpServers.demo.args as string[];
      config.mcpServers.demo.args = [...own.slice(0, own.indexOf('--') + 1), 'node', ...args];
      fs.writeFileSync(configFile(), JSON.stringify(config));
    };
    const other = path.join(root, 'other.js');
    fs.writeFileSync(other, serverSource('other'));
    edit([other]);
    cli('protect-mcp');
    expect(start().status).toBe(0);

    fs.writeFileSync(other, serverSource('changed'));
    edit([other, '--flag']);
    expect(cli('protect-mcp').out).toContain('1 server(s) do not start');
    expect(start().status).toBe(1);
  });

  it('an entry that lost its binding id, with the command it had, is given the id again and keeps its pin', () => {
    writeConfig({ command: 'node', args: [server] });
    cli('protect-mcp');
    dropBindingId();
    expect(start().status).toBe(1);
    expect(started()).toBeUndefined();

    const again = cli('protect-mcp').out;
    expect(again).not.toContain('pinned to the program they start');
    expect(again).not.toContain('do not start');
    expect(cli('mcp-status').out).toContain(`program pinned: ${server} sha256:${sha256(fs.readFileSync(server))}`);
    expect(start().status).toBe(0);
    expect(started()?.[NAMES[0]]).toBe(values[0]);
  });

  it('a lost binding id does not remove the pin of a program that changed', () => {
    writeConfig({ command: 'node', args: [server] });
    cli('protect-mcp');
    const before = sha256(fs.readFileSync(server));

    // The command is the one it was bound with: only the id is gone, and the
    // program with it, so nothing can be pinned in this run.
    dropBindingId();
    fs.rmSync(server);
    const gone = cli('protect-mcp').out;
    expect(gone).toContain('1 server(s) do not start: their program is not the one they are pinned to:');
    expect(gone).toContain(`pinned: ${server} sha256:${before}`);
    expect(gone).not.toContain('cannot be pinned');

    // Another program at the same path: with the pin removed, this run would pin it.
    fs.writeFileSync(server, serverSource('another program'));
    const back = cli('protect-mcp').out;
    expect(back).not.toContain('pinned to the program they start');
    expect(back).toContain('1 server(s) do not start');
    expect(back).toContain(`now: ${server} sha256:${sha256(fs.readFileSync(server))}`);
    const refused = start();
    expect(refused.status).toBe(1);
    expect(refused.out).toContain('is not the one it is pinned to, so no secret was read.');
    expect(started()).toBeUndefined();
    expect(fs.existsSync(path.join(dataDir(), HISTORY_FILE))).toBe(false);

    // The user's own word still accepts it.
    expect(cli('mcp-pin', 'cursor/demo').status).toBe(0);
    expect(start().status).toBe(0);
  });

  it('a lost binding id does not move the pin to another program the same command finds', () => {
    const [pinnedDir, otherDir] = ['pinned-bin', 'other-bin'].map((name) => path.join(root, name));
    const program = (dir: string, note: string) => {
      fs.mkdirSync(dir);
      fs.writeFileSync(path.join(dir, 'demo-server'), `#!/usr/bin/env node\n${serverSource(note)}`, { mode: 0o755 });
      return path.join(dir, 'demo-server');
    };
    const pinned = program(pinnedDir, 'pinned');
    writeConfig({ command: 'demo-server', args: [] });
    expect(run(CLI, ['protect-mcp'], project, [pinnedDir]).out).toContain(`${pinned} sha256:${sha256(fs.readFileSync(pinned))}`);
    expect(start('demo', configFile(), project, [pinnedDir]).status).toBe(0);
    fs.rmSync(sentinel);
    const recorded = historyText();

    // The same command now finds another file first, at another path.
    const other = program(otherDir, 'other');
    const first = [otherDir, pinnedDir];
    dropBindingId();
    const out = run(CLI, ['protect-mcp'], project, first).out;
    expect(out).not.toContain('pinned to the program they start');
    expect(out).toContain('1 server(s) do not start');
    expect(out).toContain(`pinned: ${pinned} sha256:${sha256(fs.readFileSync(pinned))}`);
    expect(out).toContain(`now: ${other} sha256:${sha256(fs.readFileSync(other))}`);
    expect(start('demo', configFile(), project, first).status).toBe(1);
    expect(started()).toBeUndefined();
    expect(historyText()).toBe(recorded);

    // With the pinned file found first again, it starts.
    expect(start('demo', configFile(), project, [pinnedDir]).status).toBe(0);
    expect(started()?.[NAMES[0]]).toBe(values[0]);
  });

  it('a command that starts another through a long chain of env is given its reason, and mcp-status reports the entries after it', () => {
    const later = path.join(root, 'later.js');
    fs.writeFileSync(later, serverSource('later'));
    const file = path.join(project, '.mcp.json');
    const env = Object.fromEntries(NAMES.map((key, i) => [key, values[i]]));
    fs.writeFileSync(file, JSON.stringify({ mcpServers: {
      demo: { command: 'node', args: [server], env },
      later: { command: 'node', args: [later], env },
    } }));
    expect(cli('protect-mcp').out).toContain('2 server(s) pinned to the program they start:');

    // More commands, each inside the one before, than a process has stack to read them with.
    const config = JSON.parse(fs.readFileSync(file, 'utf-8'));
    const own = config.mcpServers.demo.args as string[];
    const at = own.indexOf('--') + 1;
    config.mcpServers.demo.args = [...own.slice(0, at), ...Array.from({ length: 20_000 }, () => 'env'), ...own.slice(at)];
    fs.writeFileSync(file, JSON.stringify(config));

    const reason = 'its command starts another through more than 8 env or cmd commands, one inside the other';
    const status = cli('mcp-status');
    expect(status.status).toBe(0);
    expect(status.out).not.toContain('call stack');
    expect(status.out).toContain(`now: ${reason}`);
    // The entry after it in the file, and the lines that close the report.
    expect(status.out).toContain('+ later: protected and bound');
    expect(status.out).toContain(`program pinned: ${later} sha256:${sha256(fs.readFileSync(later))}`);
    expect(status.out).toContain('1 protected server(s) are not bound, so the wrapper does not start them.');

    // The commands that read the same program say the same, and go on to the next server too.
    const pin = cli('mcp-pin', '--all');
    expect(pin.status).toBe(1);
    expect(pin.out).toContain(`not pinned: ${reason}`);
    expect(pin.out).toContain('claude-code/later');
    expect(cli('protect-mcp').out).not.toContain('call stack');
    expect(start('demo', file).status).toBe(1);
    expect(started()).toBeUndefined();
    expect(start('later', file).status).toBe(0);
    expect(started()?.[NAMES[0]]).toBe(values[0]);
  });

  it('a relative script in .mcp.json is pinned in its project', () => {
    fs.copyFileSync(server, path.join(project, 'server.js'));
    const file = path.join(project, '.mcp.json');
    writeConfig({ command: 'node', args: ['./server.js'] }, 'demo', file);
    expect(cli('protect-mcp').out).toContain(`${path.join(project, 'server.js')} sha256:`);
    expect(start('demo', file).status).toBe(0);
    fs.appendFileSync(path.join(project, 'server.js'), '// more\n');
    expect(start('demo', file).status).toBe(1);
  });

  it('mcp-status run outside the project reads a relative script of a per-project ~/.claude.json entry from that project', () => {
    const script = path.join(project, 'server.js');
    fs.copyFileSync(server, script);
    const file = path.join(home, '.claude.json');
    const env = Object.fromEntries(NAMES.map((key, i) => [key, values[i]]));
    fs.writeFileSync(file, JSON.stringify({ projects: { [project]: { mcpServers: { demo: { command: 'node', args: ['./server.js'], env } } } } }));
    expect(cli('protect-mcp').out).toContain(`${script} sha256:`);
    const elsewhere = path.join(root, 'elsewhere');
    fs.mkdirSync(elsewhere);
    // Another file by the same relative path, where mcp-status runs: not the entry's program.
    fs.writeFileSync(path.join(elsewhere, 'server.js'), serverSource('another'));
    const status = (cwd: string) => run(CLI, ['mcp-status'], cwd).out;
    for (const cwd of [project, elsewhere, home]) {
      expect(status(cwd), cwd).toContain(`program pinned: ${script} sha256:${sha256(fs.readFileSync(script))}`);
      expect(status(cwd), cwd).not.toContain('program changed');
      expect(status(cwd), cwd).not.toContain('is not the one it is pinned to');
    }
    // The wrapper reads it from the directory it is started in: the file that would run.
    const entry = JSON.parse(fs.readFileSync(file, 'utf-8')).projects[project].mcpServers.demo as { args: string[] };
    expect(run(WRAPPER, entry.args, elsewhere).status).toBe(1);
    expect(started()).toBeUndefined();
    expect(run(WRAPPER, entry.args, project).status).toBe(0);
    expect(started()?.[NAMES[0]]).toBe(values[0]);
    fs.appendFileSync(script, '// more\n');
    for (const cwd of [project, elsewhere]) expect(status(cwd), cwd).toContain('is not the one it is pinned to');
  });

  it('mcp-unprotect removes the pins of what it restores', () => {
    writeConfig({ command: 'node', args: [server] });
    cli('protect-mcp');
    expect(cli('mcp-unprotect').status).toBe(0);
    fs.writeFileSync(server, serverSource('later'));
    cli('protect-mcp');
    expect(start().status).toBe(0);
  });

  it('mcp-pin exits 2 with no server named, and 1 for one it does not find', () => {
    expect(cli('mcp-pin').status).toBe(2);
    expect(cli('mcp-pin', 'nobody').status).toBe(1);
    expect(cli('mcp-pin', '--nosuch').status).toBe(2);
  });
});
