import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn } from 'child_process';
import { randomBytes } from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import type { AddressInfo } from 'net';
import * as os from 'os';
import * as path from 'path';
import { AUTOMATED_RUN_VARIABLES } from './telemetry-gate';

/**
 * What the built CLI sends while it scans a tree of planted secrets.
 *
 * README, Telemetry, lists the fields of the one event a command sends and
 * says no scanned secret, file path or env-var value is in it. Each run here
 * scans a tree made at run time, with telemetry on or off, and is read from
 * two sides: a server on this machine records every request it is sent, and
 * src/scan-egress.preload.cjs records every connection and name lookup the
 * CLI asks for and refuses each one that is not loopback.
 *
 * `scan --check-validity` and `scope` are not run: they ask a credential's
 * issuer about it, by design, when the user asks.
 */

const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'dist', 'cli.js');
const PRELOAD = path.join(__dirname, 'scan-egress.preload.cjs');
const VERSION = (JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf-8')) as { version: string }).version;
const describeIfBuilt = fs.existsSync(CLI_PATH) ? describe : describe.skip;
const EVENT_PATH = '/event';

/** Each key of the event's body, with the words README lists that field by. */
const README_FIELDS: Record<string, string> = {
  tool: 'tool name (`secretless-ai`)',
  version: 'version',
  name: 'command name',
  success: 'success',
  duration_ms: 'duration',
  platform: 'platform',
  node_major: 'Node major version',
  install_id: 'stable per-machine `install_id`',
};

const made: string[] = [];
function tmp(prefix: string): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  made.push(dir);
  return dir;
}

afterAll(() => {
  while (made.length) fs.rmSync(made.pop()!, { recursive: true, force: true });
});

const hex = (chars: number) => randomBytes(Math.ceil(chars / 2)).toString('hex').slice(0, chars);

interface Request { method: string; url: string; headers: Array<[string, string]>; body: string }
interface Contact { kind: string; host: string; port: number | null; loopback: boolean }
/** A text that must not be sent, and what it is. A failure names `what`, never the text. */
interface Secret { what: string; text: string }
interface Planted { file: string; type: string; patternId: string; value: string }
interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  requests: Request[];
  /** True when the preload ran in the child. */
  watched: boolean;
  contacts: Contact[];
  planted: Planted[];
  secrets: Secret[];
}

/** A server on 127.0.0.1 that records each request; `close` returns them. */
async function capture() {
  const requests: Request[] = [];
  const server = http.createServer((req, res) => {
    const headers: Array<[string, string]> = [];
    for (let i = 0; i < req.rawHeaders.length; i += 2) headers.push([req.rawHeaders[i], req.rawHeaders[i + 1]]);
    // Recorded on arrival, so a request cut short is counted too.
    const seen: Request = { method: req.method ?? '', url: req.url ?? '', headers, body: '' };
    requests.push(seen);
    req.setEncoding('utf-8');
    req.on('data', (chunk: string) => { seen.body += chunk; });
    req.on('end', () => res.writeHead(202).end());
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}${EVENT_PATH}`,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      return requests;
    },
  };
}

/** The tree the CLI scans. Every value and name in it is made here. */
function plantTree() {
  const root = tmp('egress-tree-');
  const markers = [hex(16), hex(16), hex(16)];
  const folder = `folder-${hex(16)}`;
  const source = `client-${hex(16)}.js`;
  const planted: Planted[] = [
    { file: `${folder}/${source}`, type: 'GitHub Token', patternId: 'github-pat', value: ['ghp', markers[0] + hex(20)].join('_') },
    { file: `${folder}/.env`, type: 'AWS Access Key', patternId: 'aws-access', value: ['AK', 'IA', markers[1].toUpperCase()].join('') },
    { file: 'config.json', type: 'PostgreSQL Connection String', patternId: 'postgres', value: ['postgres:/', `app:${markers[2]}@db.internal`, 'orders'].join('/') },
  ];
  fs.mkdirSync(path.join(root, folder));
  fs.writeFileSync(path.join(root, planted[0].file), `const token = '${planted[0].value}';\n`);
  fs.writeFileSync(path.join(root, planted[1].file), `AWS_ACCESS_KEY_ID=${planted[1].value}\n`);
  fs.writeFileSync(path.join(root, planted[2].file), `${JSON.stringify({ url: planted[2].value })}\n`);
  const secrets: Secret[] = [
    ...markers.map((text, i) => ({ what: `marker in ${planted[i].type}`, text })),
    ...planted.map((p) => ({ what: `planted ${p.type}`, text: p.value })),
    { what: 'planted folder name', text: folder },
    { what: 'planted file name', text: source },
    { what: 'path of the tree', text: root },
    { what: 'folder name of the tree', text: path.basename(root) },
  ];
  return { root, planted, secrets };
}

function start(args: string[], env: NodeJS.ProcessEnv, cwd: string) {
  return new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
    // Not spawnSync: the capture server answers from this process.
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'], cwd, env, timeout: 45_000 });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf-8').on('data', (chunk: string) => { stdout += chunk; });
    child.stderr.setEncoding('utf-8').on('data', (chunk: string) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

/** What the preload wrote to `log`. */
function readLog(log: string): { watched: boolean; contacts: Contact[] } {
  const lines = fs.existsSync(log) ? fs.readFileSync(log, 'utf-8').split('\n').filter(Boolean) : [];
  const entries = lines.map((l) => JSON.parse(l) as Contact);
  return { watched: entries.some((e) => e.kind === 'loaded'), contacts: entries.filter((e) => e.kind !== 'loaded') };
}

/**
 * This process's environment without the variables that turn telemetry off,
 * move its setting file, or send Node through a proxy: a proxy on this machine
 * is loopback, and would hide the host a request is for.
 */
function childEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  for (const name of ['OPENA2A_TELEMETRY', 'DO_NOT_TRACK', 'OPENA2A_TELEMETRY_DEBUG', ...AUTOMATED_RUN_VARIABLES, 'XDG_CONFIG_HOME', 'NODE_OPTIONS', 'NODE_USE_ENV_PROXY', 'HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy']) {
    delete env[name];
  }
  return env;
}

/** `scan <tree>` plus `flags`, with telemetry on unless `extra` turns it off. */
async function scan(flags: string[], extra: NodeJS.ProcessEnv = {}): Promise<Run> {
  const tree = plantTree();
  const home = tmp('egress-home-');
  const cwd = tmp('egress-cwd-');
  const log = path.join(tmp('egress-log-'), 'contacts');
  const envMarker = hex(32);
  const server = await capture();
  const env = childEnv();
  Object.assign(env, {
    HOME: home,
    USERPROFILE: home,
    NO_COLOR: '1',
    EGRESS_PLANTED_VALUE: envMarker,
    OPENA2A_TELEMETRY_URL: server.url,
    NODE_OPTIONS: `--require ${JSON.stringify(PRELOAD)}`,
    SCAN_EGRESS_LOG: log,
  }, extra);
  const res = await start([CLI_PATH, 'scan', tree.root, ...flags], env, cwd);
  return {
    ...res,
    requests: await server.close(),
    ...readLog(log),
    planted: tree.planted,
    secrets: [
      ...tree.secrets,
      { what: 'value of an environment variable', text: envMarker },
      { what: 'path of the home', text: home },
      { what: 'folder name of the home', text: path.basename(home) },
      { what: 'folder name of the working directory', text: path.basename(cwd) },
    ],
  };
}

/** The scan read the tree: it reports each planted value by file and type. */
function expectPlantedReported(run: Run, json: boolean): void {
  expect(run.status, run.stderr).toBe(1);
  const expected = run.planted.map((p) => `${p.file}:1 ${json ? p.patternId : p.type}`).sort();
  if (json) {
    const { findings } = JSON.parse(run.stdout) as { findings: Array<{ file: string; line: number; patternId: string }> };
    expect(findings.map((f) => `${f.file}:${f.line} ${f.patternId}`).sort()).toEqual(expected);
    return;
  }
  // `│ HIGH  <type>` and, on the next line, `│ <path>:<line>`.
  const lines = run.stdout.split('\n').map((l) => l.replace(/^\s*│\s*/, ''));
  const found = run.planted.filter((p) => lines.some((l, i) => l.endsWith(`  ${p.type}`) && lines[i + 1]?.endsWith(`${p.file}:1`)));
  expect(found.map((p) => `${p.file}:1 ${p.type}`).sort()).toEqual(expected);
}

const outside = (run: { contacts: Contact[] }) => run.contacts.filter((c) => !c.loopback);

/** Every string in a parsed body, with where it stands; keys are strings too. */
function stringsOf(value: unknown, where: string): Array<{ where: string; text: string }> {
  if (typeof value === 'string') return [{ where, text: value }];
  if (value === null || typeof value !== 'object') return [];
  return Object.entries(value).flatMap(([key, inner]) => [
    { where: `a key of ${where}`, text: key },
    ...stringsOf(inner, `${where}.${key}`),
  ]);
}

function decoded(url: string): string {
  try { return decodeURIComponent(url); } catch { return url; }
}

/** The host name and the user name of this machine, in the forms a program reads them. */
function machineNames(): Secret[] {
  let user: string | undefined;
  // Throws for a user id with no account entry, as in some containers.
  try { user = os.userInfo().username; } catch { user = undefined; }
  return [
    { what: 'host name', text: os.hostname() },
    { what: 'host name', text: os.hostname().split('.')[0] },
    ...[user, process.env.USER, process.env.LOGNAME].map((text) => ({ what: 'user name', text: text ?? '' })),
  ].filter((n) => n.text !== '');
}

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/**
 * Where a request holds one of the run's secrets, or this machine's host or
 * user name. `plain` is the header values Node sends on a request that has
 * nothing to do with the CLI.
 */
function leaks(run: Run, request: Request, plain: Set<string>): string[] {
  const values = [
    { where: 'the URL', text: request.url },
    { where: 'the URL', text: decoded(request.url) },
    ...request.headers.map(([name, text]) => ({ where: `header ${name.toLowerCase()}`, text })),
    ...stringsOf(JSON.parse(request.body), 'body'),
  ];
  const holds = (at: Array<{ where: string; text: string }>, secrets: Secret[]) => at.flatMap(({ where, text }) => secrets
    .filter((s) => text.toLowerCase().includes(s.text.toLowerCase()))
    .map((s) => `${s.what} in ${where}`));
  // A user can be called `node`, `scan` or `ada`. The values that are the same
  // on every machine, and the hex digits of a random id, do not name them.
  const fixed = new Set([...plain, EVENT_PATH, 'secretless-ai', VERSION, 'command', 'scan', process.platform]);
  const telling = values.filter(({ where, text }) => !where.startsWith('a key of') && !fixed.has(text)
    && !(where === 'body.install_id' && UUID.test(text)));
  return [...new Set([
    ...holds([...values, { where: 'the body as sent', text: request.body }], run.secrets),
    ...holds(telling, machineNames()),
  ])];
}

const FORMS: Array<[string, string[]]> = [['scan <tree>', []], ['scan <tree> --json', ['--json']]];

describe('the key set and the preload the cells below rest on', () => {
  it('README lists each field of the key set', () => {
    const listed = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf-8').split('\n')
      .find((l) => l.startsWith('Secretless sends ') && l.includes('`install_id`')) ?? '';
    expect(Object.values(README_FIELDS).filter((words) => !listed.includes(words))).toEqual([]);
  });

  // `.invalid` never resolves and 192.0.2.0/24 is reserved for documents, so
  // nothing answers here even if the preload lets one through.
  it('the preload records and refuses each way out of this machine, and lets loopback through', async () => {
    const log = path.join(tmp('egress-log-'), 'contacts');
    const server = await capture();
    const script = `
      const code = (e) => (e.cause ?? e).code;
      const net = require('net'), tls = require('tls'), dns = require('dns'), dgram = require('dgram');
      const event = (s) => new Promise((r) => s.on('error', (e) => r(code(e))).on('connect', () => r('open')));
      (async () => {
        const out = [];
        out.push(await fetch('http://fetch.invalid/').then(() => 'open', code));
        out.push(await event(require('http').get('http://http.invalid:81/')));
        out.push(await event(net.connect(82, '192.0.2.1')));
        out.push(await event(tls.connect({ host: '192.0.2.2', port: 83 })));
        out.push(await new Promise((r) => dns.lookup('lookup.invalid', (e) => r(code(e)))));
        out.push(await dns.promises.resolve4('resolve.invalid').then(() => 'open', code));
        out.push(await new dns.promises.Resolver().resolveTxt('resolver.invalid').then(() => 'open', code));
        const udp = dgram.createSocket('udp4');
        try { udp.send('x', 84, '192.0.2.3'); out.push('open'); } catch (e) { out.push(code(e)); }
        udp.close();
        out.push(await fetch(process.argv[1], { method: 'POST', body: 'x' }).then((r) => r.status, code));
        console.log(JSON.stringify(out));
      })();`;
    const res = await start(['--require', PRELOAD, '-e', script, server.url], { ...childEnv(), SCAN_EGRESS_LOG: log }, tmp('egress-cwd-'));

    expect(res.stderr).toBe('');
    expect(JSON.parse(res.stdout)).toEqual([...Array(8).fill('EGRESS_REFUSED'), 202]);
    expect(await server.close()).toHaveLength(1);
    const { watched, contacts } = readLog(log);
    expect(watched).toBe(true);
    expect(contacts.filter((c) => !c.loopback).map((c) => `${c.kind} ${c.host} ${c.port}`)).toEqual([
      'connect fetch.invalid 80',
      'connect http.invalid 81',
      'connect 192.0.2.1 82',
      'connect 192.0.2.2 83',
      'lookup lookup.invalid null',
      'lookup resolve.invalid null',
      'lookup resolver.invalid null',
      'datagram 192.0.2.3 84',
    ]);
    expect(contacts.filter((c) => c.loopback)).toEqual([
      { kind: 'connect', host: '127.0.0.1', port: Number(new URL(server.url).port), loopback: true },
    ]);
  });
});

describeIfBuilt.each(FORMS)('telemetry on: %s', (_form, flags) => {
  let run: Run;
  let plain: Set<string>;
  beforeAll(async () => {
    const server = await capture();
    await fetch(server.url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    plain = new Set((await server.close())[0].headers.map(([, value]) => value));
    run = await scan(flags);
  });

  it('the scan reports each planted value', () => {
    expectPlantedReported(run, flags.includes('--json'));
  });

  it('one request is sent', () => {
    expect(run.requests.map((r) => `${r.method} ${r.url}`)).toEqual([`POST ${EVENT_PATH}`]);
  });

  it('no host that is not loopback is asked for', () => {
    expect(run.watched).toBe(true);
    // The event's own connection is in the log, so the preload saw it.
    expect(run.contacts.filter((c) => c.loopback).map((c) => c.host)).toContain('127.0.0.1');
    expect(outside(run)).toEqual([]);
  });

  it.fails('the body has the keys README lists', () => { // Expected to fail: the body also has `event`, which README does not list.
    expect(Object.keys(JSON.parse(run.requests[0].body)).sort()).toEqual(Object.keys(README_FIELDS).sort());
  });

  // Keeps the line above to its one reason: a second unlisted key, or a listed
  // one that is gone, fails here.
  it('the body differs from the README list by `event: "command"` alone', () => {
    const { event, ...rest } = JSON.parse(run.requests[0].body) as Record<string, unknown>;
    expect(event).toBe('command');
    expect(Object.keys(rest).sort()).toEqual(Object.keys(README_FIELDS).sort());
  });

  it('no URL, header or body string holds a planted value or name, a path, or the host or user name', () => {
    expect(run.requests.length).toBeGreaterThan(0);
    expect(run.requests.flatMap((r) => leaks(run, r, plain))).toEqual([]);
  });
});

describeIfBuilt.each(
  [['OPENA2A_TELEMETRY', 'off'], ['DO_NOT_TRACK', '1']]
    .flatMap(([name, value]) => FORMS.map(([form, flags]) => [name, value, form, flags] as const)),
)('%s=%s: %s', (name, value, _form, flags) => {
  let run: Run;
  beforeAll(async () => {
    run = await scan(flags, { [name]: value });
  });

  it('the scan reports each planted value', () => {
    expectPlantedReported(run, flags.includes('--json'));
  });

  it('no request is sent', () => {
    expect(run.requests).toEqual([]);
  });

  it('no host that is not loopback is asked for', () => {
    expect(run.watched).toBe(true);
    expect(outside(run)).toEqual([]);
  });
});
