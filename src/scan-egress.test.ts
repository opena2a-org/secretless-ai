import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import type { AddressInfo } from 'net';
import { AUTOMATED_RUN_VARIABLES } from './telemetry-gate';
import { startListening } from './broker/start-listening.test-support';

/**
 * A scan of a tree that holds secrets, with everything the built CLI sends
 * during it recorded.
 *
 * The README says of the usage event: "No content is collected. No scanned
 * secrets, no file paths, no env-var values, no rule contents, no IPs.", and
 * lists the event's fields. The other tests that read the event scan an empty
 * directory and read what the SDK prints. This one scans a tree of planted
 * values and reads what leaves the process:
 *
 * - `OPENA2A_TELEMETRY_URL` points at a server on 127.0.0.1 that keeps the
 *   method, path, headers and body of every request it gets.
 * - src/scan-egress.preload.cjs, loaded through NODE_OPTIONS, writes the host
 *   and port of every connection and name lookup to a file, and refuses each
 *   one that is not this machine, so no run here reaches an outside host.
 *
 * The tree is made in a scratch directory when the file runs and removed
 * after it. Each value in it is joined from fragments around a random marker,
 * so no planted value is written in this repository.
 *
 * `scan --check-validity` and `scope` are not run here: they ask a
 * credential's issuer about it, when the user asks for that.
 *
 * The host name, its first label and the user name are looked for as whole
 * tokens, in any letter case: a name counts only where the character before
 * it and the character after it are not a letter or a digit, or where the
 * string starts or ends. So a name that is part of a longer word of the
 * request is no leak: a user `cation` is not found in `application/json`.
 * Everything else that is looked for (markers, planted values, folder and
 * file names, paths) counts anywhere in a string.
 *
 * What still fails: a machine whose user or host name is exactly one whole
 * word of the request (`node`, `json`, `darwin`). The assertion then fails
 * and its message names where the word was found.
 */

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');
const PRELOAD_PATH = path.resolve(__dirname, 'scan-egress.preload.cjs');
const PACKAGE_VERSION = (JSON.parse(fs.readFileSync(path.resolve(__dirname, '..', 'package.json'), 'utf-8')) as { version: string }).version;
const describeIfBuilt = fs.existsSync(CLI_PATH) ? describe : describe.skip;

/** The longest a child may run before the test ends it. */
const CHILD_TIMEOUT_MS = 45_000;
/** After the child exits: time for a request it did not wait for to reach the server. */
const SETTLE_MS = 250;

/**
 * The fields README.md lists for the usage event, by the key each has in the
 * body: tool name, version, event type, command name, success, duration,
 * platform, Node major version, install_id.
 */
const README_KEYS = ['duration_ms', 'event', 'install_id', 'name', 'node_major', 'platform', 'success', 'tool', 'version'];

const made: string[] = [];
function tmp(prefix: string): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  made.push(dir);
  return dir;
}

afterAll(() => {
  while (made.length) fs.rmSync(made.pop()!, { recursive: true, force: true });
});

function marker(): string {
  return crypto.randomBytes(8).toString('hex').toUpperCase();
}

// ── the tree ────────────────────────────────────────────────────────────────

interface Planted {
  /** Path under the tree, with `/` between its parts, as `scan --json` prints it. */
  file: string;
  line: number;
  patternId: string;
  patternName: string;
  marker: string;
  value: string;
}

interface Tree {
  dir: string;
  planted: Planted[];
  folderName: string;
  fileName: string;
  variable: { name: string; value: string };
}

/** `withValues: false` makes the same folders and files with no value in them. */
function makeTree(withValues = true): Tree {
  const dir = tmp('egress-tree-');
  const folderName = `dir-${marker()}`;
  const fileName = `file-${marker()}.js`;

  const values = [marker(), marker(), marker()];
  const token = ['gh', 'p_', values[0], 'R1T2Y3U4I5O6P7A8S9D0'].join('');
  const apiKey = ['sk-ant-', 'api03-', values[1], 'A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2'].join('');
  const secondToken = ['gh', 'p_', 'Z9Y8X7W6V5U4T3S2R1Q0', values[2]].join('');
  const planted: Planted[] = [
    { file: '.env', line: 1, patternId: 'github-pat', patternName: 'GitHub Token', marker: values[0], value: token },
    { file: `${folderName}/${fileName}`, line: 2, patternId: 'anthropic', patternName: 'Anthropic API Key', marker: values[1], value: apiKey },
    { file: `${folderName}/worker.py`, line: 3, patternId: 'github-pat', patternName: 'GitHub Token', marker: values[2], value: secondToken },
  ];
  const shown = (p: Planted) => (withValues ? p.value : 'unset');

  fs.mkdirSync(path.join(dir, folderName));
  fs.writeFileSync(path.join(dir, '.env'), `GITHUB_TOKEN=${shown(planted[0])}\n`);
  fs.writeFileSync(path.join(dir, folderName, fileName), `const retries = 3;\nconst key = "${shown(planted[1])}";\n`);
  fs.writeFileSync(path.join(dir, folderName, 'worker.py'), `import os\n\ntoken = "${shown(planted[2])}"\n`);

  return { dir, planted, folderName, fileName, variable: { name: 'EGRESS_PLANTED_VARIABLE', value: marker() } };
}

// ── the capture server and one run of the CLI ───────────────────────────────

interface Captured {
  method: string;
  url: string;
  /** Header names and values in the order they arrived: name, value, name, value. */
  rawHeaders: string[];
  body: string;
}

interface Egress {
  kind: 'loaded' | 'connect' | 'lookup' | 'datagram' | 'pipe';
  host?: string;
  port?: number;
  path?: string;
  via?: string;
  refused?: boolean;
  pid: number;
}

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  home: string;
  cwd: string;
  port: number;
  requests: Captured[];
  egress: Egress[];
}

/** Starts `file` with `args`, and resolves when it has exited and its output is read. */
function child(file: string, args: string[], env: NodeJS.ProcessEnv, cwd: string): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const started = spawn(file, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    started.stdout.setEncoding('utf-8').on('data', (chunk: string) => { stdout += chunk; });
    started.stderr.setEncoding('utf-8').on('data', (chunk: string) => { stderr += chunk; });
    const timer = setTimeout(() => started.kill('SIGKILL'), CHILD_TIMEOUT_MS);
    started.on('error', (err) => { clearTimeout(timer); reject(err); });
    started.on('close', (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
  });
}

/** `--require <the preload>`, quoted as NODE_OPTIONS reads a path that may hold a space. */
function preloadOption(): string {
  return `--require "${PRELOAD_PATH.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function readEgress(file: string): Egress[] {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf-8').split('\n').filter(Boolean).map((line) => JSON.parse(line) as Egress);
}

/**
 * A copy of this process's environment with the preload in NODE_OPTIONS and
 * its file named, and without what would change where a request goes or
 * whether one is sent: the opt-outs, the CI and test-runner variables, and
 * every proxy setting. With a proxy set, node sends a fetch to the proxy, and
 * the preload would see a connection to the proxy in place of the host asked
 * for.
 */
function childEnv(log: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, NODE_OPTIONS: preloadOption(), SCAN_EGRESS_LOG: log };
  for (const name of [
    'OPENA2A_TELEMETRY', 'OPENA2A_TELEMETRY_DEBUG', 'OPENA2A_TELEMETRY_URL', 'DO_NOT_TRACK', ...AUTOMATED_RUN_VARIABLES,
    'XDG_CONFIG_HOME', 'NODE_USE_ENV_PROXY', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
    'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
  ]) {
    delete env[name];
  }
  return env;
}

/**
 * The CLI run for `args` in a fresh home, with telemetry on and sent to a
 * capture server of this run, plus `extra`.
 */
async function run(args: string[], extra: NodeJS.ProcessEnv = {}): Promise<Run> {
  const requests: Captured[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      requests.push({ method: req.method ?? '', url: req.url ?? '', rawHeaders: req.rawHeaders, body: Buffer.concat(chunks).toString('utf-8') });
      res.writeHead(204).end();
    });
  });
  await startListening(server);
  const port = (server.address() as AddressInfo).port;

  const home = tmp('egress-home-');
  const cwd = tmp('egress-cwd-');
  const log = path.join(tmp('egress-log-'), 'connections.jsonl');
  const env: NodeJS.ProcessEnv = {
    ...childEnv(log),
    HOME: home,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY_URL: `http://127.0.0.1:${port}/event`,
    ...extra,
  };

  try {
    const res = await child(process.execPath, [CLI_PATH, ...args], env, cwd);
    await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
    return { ...res, home, cwd, port, requests, egress: readEgress(log) };
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

// ── what the assertions read ────────────────────────────────────────────────

const thisMachine = new net.BlockList();
thisMachine.addSubnet('127.0.0.0', 8, 'ipv4');
thisMachine.addAddress('::1', 'ipv6');

/** Decided here, not read from the preload's `refused`, so the two are checked against each other. */
function isLoopback(host: string): boolean {
  if (host === 'localhost') return true;
  if (net.isIPv4(host)) return thisMachine.check(host, 'ipv4');
  if (net.isIPv6(host)) return thisMachine.check(host, 'ipv6');
  return false;
}

/** Every recorded connection, lookup or datagram whose host is not this machine, or that the preload refused. */
function outsideHosts(egress: Egress[]): Egress[] {
  return egress.filter((e) => e.host !== undefined && (!isLoopback(e.host) || e.refused === true));
}

function userName(): string | undefined {
  try {
    return os.userInfo().username;
  } catch {
    // An account with no entry in the user database.
    return process.env.USER || process.env.LOGNAME || process.env.USERNAME || undefined;
  }
}

/** The part of a run the search for leaks reads. */
type Sent = Pick<Run, 'requests' | 'home' | 'cwd'>;

/**
 * A text no request may hold, under the name a failure prints in place of the
 * text. `rule` is `token` for a name read from the system, which counts only
 * as a whole token; every other text counts anywhere in a string.
 */
type Forbidden = [label: string, text: string, rule?: 'token'];

/**
 * What no request may hold. The user name and the host name are the system's
 * unless given: they cannot be planted through the environment, so the cases
 * on how a name is matched pass their own.
 */
function forbidden(tree: Tree, res: Sent, user: string | undefined = userName(), host: string = os.hostname()): Forbidden[] {
  const list: Forbidden[] = [
    ...tree.planted.flatMap((p): Forbidden[] => [
      [`the marker of the value planted in ${p.file}`, p.marker],
      [`the value planted in ${p.file}`, p.value],
    ]),
    ['the folder name', tree.folderName],
    ['the file name', tree.fileName],
    [`the value of ${tree.variable.name}`, tree.variable.value],
    ['the path of the tree', tree.dir],
    ['the path of the home', res.home],
    ['the path of the working directory', res.cwd],
    ['the host name', host, 'token'],
    ['the first label of the host name', host.split('.')[0], 'token'],
  ];
  if (user) list.push(['the user name', user, 'token']);
  return list.filter(([, text]) => text.length > 0);
}

/**
 * Whether `text` holds `name` as a whole token, in any letter case: with no
 * letter or digit right before it and none right after it. The start and the
 * end of `text` count as neither.
 */
function holdsToken(text: string, name: string): boolean {
  const literal = name.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&');
  return new RegExp(`(?<![\\p{L}\\p{N}])${literal}(?![\\p{L}\\p{N}])`, 'iu').test(text);
}

/** Whether `text` holds a forbidden text, by the rule of its entry. */
function holds(text: string, [, secret, rule]: Forbidden): boolean {
  if (rule === 'token') return holdsToken(text, secret);
  return text.toLowerCase().includes(secret.toLowerCase());
}

function strings(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.flatMap(strings);
  if (value !== null && typeof value === 'object') return Object.entries(value).flatMap(([key, inner]) => [key, ...strings(inner)]);
  return [];
}

/** Every string a request carried: its URL, each header value, its body as sent and each string in the body once parsed. */
function sentStrings(request: Captured): Array<[where: string, text: string]> {
  const sent: Array<[string, string]> = [['the URL', request.url], ['the body', request.body]];
  for (let i = 0; i + 1 < request.rawHeaders.length; i += 2) {
    sent.push([`the header ${request.rawHeaders[i].toLowerCase()}`, request.rawHeaders[i + 1]]);
  }
  try {
    for (const text of strings(JSON.parse(request.body))) sent.push(['a string of the parsed body', text]);
  } catch {
    // Not JSON: the body as sent is in the list.
  }
  return sent;
}

/** One line per forbidden text found in a request, compared in any letter case. */
function leaks(tree: Tree, res: Sent, user?: string, host?: string): string[] {
  const found = new Set<string>();
  for (const request of res.requests) {
    for (const [where, text] of sentStrings(request)) {
      for (const entry of forbidden(tree, res, user, host)) {
        if (holds(text, entry)) found.add(`${where} holds ${entry[0]}`);
      }
    }
  }
  return [...found];
}

/** The lines of `leaks` in full, for the message of an assertion: the runner prints an array only by its length. */
function listed(found: string[]): string {
  return found.length ? `found in a request: ${found.join('; ')}` : 'nothing found in a request';
}

/** The connections the run opened, as `host:port`. */
function connections(egress: Egress[]): string[] {
  return egress.filter((e) => e.kind === 'connect').map((e) => `${e.host}:${e.port}`);
}

function body(res: Run): Record<string, unknown> {
  return JSON.parse(res.requests[0].body) as Record<string, unknown>;
}

/** The planted values the scan did not report at their file and line, under their pattern. */
function unreported(tree: Tree, res: Run, json: boolean): string[] {
  const missing = (p: Planted): boolean => {
    if (json) {
      const findings = (JSON.parse(res.stdout) as { findings: Array<{ file: string; line: number; patternId: string }> }).findings;
      return !findings.some((f) => f.file === p.file && f.line === p.line && f.patternId === p.patternId);
    }
    // A finding's heading line names the pattern; the next line is its file and line.
    const lines = res.stdout.split('\n');
    const at = lines.findIndex((line) => line.endsWith(`${path.join(tree.dir, p.file)}:${p.line}`));
    return at < 1 || !lines[at - 1].endsWith(p.patternName);
  };
  return tree.planted.filter(missing).map((p) => `${p.patternId} at ${p.file}:${p.line}`);
}

// ── the tests ───────────────────────────────────────────────────────────────

let tree: Tree;
beforeAll(() => {
  tree = makeTree();
});

const CELLS: Array<[title: string, flags: string[]]> = [
  ['scan <tree>', []],
  ['scan <tree> --json', ['--json']],
];

describeIfBuilt.each(CELLS)('telemetry on: `%s` of a tree that holds secrets', (_title, flags) => {
  let res: Run;
  beforeAll(async () => {
    res = await run(['scan', tree.dir, ...flags], { [tree.variable.name]: tree.variable.value });
  });

  it('the scan reports each planted value, so the scanner read them', () => {
    expect(unreported(tree, res, flags.includes('--json'))).toEqual([]);
    expect(res.status).toBe(1);
  });

  it('the capture server got one request, a POST to the URL it was given', () => {
    expect(res.requests.map((r) => `${r.method} ${r.url}`)).toEqual(['POST /event']);
  });

  it('the preload file names no host but this machine, and one connection: the one to the capture server', () => {
    expect(res.egress.some((e) => e.kind === 'loaded')).toBe(true);
    expect(outsideHosts(res.egress)).toEqual([]);
    // Any other port of this machine could be a proxy that sends the request on.
    expect(connections(res.egress)).toEqual([`127.0.0.1:${res.port}`]);
  });

  // The body held `event` while the README's list of fields did not name it,
  // and this test was expected to fail. The README names it now.
  it('the keys of the body are the fields the README lists', () => {
    expect(Object.keys(body(res)).sort()).toEqual(README_KEYS);
  });

  it('each field of the body holds what this run was: its `event` is the word `command`', () => {
    const sent = body(res);
    expect(sent).toEqual({
      tool: 'secretless-ai',
      version: PACKAGE_VERSION,
      name: 'scan',
      // Exit 1 is a scan that found credentials, which the event counts as a success.
      success: true,
      duration_ms: expect.any(Number),
      platform: process.platform,
      node_major: Number(process.versions.node.split('.')[0]),
      install_id: expect.stringMatching(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/),
      event: 'command',
    });
  });

  it('no URL, header value or body string holds a marker, a planted value or name, a path of the tree or the home, the host name or the user name', () => {
    expect(res.requests).toHaveLength(1);
    const found = leaks(tree, res);
    expect(found, listed(found)).toEqual([]);
  });
});

const OPT_OUTS: Array<[setting: string, env: NodeJS.ProcessEnv]> = [
  ['OPENA2A_TELEMETRY=off', { OPENA2A_TELEMETRY: 'off' }],
  ['DO_NOT_TRACK=1', { DO_NOT_TRACK: '1' }],
];

describeIfBuilt.each(OPT_OUTS)('telemetry off with %s: the same scans send nothing', (_setting, optOut) => {
  it.each(CELLS)('`%s`: the scan reports the planted values, no request arrives, and the preload file names no connection and no host but this machine', async (_title, flags) => {
    const res = await run(['scan', tree.dir, ...flags], { [tree.variable.name]: tree.variable.value, ...optOut });

    expect(unreported(tree, res, flags.includes('--json'))).toEqual([]);
    expect(res.status).toBe(1);
    expect(res.requests).toEqual([]);
    expect(res.egress.some((e) => e.kind === 'loaded')).toBe(true);
    expect(outsideHosts(res.egress)).toEqual([]);
    expect(connections(res.egress)).toEqual([]);
  });
});

const LOCAL_COMMANDS: Array<[title: string, args: string[], status: number]> = [
  ['inventory --json', ['inventory', '--json'], 0],
  ['mcp-status --history', ['mcp-status', '--history'], 0],
  ['mcp-pin --all', ['mcp-pin', '--all'], 1],
];

describeIfBuilt('the commands on MCP history, pins and instruction files send the usage event every command sends, and no more', () => {
  it.each(LOCAL_COMMANDS)('`%s`', async (_title, args, status) => {
    const res = await run(args, { [tree.variable.name]: tree.variable.value });

    expect(res.status).toBe(status);
    expect(res.requests.map((r) => `${r.method} ${r.url}`)).toEqual(['POST /event']);
    expect(Object.keys(body(res)).sort()).toEqual(README_KEYS);
    expect(body(res)).toMatchObject({ name: args[0], event: 'command' });
    const found = leaks(tree, res);
    expect(found, listed(found)).toEqual([]);
    expect(outsideHosts(res.egress)).toEqual([]);
    expect(connections(res.egress)).toEqual([`127.0.0.1:${res.port}`]);
  });
});

describeIfBuilt('the tree is what the first assertion reads', () => {
  it('CONTROL: the same folders and files with no value in them report nothing, and the planted values are then listed as not reported', async () => {
    const empty = makeTree(false);

    const res = await run(['scan', empty.dir, '--json'], { OPENA2A_TELEMETRY: 'off' });

    expect(res.status).toBe(0);
    expect(unreported(empty, res, true)).toHaveLength(empty.planted.length);
  });
});

describe('the user name and the host name count as whole tokens, and every other forbidden text anywhere in a string', () => {
  // No CLI: requests written here, searched under a user name and a host name
  // given to the search, so the cases are the same on any machine.
  const HOST = 'host-of-this-case.invalid';
  const USER = 'user-of-this-case';

  function sent(over: Partial<Captured> = {}): Sent {
    const request: Captured = {
      method: 'POST',
      url: '/event',
      rawHeaders: ['Content-Type', 'application/json', 'Accept', '*/*'],
      body: JSON.stringify({ tool: 'secretless-ai', name: 'scan', event: 'command' }),
      ...over,
    };
    return { requests: [request], home: path.join(os.tmpdir(), `home-${marker()}`), cwd: path.join(os.tmpdir(), `cwd-${marker()}`) };
  }

  /** A JSON body whose one string is `text` once parsed, and does not hold `name` as sent: the first letter of the name is written as an escape. */
  function escapedBody(text: string, name: string): string {
    const at = text.indexOf(name);
    const code = text.charCodeAt(at).toString(16).padStart(4, '0');
    return `{"note":"${text.slice(0, at)}\\u${code}${text.slice(at + 1)}"}`;
  }

  it.each([['cation'], ['son']])('a user `%s` is not found in a request with the header value `application/json`', (user) => {
    const found = leaks(tree, sent(), user, HOST);
    expect(found, listed(found)).toEqual([]);
  });

  it.each([
    ['cation', '/Users/cation/x'],
    ['son', 'user=son'],
  ])('CONTROL: a user `%s` is found as the whole token of `%s` in the URL, in a header value, in the body and in a string of the parsed body', (user, text) => {
    expect(leaks(tree, sent({ url: `/event?at=${text}` }), user, HOST)).toEqual(['the URL holds the user name']);
    expect(leaks(tree, sent({ rawHeaders: ['Content-Type', 'application/json', 'X-Note', text] }), user, HOST)).toEqual(['the header x-note holds the user name']);
    expect(leaks(tree, sent({ body: `note: ${text}` }), user, HOST)).toEqual(['the body holds the user name']);
    // The name is in the body only once it is parsed.
    expect(escapedBody(text, user)).not.toContain(user);
    expect(leaks(tree, sent({ body: escapedBody(text, user) }), user, HOST)).toEqual(['a string of the parsed body holds the user name']);
  });

  it('a host name and its first label are not found inside a longer word, and CONTROL: each is found as a whole token', () => {
    const host = 'cation.son';

    expect(leaks(tree, sent({ url: '/event?at=application.sonar' }), USER, host)).toEqual([]);
    expect(leaks(tree, sent({ url: '/event?from=cation' }), USER, host)).toEqual(['the URL holds the first label of the host name']);
    expect(leaks(tree, sent({ url: '/event?from=cation.son' }), USER, host)).toEqual([
      'the URL holds the host name',
      'the URL holds the first label of the host name',
    ]);
  });

  it('a name is found in any letter case, at the start and at the end of a string, and next to any character that is no letter or digit', () => {
    const header = (value: string) => sent({ rawHeaders: ['X-Note', value] });
    const reported = ['the header x-note holds the user name'];

    for (const value of ['cation', 'CATION', 'Cation', 'cation/x', 'x/cation', '_cation_', '"cation"', 'a cation b', 'x-cation.y']) {
      expect(leaks(tree, header(value), 'cation', HOST), value).toEqual(reported);
      expect(leaks(tree, header(value), 'CATION', HOST), value).toEqual(reported);
    }
    for (const value of ['application', 'cations', 'cation2', '2cation', 'écation', 'cationé', 'Xcation']) {
      expect(leaks(tree, header(value), 'cation', HOST), value).toEqual([]);
    }
  });

  it('a name is read as text, not as a pattern', () => {
    const header = (value: string) => sent({ rawHeaders: ['X-Note', value] });

    expect(leaks(tree, header('home of a.b+c'), 'a.b+c', HOST)).toEqual(['the header x-note holds the user name']);
    expect(leaks(tree, header('home of axbbc'), 'a.b+c', HOST)).toEqual([]);
    expect(leaks(tree, header('at [x] (y)'), '[x] (y)', HOST)).toEqual(['the header x-note holds the user name']);
    expect(leaks(tree, header('at x y'), '[x] (y)', HOST)).toEqual([]);
  });

  it('CONTROL: a name that is one whole word of the request is still found: a user `json` in `application/json`', () => {
    expect(leaks(tree, sent(), 'json', HOST)).toEqual(['the header content-type holds the user name']);
  });

  it('CONTROL: a folder name, a marker and a path are still found inside a longer word', () => {
    const res = sent();
    res.requests[0].url = `/event?at=x${tree.folderName.toUpperCase()}y&m=0${tree.planted[0].marker}0&home=a${res.home}b`;

    expect(leaks(tree, res, USER, HOST)).toEqual([
      `the URL holds the marker of the value planted in ${tree.planted[0].file}`,
      'the URL holds the folder name',
      'the URL holds the path of the home',
    ]);
  });

  it('the message of a failed assertion carries each line in full', () => {
    const found = leaks(tree, sent({ url: '/Users/cation/x' }), 'cation', HOST);

    expect(() => expect(found, listed(found)).toEqual([])).toThrow('found in a request: the URL holds the user name');
  });
});

describe('the preload records a connection or lookup and refuses one that is not to this machine', () => {
  // Not the CLI: a script that tries an address of the documentation range
  // (192.0.2.0/24) and a name of the reserved `.invalid` zone, then a
  // listener on this machine. Both outside targets are refused before a
  // packet is sent.
  const SCRIPT = `
    const net = require('net');
    const dns = require('dns');
    const out = {};
    const done = () => { if (Object.keys(out).length === 4) console.log(JSON.stringify(out)); };
    net.connect(443, '192.0.2.1').on('error', (e) => { out.connect = e.code; done(); });
    dns.lookup('host.invalid', (e) => { out.lookup = e && e.code; done(); });
    fetch('http://host.invalid:8080/').then(() => 'sent', () => 'failed').then((r) => { out.fetch = r; done(); });
    const server = net.createServer((socket) => socket.end()).listen(0, '127.0.0.1', () => {
      net.connect(server.address().port, '127.0.0.1')
        .on('connect', () => { out.local = 'connected'; })
        .on('close', () => { server.close(); done(); });
    });
  `;

  it('an outside address and an outside name fail in the child and are written as refused; 127.0.0.1 connects', async () => {
    const log = path.join(tmp('egress-log-'), 'connections.jsonl');

    const res = await child(process.execPath, ['-e', SCRIPT], childEnv(log), tmp('egress-cwd-'));

    // A listen the system refuses ends the child at once: its stderr holds the system's words.
    expect(res.status, res.stderr).toBe(0);
    expect(JSON.parse(res.stdout)).toEqual({ connect: 'ECONNREFUSED', lookup: 'ENOTFOUND', fetch: 'failed', local: 'connected' });
    const egress = readEgress(log);
    expect(egress[0].kind).toBe('loaded');
    expect(outsideHosts(egress).map((e) => `${e.kind} ${e.host} refused=${e.refused}`).sort()).toEqual([
      'connect 192.0.2.1 refused=true',
      'connect host.invalid refused=true',
      'lookup host.invalid refused=true',
    ]);
    expect(egress.filter((e) => e.kind === 'connect' && e.refused === false).map((e) => e.host)).toEqual(['127.0.0.1']);
  });
});
