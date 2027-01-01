/**
 * `broker try`: one grant, end to end, against a local stand-in token endpoint and API.
 *
 * The first block runs the built CLI as a stranger would, with a HOME and a TMPDIR of the test's
 * own. The second runs `runTry` in this process, where the test can count every connection the
 * run opens and put a marker token in the stand-in's answers.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { startListening } from './start-listening.test-support';
import { TRY_SOCKET_BYTES, makeSocketFolder } from '../socket-folder.test-support';

const CLI = path.resolve(__dirname, '..', '..', 'dist', 'cli.js');
const ANSWERS_FILE = path.join(__dirname, 'stand-in', 'answers', 'exchange.json');
const CLOSING = "The agent's side received the API's answer and nothing else. It did not receive the token.";
const NOTICE =
  'The stand-in answers are documented examples of the token exchange standard (RFC 8693), ' +
  'not recordings from a live identity provider.';
const API_ANSWER = '{"orders":[{"id":1,"customer":"c-123","total":42}]}';
const REFUSAL_WORDS = "The subject_token is not acceptable under this server's policy.";
const USUAL_PORT = 19421;

/** Every file under `dir`, with its bytes and modification time, keyed by relative path. */
function snapshot(dir: string): Record<string, { bytes: string; mtimeMs: number }> {
  const files: Record<string, { bytes: string; mtimeMs: number }> = {};
  if (!fs.existsSync(dir)) return files;
  const walk = (at: string) => {
    for (const entry of fs.readdirSync(at, { withFileTypes: true })) {
      const full = path.join(at, entry.name);
      if (entry.isDirectory()) walk(full);
      else {
        const stat = fs.statSync(full);
        files[path.relative(dir, full)] = {
          bytes: fs.readFileSync(full).toString('base64'),
          mtimeMs: stat.mtimeMs,
        };
      }
    }
  };
  walk(dir);
  return files;
}

/** Every file's text under `dir`. */
function allText(dir: string): string {
  return Object.values(snapshot(dir))
    .map((f) => Buffer.from(f.bytes, 'base64').toString('utf-8'))
    .join('\n');
}

/** Whether something accepts a connection on 127.0.0.1:`port`. */
function listening(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.connect({ host: '127.0.0.1', port });
    socket.once('connect', () => { socket.destroy(); resolve(true); });
    socket.once('error', () => resolve(false));
  });
}

function isLoopback(host: string): boolean {
  return host === '127.0.0.1' || host === '::1' || host === 'localhost' || host.startsWith('127.');
}

describe('broker try (built CLI)', () => {
  let home: string;
  let tmp: string;

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'try-home-'));
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'try-tmp-'));
  });

  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  function run(args: string[]): { status: number | null; stdout: string; stderr: string } {
    const res = spawnSync(process.execPath, [CLI, 'broker', 'try', ...args], {
      env: { ...process.env, HOME: home, TMPDIR: tmp, OPENA2A_TELEMETRY: 'off', NO_COLOR: '1' },
      encoding: 'utf-8',
      timeout: 60_000,
    });
    return { status: res.status, stdout: res.stdout, stderr: res.stderr };
  }

  it('(a) under a fresh HOME exits 0 and prints the API answer and the closing line, in order', () => {
    const started = Date.now();
    const res = run([]);

    expect(res.status, res.stderr).toBe(0);
    expect(Date.now() - started).toBeLessThan(120_000);
    expect(res.stdout).toContain(`  ${NOTICE}\n`);
    expect(res.stdout).toContain(API_ANSWER);
    expect(res.stdout).toContain(`  ${CLOSING}\n`);
    const order = [
      'The agent asked for:',
      'Its claims:',
      'The stand-in API answered',
      CLOSING,
    ].map((text) => res.stdout.indexOf(text));
    for (const at of order) expect(at).toBeGreaterThan(-1);
    expect([...order].sort((x, y) => x - y)).toEqual(order);
    // Claims by name, and never the signed assertion or the credential's signature.
    for (const claim of ['iss', 'sub', 'aud', 'scope', 'trust_class', 'iat', 'exp', 'jti']) {
      expect(res.stdout).toMatch(new RegExp(`^ {4}${claim} +\\S`, 'm'));
    }
    expect(res.stdout).not.toMatch(/eyJ[\w-]+\.[\w-]+\.[\w-]+/);
    expect(res.stdout + res.stderr).not.toContain('PRIVATE KEY');
  });

  it('(d) leaves the temporary folder removed and the broker folder under HOME never created', () => {
    const res = run([]);

    expect(res.status, res.stderr).toBe(0);
    expect(fs.readdirSync(tmp)).toEqual([]);
    expect(fs.existsSync(path.join(home, '.secretless-ai'))).toBe(false);
  });

  it('(e) --replay-refusal exits non-zero, prints the refusal words, and still cleans up', () => {
    const res = run(['--replay-refusal']);

    expect(res.status).not.toBe(0);
    expect(res.stdout).toContain(`  ${NOTICE}\n`);
    expect(res.stdout).toContain('invalid_request');
    expect(res.stdout).toContain(REFUSAL_WORDS);
    expect(res.stdout).toContain('{"error":"denied"}');
    expect(res.stdout).not.toContain(API_ANSWER);
    expect(res.stdout).not.toContain(CLOSING);
    expect(fs.readdirSync(tmp)).toEqual([]);
    expect(fs.existsSync(path.join(home, '.secretless-ai'))).toBe(false);
  });

  it('(f) passes with the broker\'s usual port held by another listener', async () => {
    const holder = net.createServer();
    // Held already by something else on this machine is one of the two ways the port is
    // taken. Any other refusal of the listen fails the test with the system's words.
    const held = await startListening(holder, USUAL_PORT).then(
      () => true,
      (err: NodeJS.ErrnoException) => {
        if (err.code === 'EADDRINUSE') return false;
        throw err;
      },
    );
    try {
      // Held by this test, or already held by something else on this machine: either way the
      // usual port is taken while the command runs.
      expect(held || (await listening(USUAL_PORT))).toBe(true);
      const res = run([]);
      expect(res.status, res.stderr).toBe(0);
      expect(res.stdout).toContain(CLOSING);
    } finally {
      if (held) await new Promise<void>((resolve) => { holder.close(() => resolve()); });
    }
  });

  it('prints what the broker guide shows, ports, times and the jti aside', () => {
    const guide = fs.readFileSync(
      path.resolve(__dirname, '..', '..', 'docs', 'use-cases', 'run-broker.md'),
      'utf-8',
    );
    const after = guide.slice(guide.indexOf('\nnpx secretless-ai broker try\n'));
    const sample = /\n```\n([\s\S]*?)\n```/.exec(after.slice(after.indexOf('```') + 3));
    if (!sample) throw new Error('run-broker.md: no sample block follows `npx secretless-ai broker try`');
    const varying = (text: string) => text
      .replace(/127\.0\.0\.1:\d+/g, '127.0.0.1:PORT')
      .replace(/\b\d{10} \(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\)/g, 'TIME')
      .replace(/\b[0-9a-f]{32}\b/g, 'JTI')
      .split('\n').map((l) => l.trimEnd()).join('\n').trim();

    const res = run([]);

    expect(res.status, res.stderr).toBe(0);
    expect(varying(res.stdout)).toBe(varying(sample[1]));
  });

  it('refuses an option it does not take', () => {
    const res = run(['--port', '1234']);

    expect(res.status).toBe(2);
    expect(res.stderr).toContain('--replay-refusal');
  });
});

describe('broker try (in process)', () => {
  let home: string;
  const made: string[] = [];
  let savedHome: string | undefined;
  let runTry: typeof import('./try.js').runTry;

  beforeEach(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'try-home-'));
    savedHome = process.env.HOME;
    process.env.HOME = home;
    // Modules that read the home directory when they load see this HOME.
    vi.resetModules();
    ({ runTry } = await import('./try.js'));
  });

  afterEach(() => {
    if (savedHome === undefined) delete process.env.HOME;
    else process.env.HOME = savedHome;
    vi.resetModules();
    fs.rmSync(home, { recursive: true, force: true });
    for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
  });

  /** A new temporary root the broker's socket fits below. */
  function socketRoot(): string {
    const dir = makeSocketFolder('tr-', TRY_SOCKET_BYTES);
    made.push(dir);
    return dir;
  }

  function collector(): { lines: string[]; push: (line: string) => void } {
    const lines: string[] = [];
    return { lines, push: (line: string) => { lines.push(line); } };
  }

  it('(b) contacts loopback addresses only, counted connection by connection', async () => {
    const tmpRoot = socketRoot();
    const contacted: Array<{ host?: string; port?: number; path?: string }> = [];
    const original = net.Socket.prototype.connect;
    const spy = vi.spyOn(net.Socket.prototype, 'connect').mockImplementation(function (
      this: net.Socket,
      ...args: unknown[]
    ) {
      // net.connect hands the socket its normalized arguments: [options, callback].
      const first = Array.isArray(args[0]) ? args[0][0] : args[0];
      if (first && typeof first === 'object') {
        const o = first as { host?: string; port?: number | string; path?: string };
        contacted.push({ host: o.host, port: o.port === undefined ? undefined : Number(o.port), path: o.path });
      } else {
        contacted.push({ host: typeof args[1] === 'string' ? args[1] : 'localhost', port: Number(first) });
      }
      return (original as (...a: unknown[]) => net.Socket).apply(this, args);
    });
    const out = collector();
    let code: number;
    try {
      code = await runTry({ out: out.push, err: out.push, tmpRoot });
    } finally {
      spy.mockRestore();
    }

    expect(code, out.lines.join('\n')).toBe(0);
    // The agent to the broker, the broker to the token endpoint, the broker to the API.
    expect(contacted).toHaveLength(3);
    for (const c of contacted) {
      // A host and a port, not a Unix socket path.
      expect(c.path ?? null).toBeNull();
      expect(isLoopback(String(c.host)), JSON.stringify(c)).toBe(true);
      expect(c.port).not.toBe(USUAL_PORT);
    }
    expect(new Set(contacted.map((c) => c.port)).size).toBe(3);

    // (d) Nothing still listens on any of them, and nothing is left in the temporary root.
    for (const c of contacted) expect(await listening(c.port!)).toBe(false);
    expect(fs.readdirSync(tmpRoot)).toEqual([]);
  });

  it('(c) the token the stand-in issued reaches no output and no file left behind', async () => {
    const tmpRoot = socketRoot();
    const MARKER = 'marker-token-7f3c9a-must-never-be-printed';
    const answers = JSON.parse(fs.readFileSync(ANSWERS_FILE, 'utf-8'));
    expect(answers.answers.success.body.access_token).toBe('{{issued:access_token}}');
    answers.answers.success.body.access_token = MARKER;

    const printed: string[] = [];
    const collect = (...a: unknown[]) => { printed.push(a.map(String).join(' ')); };
    const spies = [
      vi.spyOn(console, 'log').mockImplementation(collect),
      vi.spyOn(console, 'info').mockImplementation(collect),
      vi.spyOn(console, 'warn').mockImplementation(collect),
      vi.spyOn(console, 'error').mockImplementation(collect),
      vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
        printed.push(String(chunk));
        return true;
      }),
      vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
        printed.push(String(chunk));
        return true;
      }),
    ];
    let code: number;
    try {
      // Printed through console.log and console.error, as the command does.
      code = await runTry({ tmpRoot, answers });
    } finally {
      for (const spy of spies) spy.mockRestore();
    }

    // The run succeeded, so the stand-in API was called with the marker: the API accepts the
    // token the stand-in issued and no other.
    expect(code, printed.join('\n')).toBe(0);
    expect(printed.join('\n')).toContain(CLOSING);
    expect(printed.join('\n')).not.toContain(MARKER);
    expect(allText(tmpRoot)).not.toContain(MARKER);
    expect(allText(home)).not.toContain(MARKER);
  });

  it('(d) leaves an existing broker folder under HOME as it was', async () => {
    const tmpRoot = socketRoot();
    const brokerDir = path.join(home, '.secretless-ai');
    fs.mkdirSync(brokerDir, { mode: 0o700 });
    fs.writeFileSync(path.join(brokerDir, 'broker-grants.json'), '{"not":"read by broker try"}');
    fs.writeFileSync(path.join(brokerDir, 'broker.token'), 'a running broker\'s token');
    fs.writeFileSync(path.join(brokerDir, 'broker.pid'), '{"pid":1}');
    const before = snapshot(brokerDir);
    const beforeEntries = fs.readdirSync(brokerDir).sort();
    const out = collector();

    const code = await runTry({ out: out.push, err: out.push, tmpRoot });

    expect(code, out.lines.join('\n')).toBe(0);
    expect(fs.readdirSync(brokerDir).sort()).toEqual(beforeEntries);
    expect(snapshot(brokerDir)).toEqual(before);
    expect(fs.readdirSync(tmpRoot)).toEqual([]);
  });

  it('(e) the refusal: non-zero, the refusal words and the broker\'s reason, and cleaned up', async () => {
    const tmpRoot = socketRoot();
    const out = collector();

    const code = await runTry({ replayRefusal: true, out: out.push, err: out.push, tmpRoot });

    const text = out.lines.join('\n');
    expect(code).not.toBe(0);
    expect(text).toContain(NOTICE);
    expect(text).toContain(REFUSAL_WORDS);
    expect(text).toContain('provider-refused');
    expect(text).toContain('{"error":"denied"}');
    expect(text).not.toContain(CLOSING);
    expect(fs.readdirSync(tmpRoot)).toEqual([]);
    expect(fs.existsSync(path.join(home, '.secretless-ai'))).toBe(false);
  });

  it('names the step that failed, why, and what to try, and still cleans up', async () => {
    // No socket is made: the folder it would be in is missing.
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tr-'));
    made.push(tmpRoot);
    const out = collector();
    const missing = path.join(tmpRoot, 'no-such-folder');

    const code = await runTry({ out: out.push, err: out.push, tmpRoot: missing });

    const text = out.lines.join('\n');
    expect(code).toBe(1);
    expect(text).toMatch(/Step failed: make the temporary folder/);
    expect(text).toMatch(/Why: .*no-such-folder/);
    expect(text).toMatch(/Try: /);
    expect(fs.readdirSync(tmpRoot)).toEqual([]);
  });
});
