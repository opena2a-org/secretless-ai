import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'child_process';
import * as fs from 'fs';
import * as net from 'net';
import * as path from 'path';
import { startListening } from './broker/start-listening.test-support';
import { fencedBlocks } from './docs-pages.test-support';
import { HOME_SOCKET_BYTES, makeSocketFolder } from './socket-folder.test-support';

/**
 * What `broker start` tells a person whose port another program holds.
 *
 * The broker runs until it is stopped, so a second start, or a start beside a
 * program on its port, is the first failure a person running it meets. The
 * test holds a port of 127.0.0.1 itself, starts the built broker on that port
 * once, with the command and the policy docs/use-cases/run-broker.md gives,
 * and each case reads one thing from that run.
 *
 * The run is in beforeAll, so a machine that refuses the test's own listen
 * fails the file at once with the system's words (startListening), and no
 * such failure can pass for the expected one of an `it.fails` case.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const BROKER_GUIDE = path.join(REPO_ROOT, 'docs', 'use-cases', 'run-broker.md');

/** The broker ends by itself within this; on an idle machine it takes well under a second. */
const ENDS_WITHIN_MS = 20_000;

/** How long a connection to a listener on this machine may take to be answered. */
const ANSWERS_WITHIN_MS = 5_000;

/** A line of a stack trace: spaces, "at ", and a file position. */
const STACK_LINE = /^\s+at .*:\d+/;

/** What the test's listener says to each connection, so an answer is known to be its own. */
const GREETING = 'the listener of the test\n';

interface Run {
  /** False when the broker was still running after ENDS_WITHIN_MS and the test ended it. */
  endedByItself: boolean;
  code: number | null;
  signal: NodeJS.Signals | null;
  output: string;
}

const holder = net.createServer((socket) => {
  socket.on('error', () => { /* the other end went away */ });
  socket.end(GREETING);
});
let port: number;
let home: string | undefined;
let configDir: string;
let broker: ChildProcess | undefined;
let run: Run;

function env(): NodeJS.ProcessEnv {
  return { ...process.env, HOME: home, OPENA2A_TELEMETRY: 'off', NO_COLOR: '1' };
}

/** The arguments of the command the guide gives under "Start the broker". */
function documentedStart(): string[] {
  const { lines, blocks } = fencedBlocks(fs.readFileSync(BROKER_GUIDE, 'utf-8'));
  const heading = lines.indexOf('## Start the broker');
  const command = blocks.find((b) => b.start > heading)?.body.join('\n').trim();
  if (heading === -1 || command !== 'npx secretless-ai broker start') {
    throw new Error(`${BROKER_GUIDE} gives another command to start the broker: ${command}`);
  }
  return command.split(' ').slice(2);
}

/** The one whole policy file the guide shows. */
function documentedPolicy(): string {
  const { lines, blocks } = fencedBlocks(fs.readFileSync(BROKER_GUIDE, 'utf-8'));
  const line = lines.indexOf('Create `~/.secretless-ai/broker-policies.json`:');
  const block = blocks.find((b) => b.start > line);
  if (line === -1 || !block) throw new Error(`${BROKER_GUIDE} shows no policy file`);
  return block.body.join('\n');
}

/** Starts the broker and waits for its end, which the test brings about after ENDS_WITHIN_MS. */
function startBroker(args: string[]): Promise<Run> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], { env: env(), stdio: ['ignore', 'pipe', 'pipe'] });
    broker = child;
    let output = '';
    let endedByItself = true;
    child.stdout.on('data', (chunk: Buffer) => { output += chunk.toString('utf-8'); });
    child.stderr.on('data', (chunk: Buffer) => { output += chunk.toString('utf-8'); });
    const timer = setTimeout(() => {
      endedByItself = false;
      child.kill('SIGKILL');
    }, ENDS_WITHIN_MS);
    child.once('error', (err) => { clearTimeout(timer); reject(err); });
    child.once('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ endedByItself, code, signal, output });
    });
  });
}

/** What a listener answers a new connection with; rejects when it is refused or unanswered. */
function connectTo(to: net.NetConnectOpts): Promise<string> {
  return new Promise((resolve, reject) => {
    let answer = '';
    const socket = net.createConnection(to);
    socket.setTimeout(ANSWERS_WITHIN_MS, () => {
      socket.destroy(new Error(`no answer within ${ANSWERS_WITHIN_MS} ms`));
    });
    socket.on('data', (chunk) => { answer += chunk.toString('utf-8'); });
    socket.once('error', reject);
    socket.once('end', () => resolve(answer));
  });
}

beforeAll(async () => {
  if (!fs.existsSync(CLI_PATH)) {
    throw new Error(`dist/cli.js is missing at ${CLI_PATH}; run \`npm run build\` before this suite`);
  }
  ({ port } = await startListening(holder, 0, '127.0.0.1'));

  home = makeSocketFolder('br-port-', HOME_SOCKET_BYTES);
  configDir = path.join(home, '.secretless-ai');
  fs.mkdirSync(configDir, { mode: 0o700 });
  fs.writeFileSync(path.join(configDir, 'broker-policies.json'), documentedPolicy());

  run = await startBroker([...documentedStart(), '--port', String(port)]);
});

afterAll(async () => {
  if (broker && broker.exitCode === null && broker.signalCode === null) broker.kill('SIGKILL');
  if (holder.listening) await new Promise<void>((resolve) => { holder.close(() => resolve()); });
  if (home !== undefined) fs.rmSync(home, { recursive: true, force: true });
});

describe('broker start on a port another program holds (built CLI)', () => {
  it(`ends by itself within ${ENDS_WITHIN_MS / 1000} seconds, and never says it runs`, () => {
    expect(run.endedByItself, `still running after ${ENDS_WITHIN_MS} ms:\n${run.output}`).toBe(true);
    expect(run.signal).toBeNull();
    expect(run.output).not.toContain('Broker is running');
  });

  it('exits with a code that is not 0', () => {
    expect(run.code, run.output).toEqual(expect.any(Number));
    expect(run.code, run.output).not.toBe(0);
  });

  it('prints a line that names the port and says it is in use', () => {
    const named = run.output.split('\n').filter((line) => new RegExp(`(?<!\\d)${port}(?!\\d)`).test(line));
    expect(named, `no line names port ${port}:\n${run.output}`).not.toEqual([]);
    expect(named.join('\n')).toMatch(/\bin use\b|\b(could not|cannot) (be )?listen/i);
  });

  it('prints no line of a stack trace', () => {
    // The pattern finds the lines of a real trace, so none found means none printed.
    expect(new Error('sample').stack!.split('\n').filter((line) => STACK_LINE.test(line))).not.toEqual([]);

    expect(run.output.split('\n').filter((line) => STACK_LINE.test(line))).toEqual([]);
  });

  it('leaves the program that holds the port accepting connections', async () => {
    expect(await connectTo({ host: '127.0.0.1', port })).toBe(GREETING);
  });

  it('leaves no PID file, and `broker status` says no broker runs', () => {
    expect(fs.existsSync(path.join(configDir, 'broker.pid'))).toBe(false);

    const status = spawnSync(process.execPath, [CLI_PATH, 'broker', 'status'], {
      env: env(),
      encoding: 'utf-8',
      timeout: ENDS_WITHIN_MS,
    });
    expect(status.stdout, status.stderr).toContain('Broker daemon is not running.');
  });

  // Fault: src/broker/daemon.ts:275 removes only the PID file when the start fails, not the socket and token it made.
  it.fails('leaves no socket and no token of a broker that does not run', () => {
    const left = ['broker.sock', 'broker.token'].filter((name) => fs.existsSync(path.join(configDir, name)));
    expect(left).toEqual([]);
  });
});
