import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, type ChildProcess } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as path from 'path';
import { fencedBlocks } from '../docs-pages.test-support';
import { HOME_SOCKET_BYTES, makeSocketFolder } from '../socket-folder.test-support';
import { verifyAuditLog, type AuditVerification } from './audit';
import { startListening } from './start-listening.test-support';

/**
 * What a running broker does when the person who started it stops it.
 *
 * docs/use-cases/run-broker.md starts the broker in the foreground and ends
 * its screen with "Press Ctrl+C to stop.": a SIGINT. `broker stop`, and any
 * supervisor, sends a SIGTERM. The other end of a run is held by
 * src/broker-port-taken.test.ts and src/broker-start-bad-input.test.ts, which
 * read what a start that cannot succeed says.
 *
 * For each of the two signals the built broker is started once, in a HOME of
 * its own, on a port of 127.0.0.1 that was free, with the command and the two
 * files the page gives. Once it has said it runs it is sent one request, then
 * the signal, at its own process id. A second broker is then started at once
 * in the same HOME on the same port. Each case reads one thing from that run.
 *
 * The run is in beforeAll, and the test's own listen goes through
 * startListening, so a machine that refuses a listen fails the cases at once
 * with the system's words. A broker that such a machine stops at its own
 * listen ends before it says it runs, and the wait for that line rejects with
 * what the broker printed.
 *
 * The request carries no token. The page says a request without one is
 * refused and written to the audit log, so the log holds a record of a
 * request before the signal comes, and the test reads no token.
 */

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const BROKER_GUIDE = path.join(REPO_ROOT, 'docs', 'use-cases', 'run-broker.md');
const GUIDE = fs.readFileSync(BROKER_GUIDE, 'utf-8');

/** The signals a person or a supervisor stops the broker with. */
const SIGNALS = ['SIGINT', 'SIGTERM'] as const;

/** A stopped broker ends by itself within this; on an idle machine it takes a few milliseconds. */
const ENDS_WITHIN_MS = 5_000;

/** A started broker says it runs within this; on an idle machine it takes well under a second. */
const READY_WITHIN_MS = 20_000;

/** How long the broker may take to answer one request. */
const ANSWERS_WITHIN_MS = 5_000;

/** The last line of the screen the page shows for a broker that runs. */
const READY_LINE = 'Press Ctrl+C to stop.';

/** A line of a stack trace: spaces, "at ", and what was called. */
const STACK_LINE = /^\s+at\s/;

/** The audit log's path below HOME, as the page gives it. */
const AUDIT_LOG = path.join('.secretless-ai', 'broker-audit.log');

interface Broker {
  child: ChildProcess;
  /** What the broker wrote to stdout and stderr so far. */
  output(): string;
  /** Settles once: resolves when the broker printed READY_LINE, rejects when it ended or the time passed first. */
  ready: Promise<void>;
  /** Resolves when the process is gone and both of its streams are read to their end. */
  ended: Promise<{ code: number | null; signal: NodeJS.Signals | null }>;
}

/** What a broker did after a signal. */
interface Stop {
  /** False when the broker still ran ENDS_WITHIN_MS after the signal and the test ended it. */
  endedByItself: boolean;
  code: number | null;
  signal: NodeJS.Signals | null;
  tookMs: number;
  output: string;
}

interface Run {
  port: number;
  /** The status the broker answered the one request with. */
  answered: number;
  first: Stop;
  /** The audit log as the stopped broker left it, before the second broker wrote to it; null when there is none. */
  auditLog: string | null;
  /** What the broker's own verification says of that log. */
  verified: AuditVerification | null;
  /** The second broker, started on the same port: null when it said it runs, else why it did not. */
  secondRefusal: string | null;
  second: Stop | null;
}

/** The arguments of the command the guide gives under "Start the broker". */
function documentedStart(): string[] {
  const { lines, blocks } = fencedBlocks(GUIDE);
  const heading = lines.indexOf('## Start the broker');
  const command = blocks.find((b) => b.start > heading)?.body.join('\n').trim();
  if (heading === -1 || command !== 'npx secretless-ai broker start') {
    throw new Error(`${BROKER_GUIDE} gives another command to start the broker: ${command}`);
  }
  return command.split(' ').slice(2);
}

/** The whole file the guide shows under the line that tells its reader to create `~/.secretless-ai/<name>`. */
function documentedFile(name: string): string {
  const { lines, blocks } = fencedBlocks(GUIDE);
  const line = lines.findIndex((text) => text.endsWith(`Create \`~/.secretless-ai/${name}\`:`));
  const block = blocks.find((b) => b.start > line);
  if (line === -1 || !block) throw new Error(`${BROKER_GUIDE} shows no ${name}`);
  return block.body.join('\n');
}

/**
 * The guide prints `"publicKeyHex": "<...>"` where the operator writes the
 * issuer's key. A public key made for the run takes that place, so the grant
 * example is one the broker loads.
 */
function withIssuerKey(grantFile: string): string {
  const publicKeyHex = crypto
    .generateKeyPairSync('ed25519')
    .publicKey.export({ type: 'spki', format: 'der' })
    .subarray(-32)
    .toString('hex');
  const completed = grantFile.replace(/("publicKeyHex"\s*:\s*)"<[^"]*>"/g, `$1"${publicKeyHex}"`);
  if (completed === grantFile) throw new Error(`${BROKER_GUIDE} shows a grant file with no publicKeyHex to fill in`);
  return completed;
}

/** The lines of the guide's section under `heading`, up to the next heading of its level. */
function documentedSection(heading: string): string[] {
  const lines = GUIDE.split('\n');
  const start = lines.indexOf(heading);
  if (start === -1) throw new Error(`${BROKER_GUIDE} has no section "${heading}"`);
  const length = lines.slice(start + 1).findIndex((line) => line.startsWith('## '));
  return lines.slice(start + 1, length === -1 ? undefined : start + 1 + length);
}

/** Every broker the file started, so that one still running at the end is ended by its own handle. */
const started: Broker[] = [];

function running(child: ChildProcess): boolean {
  return child.exitCode === null && child.signalCode === null;
}

/** Starts the broker the way the guide does, in `home`, on `port`. */
function startBroker(home: string, port: number): Broker {
  const env = { ...process.env, HOME: home, OPENA2A_TELEMETRY: 'off', NO_COLOR: '1' };
  const args = [...documentedStart(), '--port', String(port)];
  const child = spawn(process.execPath, [CLI_PATH, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';

  const ended = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
    child.once('close', (code, signal) => resolve({ code, signal }));
  });

  const ready = new Promise<void>((resolve, reject) => {
    const settle = (err?: Error): void => {
      clearTimeout(timer);
      child.stdout.off('data', look);
      if (err) reject(err); else resolve();
    };
    const look = (): void => { if (output.includes(READY_LINE)) settle(); };
    const timer = setTimeout(() => {
      settle(new Error(`the broker did not print "${READY_LINE}" within ${READY_WITHIN_MS} ms:\n${output}`));
    }, READY_WITHIN_MS);
    child.once('error', (err) => settle(err));
    child.once('close', (code, signal) => {
      settle(new Error(`the broker ended (code ${code}, signal ${signal}) before it said it runs:\n${output}`));
    });
    // After the listener that collects the output, so `look` reads the chunk that came.
    child.stdout.on('data', (chunk: Buffer) => { output += chunk.toString('utf-8'); });
    child.stdout.on('data', look);
    child.stderr.on('data', (chunk: Buffer) => { output += chunk.toString('utf-8'); });
  });

  const broker: Broker = { child, output: () => output, ready, ended };
  started.push(broker);
  return broker;
}

/** Sends `signal` to the broker's own process id and waits for its end, which the test brings about after ENDS_WITHIN_MS. */
async function stop(broker: Broker, signal: NodeJS.Signals): Promise<Stop> {
  const pid = broker.child.pid;
  if (pid === undefined) throw new Error('the broker has no process id');

  let endedByItself = true;
  let tookMs = -1;
  const sentAt = Date.now();
  const timer = setTimeout(() => {
    endedByItself = false;
    broker.child.kill('SIGKILL');
  }, ENDS_WITHIN_MS);
  broker.child.once('exit', () => {
    clearTimeout(timer);
    tookMs = Date.now() - sentAt;
  });
  process.kill(pid, signal);

  const { code, signal: endedBy } = await broker.ended;
  return { endedByItself, code, signal: endedBy, tookMs, output: broker.output() };
}

/**
 * One request as the guide's table of routes gives it, without the token.
 * Its connection is its own and is closed with the answer, as that of a
 * `curl` is, so the broker holds no open connection when the signal comes.
 */
function getStatus(port: number): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path: '/status', method: 'GET', agent: false, headers: { Connection: 'close' } },
      (res) => {
        res.resume();
        res.once('error', reject);
        res.once('end', () => resolve(res.statusCode ?? 0));
      },
    );
    req.setTimeout(ANSWERS_WITHIN_MS, () => {
      req.destroy(new Error(`the broker did not answer GET /status within ${ANSWERS_WITHIN_MS} ms`));
    });
    req.once('error', reject);
    req.end();
  });
}

/** A port of 127.0.0.1 nothing listened on a moment ago. Rejects with the system's error where a listen is refused. */
async function freePort(): Promise<number> {
  const server = net.createServer();
  const { port } = await startListening(server, 0, '127.0.0.1');
  await new Promise<void>((resolve) => { server.close(() => resolve()); });
  return port;
}

/** The lines of a text that ends with a newline; the text's last piece when it does not. */
function linesOf(text: string): string[] {
  return (text.endsWith('\n') ? text.slice(0, -1) : text).split('\n');
}

function stackLines(output: string): string[] {
  return output.split('\n').filter((line) => STACK_LINE.test(line));
}

function describeStop(stopped: Stop): string {
  return `code ${stopped.code}, signal ${stopped.signal}, after ${stopped.tookMs} ms:\n${stopped.output}`;
}

// The two signals do not apply on win32: there Node ends the child at once, and no handler of the broker runs.
describe.skipIf(process.platform === 'win32')('stopping a running broker (built CLI)', () => {
  beforeAll(() => {
    if (!fs.existsSync(CLI_PATH)) {
      throw new Error(`dist/cli.js is missing at ${CLI_PATH}; run \`npm run build\` before this suite`);
    }
  });

  afterAll(async () => {
    for (const broker of started) {
      if (running(broker.child)) broker.child.kill('SIGKILL');
      await broker.ended;
    }
  });

  for (const signal of SIGNALS) {
    describe(`broker start, then ${signal} to its process id`, () => {
      let home: string | undefined;
      let run: Run;

      beforeAll(async () => {
        const port = await freePort();

        home = makeSocketFolder('br-stop-', HOME_SOCKET_BYTES);
        const configDir = path.join(home, '.secretless-ai');
        fs.mkdirSync(configDir, { mode: 0o700 });
        fs.writeFileSync(path.join(configDir, 'broker-policies.json'), documentedFile('broker-policies.json'));
        fs.writeFileSync(path.join(configDir, 'broker-grants.json'), withIssuerKey(documentedFile('broker-grants.json')));
        const auditPath = path.join(home, AUDIT_LOG);

        const broker = startBroker(home, port);
        await broker.ready;
        const answered = await getStatus(port);
        const first = await stop(broker, signal);

        // Read now: the second broker writes its own start to the same file.
        const auditLog = fs.existsSync(auditPath) ? fs.readFileSync(auditPath, 'utf-8') : null;
        const verified = auditLog === null
          ? null
          : verifyAuditLog(auditPath, fs.readFileSync(`${auditPath}.pub`, 'utf-8'));

        const again = startBroker(home, port);
        let secondRefusal: string | null = null;
        try {
          await again.ready;
        } catch (err) {
          secondRefusal = err instanceof Error ? err.message : String(err);
        }
        const second = running(again.child) ? await stop(again, signal) : null;

        run = { port, answered, first, auditLog, verified, secondRefusal, second };
      });

      afterAll(() => {
        if (home !== undefined) fs.rmSync(home, { recursive: true, force: true });
      });

      // The page names no exit status for a stopped broker, so none is asserted; the one observed is in the name.
      it(`ends by itself within ${ENDS_WITHIN_MS / 1000} seconds (observed: exit code 0, and no signal)`, () => {
        for (const heading of ['## Start the broker', '## Stop']) {
          const named = documentedSection(heading).filter((line) => /\bexit/i.test(line));
          expect(named, `${BROKER_GUIDE} now speaks of an exit under "${heading}": assert what it says here`).toEqual([]);
        }

        expect(run.first.endedByItself, `still running ${ENDS_WITHIN_MS} ms after ${signal}: ${describeStop(run.first)}`)
          .toBe(true);
        expect(run.first.tookMs, describeStop(run.first)).toBeGreaterThanOrEqual(0);
        expect(run.first.tookMs, describeStop(run.first)).toBeLessThan(ENDS_WITHIN_MS);
      });

      it('writes no line of a stack trace to stdout or stderr', () => {
        // The pattern finds the lines of a real trace, so none found means none printed.
        expect(stackLines(new Error('sample').stack!)).not.toEqual([]);

        // The output is that of a broker that ran: without it, no trace found would say nothing.
        expect(run.first.output).toContain('Broker is running.');
        expect(stackLines(run.first.output)).toEqual([]);
        expect(run.first.output).not.toContain('node:internal');
      });

      it('releases the port: a second broker started at once on it says it runs', () => {
        expect(run.secondRefusal, `port ${run.port}`).toBeNull();
        expect(run.second, `port ${run.port}`).not.toBeNull();
        const second = run.second!;
        expect(second.output).toContain('Broker is running.');
        expect(second.output.split('\n').filter((line) => /^\s*HTTP port:/.test(line)).join('\n'))
          .toMatch(new RegExp(`(?<!\\d)${run.port}(?!\\d)`));

        // The second broker is stopped by the same signal, and ends as the first did.
        expect(second.endedByItself, `still running ${ENDS_WITHIN_MS} ms after ${signal}: ${describeStop(second)}`)
          .toBe(true);
        expect(stackLines(second.output)).toEqual([]);
      });

      it('leaves an audit log whose last line is whole: it ends with a newline and reads as the lines before it do', () => {
        // The page: a request without the token is written to the log, as are the start and the stop.
        expect(run.answered).toBe(401);
        expect(run.auditLog, 'the broker wrote no audit log during the run').not.toBeNull();
        const text = run.auditLog!;
        expect(text.endsWith('\n'), `the log ends with ${JSON.stringify(text.slice(-40))}`).toBe(true);

        const lines = linesOf(text);
        const records = lines.map((line, index): Record<string, unknown> => {
          let parsed: unknown;
          try {
            parsed = JSON.parse(line);
          } catch (err) {
            throw new Error(`line ${index + 1} of ${lines.length} is not JSON (${String(err)}): ${JSON.stringify(line)}`);
          }
          expect(parsed, `line ${index + 1}`).toBeTypeOf('object');
          expect(parsed, `line ${index + 1}`).not.toBeNull();
          return parsed as Record<string, unknown>;
        });

        const reasons = records.map((record) => record.reason);
        expect(reasons[0]).toBe('broker-started');
        expect(reasons).toContain('auth-refused-http');
        expect(reasons[reasons.length - 1]).toBe('broker-stopping');

        // The last line holds what every line before it holds, and is chained to the one before it.
        const last = records[records.length - 1];
        const fields = (record: Record<string, unknown>): string[] => Object.keys(record).sort();
        for (const before of records.slice(0, -1)) expect(fields(last)).toEqual(fields(before));
        expect(last.prevHash).toBe(crypto.createHash('sha256').update(lines[lines.length - 2], 'utf-8').digest('hex'));

        // And the broker's own verification reads every line, the last among them, and finds each signed.
        expect(run.verified).toEqual({ valid: true, records: lines.length });
      });
    });
  }
});
