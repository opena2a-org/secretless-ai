/**
 * `broker try`: one grant, end to end, on this machine, against local stand-ins.
 *
 * Everything the run needs is made inside one temporary folder: a test issuer key, an agent
 * credential signed with it, the broker's assertion key and a grant file. Three servers start on
 * loopback, each on a free port chosen at run time: the broker, a stand-in token endpoint and a
 * stand-in API. The broker is a `BrokerServer` built from `loadGrantConfig` and the daemon's own
 * `grantDependencies`, the code `broker start` serves a grant with, on paths and a port of this
 * run's own. It is not `startDaemon`: that writes the usual PID file, creates the usual broker
 * folder and installs signal handlers that end the process, and a run here touches none of the
 * user's broker files and leaves a running broker alone.
 *
 * The stand-in token endpoint answers from `stand-in/answers/exchange.json`, documented examples
 * of the token exchange standard (RFC 8693) with a placeholder where a token would be. The
 * stand-in fills the placeholder with a fresh random value, and the stand-in API accepts that
 * value and no other. The value is never printed or written: the run prints the assertion's
 * claims by name, the API's answer and what the agent's side received.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import type { Atx } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import { BrokerServer } from './server';
import { assertSocketPathFits, grantDependencies } from './daemon';
import { loadGrantConfig } from './grant-config';
import type { BrokerConfig } from './types';
import { escapeForDisplay } from '../display-safe';
import exchangeAnswers from './stand-in/answers/exchange.json';

/** The line every run prints, saying what the stand-in's answers are. */
export const STAND_IN_NOTICE =
  'The stand-in answers are documented examples of the token exchange standard (RFC 8693), ' +
  'not recordings from a live identity provider.';

/** The last line of a run whose grant was served. */
export const CLOSING_LINE =
  "The agent's side received the API's answer and nothing else. It did not receive the token.";

/** Where the stand-in puts the token it issues, in `answers/exchange.json`. */
export const ISSUED_TOKEN_PLACEHOLDER = '{{issued:access_token}}';

const ISSUER = 'did:opena2a:authority:stand-in-issuer';
const AGENT_ID = 'orders-reader';
const AGENT_DID = 'did:opena2a:agent:example/orders-reader';
const BROKER_ISSUER = 'https://broker.example';
const BROKER_KEY_ID = 'broker-try-key';
const GRANT = 'grant://orders-db';
const TRUST_CLASS = 'orders:read';
const TOKEN_PATH = '/token';
const OPERATION = { method: 'GET', path: '/orders', query: { customer: 'c-123' } };
const API_ROWS = { orders: [{ id: 1, customer: 'c-123', total: 42 }] };

/** One answer the stand-in token endpoint can give. */
export interface StandInAnswer {
  status: number;
  body: Record<string, unknown>;
}

/** The shape of `stand-in/answers/exchange.json`. */
export interface StandInAnswersFile {
  about: string;
  answers: { success: StandInAnswer; refusal: StandInAnswer };
}

export interface TryOptions {
  /** Have the stand-in token endpoint give its refusal, so the grant is refused. */
  replayRefusal?: boolean;
  /** Where a line of the report goes. Default: console.log. */
  out?: (line: string) => void;
  /** Where a line about a failure goes. Default: console.error. */
  err?: (line: string) => void;
  /** The folder the temporary folder is made in. Default: os.tmpdir(). */
  tmpRoot?: string;
  /** The stand-in's answers. Default: `stand-in/answers/exchange.json`. */
  answers?: StandInAnswersFile;
}

// ---------------------------------------------------------------------------
// Helpers shared with the grant path's tests: an issuer key, a signed agent credential, and a
// local HTTP server on an ephemeral loopback port.
// ---------------------------------------------------------------------------

export interface IssuerKey {
  privateKey: crypto.KeyObject;
  pubHex: string;
}

/** A fresh Ed25519 issuer key, with its public half as the hex a grant file names. */
export function makeIssuerKey(): IssuerKey {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
  return { privateKey, pubHex: Buffer.from(jwk.x, 'base64url').toString('hex') };
}

function isoSeconds(offsetMs: number): string {
  return new Date(Date.now() + offsetMs).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** An ATX 1.1 for `fields`, valid for an hour either side of now and signed with `key`. */
export async function signedAtx(key: IssuerKey, fields: Partial<Atx> = {}): Promise<Atx> {
  const { canonicalPayloadV11 } = await import('@opena2a/atx-verify');
  const atx: Atx = {
    atcVersion: '1.1',
    agentId: AGENT_ID,
    agentDid: AGENT_DID,
    version: '1.0.0',
    contentHash: 'sha256:abc123',
    buildAttestation: 'sha256:def456',
    issuerDid: ISSUER,
    issuerChain: [ISSUER],
    trustLevel: 4,
    trustScore: 0.95,
    issuedAt: isoSeconds(-3_600_000),
    expiresAt: isoSeconds(3_600_000),
    capabilities: [TRUST_CLASS],
    scanSummary: { oasbLevel: 'L2' },
    signatures: [],
    ...fields,
  };
  const sig = crypto.sign(null, canonicalPayloadV11(atx), key.privateKey);
  atx.signatures = [{ keyId: 'stand-in#ed25519', algorithm: 'Ed25519', value: sig.toString('base64') }];
  return atx;
}

export type Handler = (req: http.IncomingMessage, body: string, res: http.ServerResponse) => void;

export interface LocalServer {
  server: http.Server;
  origin: string;
  port: number;
}

/** Start a local HTTP server on an ephemeral port of 127.0.0.1. */
export async function listen(handler: Handler): Promise<LocalServer> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => handler(req, Buffer.concat(chunks).toString('utf-8'), res));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => { server.off('error', reject); resolve(); });
  });
  const { port } = server.address() as net.AddressInfo;
  return { server, origin: `http://127.0.0.1:${port}`, port };
}

/** Close a server and every connection it holds. */
export function closeServer(server: http.Server): Promise<void> {
  return new Promise((resolve) => {
    server.closeAllConnections();
    server.close(() => resolve());
  });
}

export function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

/** One request to a broker, over its HTTP port on 127.0.0.1. */
export function brokerRequest(
  port: number,
  method: string,
  urlPath: string,
  token: string,
  body?: unknown,
): Promise<{ status: number; text: string; json: any }> {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? '' : JSON.stringify(body);
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: urlPath,
        method,
        agent: false,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data),
          Authorization: `Bearer ${token}`,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf-8');
          let json: unknown;
          try {
            json = JSON.parse(text);
          } catch {
            json = undefined;
          }
          resolve({ status: res.statusCode ?? 0, text, json });
        });
      },
    );
    req.on('error', reject);
    req.end(data);
  });
}

/** A port on 127.0.0.1 that nothing listens on now. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address() as net.AddressInfo;
      probe.close(() => resolve(port));
    });
  });
}

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

class StepFailure extends Error {
  constructor(readonly step: string, readonly why: string, readonly tryThis: string) {
    super(`${step}: ${why}`);
  }
}

async function step<T>(name: string, tryThis: string, fn: () => Promise<T> | T): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof StepFailure) throw err;
    throw new StepFailure(name, err instanceof Error ? err.message : String(err), tryThis);
  }
}

/** What the stand-in token endpoint saw and said. Never the assertion or the token itself. */
interface ExchangeSeen {
  grantType: string;
  claims: Record<string, unknown>;
  answered: StandInAnswer;
}

/** The claims of a compact JWS, read without keeping the token. */
function claimsOf(jws: string): Record<string, unknown> {
  const part = jws.split('.')[1] ?? '';
  try {
    const parsed = JSON.parse(Buffer.from(part, 'base64url').toString('utf-8'));
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function displayValue(name: string, value: unknown): string {
  if ((name === 'iat' || name === 'exp') && typeof value === 'number') {
    return `${value} (${new Date(value * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')})`;
  }
  if (Array.isArray(value)) return value.map((v) => escapeForDisplay(String(v))).join(', ');
  if (typeof value === 'string') return escapeForDisplay(value);
  return escapeForDisplay(JSON.stringify(value));
}

function rows(pairs: Array<[string, string]>, indent = '    '): string[] {
  const width = Math.max(...pairs.map(([name]) => name.length)) + 2;
  return pairs.map(([name, value]) => `${indent}${name.padEnd(width)}${value}`);
}

/** The reason of the last grant record in the broker's audit log, or '' when there is none. */
function lastGrantReason(auditLog: string): string {
  try {
    const records = fs
      .readFileSync(auditLog, 'utf-8')
      .split('\n')
      .filter((line) => line.trim() !== '')
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((record) => record.eventType === 'grant');
    const reason = records[records.length - 1]?.reason;
    return typeof reason === 'string' ? reason : '';
  } catch {
    return '';
  }
}

/**
 * Run one grant end to end against local stand-ins and print what happened. Returns 0 when the
 * grant was served, 1 when it was refused or a step failed.
 */
export async function runTry(options: TryOptions = {}): Promise<number> {
  const out = options.out ?? ((line: string) => console.log(line));
  const err = options.err ?? ((line: string) => console.error(line));
  const file = options.answers ?? (exchangeAnswers as StandInAnswersFile);
  const tmpRoot = options.tmpRoot ?? os.tmpdir();
  const refusal = options.replayRefusal === true;

  let dir: string | undefined;
  // Kept after `dir` is cleared: a step still in flight when a signal arrives can make files in
  // it again (the broker makes its token file's folder), so it is removed once more at exit.
  let madeDir: string | undefined;
  let broker: BrokerServer | undefined;
  const standIns: http.Server[] = [];

  const stopEverything = async (): Promise<void> => {
    if (broker) {
      try { await broker.stop(); } catch { /* removed with the folder below */ }
      broker = undefined;
    }
    for (const server of standIns.splice(0)) await closeServer(server);
    if (dir !== undefined) {
      const removing = dir;
      dir = undefined;
      try {
        fs.rmSync(removing, { recursive: true, force: true });
      } catch (e) {
        err(`  Could not remove the temporary folder ${escapeForDisplay(removing)}: ` +
          `${e instanceof Error ? e.message : String(e)}. Remove it by hand.`);
      }
    }
  };
  let stopping: Promise<void> | undefined;
  const cleanUp = () => (stopping ??= stopEverything());

  // Ctrl-C or a TERM ends the run, after what it started is stopped and its folder is removed.
  const onSignal = (signal: NodeJS.Signals) => {
    err(`\n  Stopped by ${signal}. Stopping what this run started and removing its folder.`);
    void cleanUp().finally(() => {
      if (madeDir !== undefined) {
        try { fs.rmSync(madeDir, { recursive: true, force: true }); } catch { /* reported above */ }
      }
      process.exit(signal === 'SIGINT' ? 130 : 143);
    });
  };
  process.on('SIGINT', onSignal);
  process.on('SIGTERM', onSignal);

  out('');
  out('  Secretless Broker: try');
  out('');
  out(`  ${STAND_IN_NOTICE}`);
  out('');

  try {
    // 1. A folder of this run's own, for every file the run writes.
    const workDir = await step(
      'make the temporary folder',
      'Set TMPDIR to a short folder you can write to, such as /tmp, and run it again.',
      () => {
        const made = fs.mkdtempSync(path.join(tmpRoot, 'secretless-broker-try-'));
        dir = made;
        madeDir = made;
        assertSocketPathFits(path.join(made, 'broker.sock'));
        return made;
      },
    );
    const files = {
      socket: path.join(workDir, 'broker.sock'),
      token: path.join(workDir, 'broker.token'),
      audit: path.join(workDir, 'audit.log'),
      assertionKey: path.join(workDir, 'assertion.key'),
      grants: path.join(workDir, 'grants.json'),
    };

    // 2. The stand-ins. The token endpoint answers from the answers file; the API accepts the
    //    token the endpoint issued and no other.
    const answer = refusal ? file.answers.refusal : file.answers.success;
    const success = file.answers.success.body.access_token;
    const issuedToken = success === ISSUED_TOKEN_PLACEHOLDER || typeof success !== 'string'
      ? crypto.randomBytes(32).toString('base64url')
      : success;
    let exchange: ExchangeSeen | undefined;
    let apiAnswer: { status: number; body: unknown } | undefined;
    const { tokenEndpoint, api } = await step(
      'start the stand-in token endpoint and API on loopback',
      'Check that programs on this machine may listen on 127.0.0.1, then run it again.',
      async () => {
        const tokenEndpointServer = await listen((req, body, res) => {
          if (req.method !== 'POST' || req.url !== TOKEN_PATH) {
            sendJson(res, 404, { error: 'not_found' });
            return;
          }
          const params = new URLSearchParams(body);
          exchange = {
            grantType: params.get('grant_type') ?? '',
            claims: claimsOf(params.get('subject_token') ?? ''),
            answered: answer,
          };
          const sent = { ...answer.body };
          if (sent.access_token === ISSUED_TOKEN_PLACEHOLDER) sent.access_token = issuedToken;
          sendJson(res, answer.status, sent);
        });
        standIns.push(tokenEndpointServer.server);
        const apiServer = await listen((req, _body, res) => {
          if (req.headers.authorization !== `Bearer ${issuedToken}`) {
            apiAnswer = { status: 401, body: { error: 'invalid_token' } };
          } else if (req.method === 'GET' && (req.url ?? '').startsWith('/orders')) {
            apiAnswer = { status: 200, body: API_ROWS };
          } else {
            apiAnswer = { status: 404, body: { error: 'not_found' } };
          }
          sendJson(res, apiAnswer.status, apiAnswer.body);
        });
        standIns.push(apiServer.server);
        return { tokenEndpoint: tokenEndpointServer, api: apiServer };
      },
    );

    // 3. The issuer key, the agent's signed credential and the grant file.
    const { atx } = await step(
      'make the test issuer key, agent credential and grant file',
      'Check that the temporary folder can be written to, then run it again.',
      async () => {
        const issuerKey = makeIssuerKey();
        const signed = await signedAtx(issuerKey);
        const grantFile = {
          version: 1,
          trust: {
            trustedIssuers: [ISSUER],
            publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: issuerKey.pubHex }],
          },
          assertion: { issuer: BROKER_ISSUER, keyId: BROKER_KEY_ID, keyFile: files.assertionKey },
          providers: {
            'stand-in': { mode: 'exchange', tokenEndpoint: `${tokenEndpoint.origin}${TOKEN_PATH}` },
          },
          bindings: [
            {
              grant: GRANT,
              match: { trustClass: TRUST_CLASS, minTrustLevel: 3, oasbLevel: '>=L2' },
              resolve: {
                mode: 'exchange',
                providerId: 'stand-in',
                scope: 'orders.read',
                audience: api.origin,
                ttlSeconds: 300,
              },
            },
          ],
        };
        fs.writeFileSync(files.grants, JSON.stringify(grantFile, null, 2), { mode: 0o600 });
        return { atx: signed };
      },
    );

    // 4. The broker, on a free port and on this folder's socket, token file and audit log.
    const brokerPort = await step(
      'start the broker on loopback',
      'Run it again: each run picks new free ports. If it fails the same way, run ' +
        '`npx secretless-ai broker start --help` to check the broker itself.',
      async () => {
        const grants = await loadGrantConfig(files.grants);
        let lastError: unknown;
        // A free port can be taken between the probe and the listen; try a fresh one.
        for (let attempt = 0; attempt < 3; attempt++) {
          const port = await freePort();
          const config: BrokerConfig = {
            socketPath: files.socket,
            httpPort: port,
            auditLog: files.audit,
            tokenFile: files.token,
          };
          const server = new BrokerServer(config, {
            ...grantDependencies(config, grants),
            resolver: null,
            resolveOff: 'disabled',
          });
          broker = server;
          try {
            await server.start();
            return port;
          } catch (e) {
            lastError = e;
            broker = undefined;
            try { await server.stop(); } catch { /* nothing more to stop */ }
            const code = (e as NodeJS.ErrnoException).code;
            if (code === 'EPERM' || code === 'EACCES') {
              throw new StepFailure(
                'start the broker on loopback',
                e instanceof Error ? e.message : String(e),
                'The broker could not make its socket in the temporary folder. Set TMPDIR to a ' +
                  'folder where you may create files, such as /tmp, and run it again.',
              );
            }
            if (code !== 'EADDRINUSE') break;
          }
        }
        throw lastError;
      },
    );

    out('  Started on loopback, each on a free port:');
    for (const row of rows([
      ['broker', `127.0.0.1:${brokerPort}`],
      ['stand-in token endpoint', `127.0.0.1:${tokenEndpoint.port}`],
      ['stand-in API', `127.0.0.1:${api.port}`],
    ])) out(row);
    out('');

    // 5. The agent asks. It holds its credential and the broker's token, nothing else.
    out('  The agent asked for:');
    for (const row of rows([
      ['grant', GRANT],
      ['operation', `${OPERATION.method} ${OPERATION.path}?customer=${OPERATION.query.customer}`],
      ['agent', atx.agentDid ?? atx.agentId],
      ['credential', `signed by ${atx.issuerDid}, trust level ${atx.trustLevel}, ` +
        `capabilities ${(atx.capabilities ?? []).join(', ')}`],
    ])) out(row);
    out('');

    const agentGot = await step(
      'send the grant request to the broker',
      'Run it again. If it fails the same way, the broker on this machine may be refusing ' +
        'loopback connections.',
      async () => {
        const brokerToken = fs.readFileSync(files.token, 'utf-8');
        return brokerRequest(brokerPort, 'POST', '/grant', brokerToken, {
          agentId: AGENT_ID,
          atx,
          grant: GRANT,
          operation: OPERATION,
        });
      },
    );

    if (!exchange) {
      throw new StepFailure(
        'exchange the credential at the stand-in token endpoint',
        `the broker did not reach the token endpoint; it answered the agent ${agentGot.status} ` +
          `${escapeForDisplay(agentGot.text)}, and its audit log gives the reason ` +
          `"${lastGrantReason(files.audit) || 'none recorded'}"`,
        'Run it again. If it fails the same way, report it with this output.',
      );
    }

    out('  The broker signed an assertion and sent it to the stand-in token endpoint. ' +
      'Its claims:');
    for (const row of rows(Object.entries(exchange.claims).map(([name, value]) => [
      name, displayValue(name, value),
    ]))) out(row);
    out('');

    if (refusal) {
      const words = exchange.answered.body;
      out(`  The stand-in token endpoint refused the exchange (status ${exchange.answered.status}):`);
      for (const row of rows(Object.entries(words).map(([name, value]) => [
        name, displayValue(name, value),
      ]))) out(row);
      out(`  The broker recorded the refusal in its audit log as: ${lastGrantReason(files.audit) || 'none recorded'}`);
      out(`  The broker answered the agent: ${agentGot.status} ${escapeForDisplay(agentGot.text)}`);
      out('');
      out('  The grant was refused. The agent\'s side received only that answer: no token was ' +
        'issued, and the API was not called.');
      out('');
      return 1;
    }

    if (agentGot.status !== 200 || !apiAnswer) {
      throw new StepFailure(
        'run the operation at the stand-in API',
        `the broker answered the agent ${agentGot.status} ${escapeForDisplay(agentGot.text)}, and ` +
          `its audit log gives the reason "${lastGrantReason(files.audit) || 'none recorded'}"`,
        'Run it again. If it fails the same way, report it with this output.',
      );
    }

    out(`  The stand-in API answered (status ${apiAnswer.status}):`);
    out(`    ${escapeForDisplay(JSON.stringify(apiAnswer.body))}`);
    out('');
    out(`  ${CLOSING_LINE}`);
    out('');
    return 0;
  } catch (e) {
    if (!(e instanceof StepFailure)) throw e;
    err(`  Step failed: ${e.step}`);
    err(`  Why: ${escapeForDisplay(e.why)}`);
    err(`  Try: ${e.tryThis}`);
    err('');
    return 1;
  } finally {
    await cleanUp();
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
  }
}
