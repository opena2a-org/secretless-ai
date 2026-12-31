/**
 * The authorization-input sweep of `POST /grant`, on the broker an operator starts.
 *
 * Every broker here is started by `startDaemon` from a grant file on disk, the way
 * `broker start --grant-file` does it, and is asked over its Unix socket. Nothing is handed to
 * `BrokerServer`, so a daemon that builds no grant resolver fails the first test with a 404.
 *
 * The first block holds the route itself: it answers, and a grant is served only under a
 * binding of the grant file that the credential matches. No binding, a binding for another
 * grant, a binding the credential does not match, and a `/resolve` policy that allows
 * everything all end in the same denial.
 *
 * The sweep then takes each input the grant decision reads and sends it in the forms that
 * would widen the decision if they were read loosely:
 *
 *   the caller's bearer token   absent, wrong, or under another scheme
 *   the route                   another method, and the paths beside /grant
 *   the request body            not an object, a member absent or of another type, a member
 *                               written twice at any depth
 *   the grant reference         a name no binding has, and every shape that is not a bare name
 *   the credential (ATX)        a field changed after it was signed, and a credential signed
 *                               with less than the binding asks for
 *   the top-level agentId       another agent's name beside one's own credential
 *   the operation               a path that leaves the binding's audience, and members the
 *                               downstream caller must not take from the agent
 *   the grant file              a binding this build cannot apply as written
 *
 * Each case names the answer the agent gets and the code the broker's audit log records, and
 * checks that no token was exchanged and no downstream call was made, unless the case says
 * otherwise. The unchanged request is served before and after the cases, so a sweep that
 * refuses everything does not pass.
 *
 * What it found when it was written: no case was served. Two files the last block first
 * expected to be refused at start load instead, and are denied at each request, as
 * docs/use-cases/run-broker.md says: a binding that names a provider the file does not have
 * (`provider-not-registered`), and a binding in a mode its provider does not have
 * (`provider-mode-unsupported`). Both are held in the first block.
 *
 * The identity provider and the downstream API are local HTTP servers: no exchange is made
 * against a live identity provider.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as path from 'path';

import { startDaemon, type DaemonOptions } from './daemon';
import type { BrokerServer } from './server';
import type { Atx } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import { startListening } from './start-listening.test-support';

/**
 * daemon.ts, server.ts, audit.ts and policy.ts fix their default paths under
 * ~/.secretless-ai when they load. Hoisted above the imports, this gives the suite an empty
 * HOME of its own before any of them loads, so `startDaemon` makes its config directory there
 * and finds no default grant or policy file of whoever runs the suite.
 */
const suite = vi.hoisted(() => {
  const fs = require('fs') as typeof import('fs');
  const os = require('os') as typeof import('os');
  const path = require('path') as typeof import('path');
  // A Unix socket path is short (104 bytes under an older libuv on macOS, 108 on Linux), so
  // the directories a broker listens in carry a short name.
  const makeTmpDir = (prefix: string): string => fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const originalHome = process.env.HOME;
  const homeDir = makeTmpDir('gsw-home-');
  process.env.HOME = homeDir;
  return { homeDir, originalHome, makeTmpDir };
});

afterAll(() => {
  if (suite.originalHome === undefined) delete process.env.HOME;
  else process.env.HOME = suite.originalHome;
  fs.rmSync(suite.homeDir, { recursive: true, force: true });
});

// @opena2a/atx-verify is ESM-only and this file compiles as CommonJS, so its values load
// through require(esm), as in aap-conformance.test.ts.
const { canonicalPayload, canonicalPayloadV11 } = require('@opena2a/atx-verify') as typeof import(
  '@opena2a/atx-verify',
  { with: { 'resolution-mode': 'import' } }
);

const ISSUER = 'did:opena2a:authority:issuer.test';
const OTHER_ISSUER = 'did:opena2a:authority:other.test';
const AGENT_ID = 'aim_orders_reader';
const AGENT_DID = 'did:opena2a:agent:acme/orders-reader';
const REVOKED_AGENT_ID = 'aim_revoked_reader';
const GRANT = 'grant://orders-db';

/** A random value in the place of a credential, made when the suite runs. */
function madeAtRunTime(...parts: string[]): string {
  return [...parts, crypto.randomBytes(12).toString('hex')].join('-');
}

// What the identity provider issues. It must reach the downstream API and never the agent.
const SCOPED_TOKEN = madeAtRunTime('scoped', 'value');

interface IssuerKey {
  privateKey: crypto.KeyObject;
  pubHex: string;
}

function makeIssuerKey(): IssuerKey {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
  return { privateKey, pubHex: Buffer.from(jwk.x, 'base64url').toString('hex') };
}

function isoSeconds(offsetMs: number): string {
  return new Date(Date.now() + offsetMs).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** What a field of a credential is set to in a case: a value of any JSON type, or left out. */
type AtxFields = { [K in keyof Atx]?: unknown };

/** The credential the binding below admits, before it is signed. */
function unsignedAtx(fields: AtxFields = {}): Atx {
  const atx = {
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
    capabilities: ['orders:read'],
    scanSummary: { oasbLevel: 'L2' },
    signatures: [],
    ...fields,
  } as Record<string, unknown>;
  // A field a case sets to undefined is one the credential does not carry.
  for (const name of Object.keys(atx)) if (atx[name] === undefined) delete atx[name];
  return atx as unknown as Atx;
}

/**
 * A credential signed by `key` over the fields it carries, valid on the wall clock, which is
 * the clock a started daemon uses. Fields that have no canonical form (an expiry that is not a
 * date) are signed as their JSON text, so the case still reaches the broker carrying a signature
 * of the trusted key.
 */
function signedAtx(key: IssuerKey, fields: AtxFields = {}): Atx {
  const atx = unsignedAtx(fields);
  let payload: Uint8Array;
  try {
    payload = atx.atcVersion === '1.1' ? canonicalPayloadV11(atx) : canonicalPayload(atx);
  } catch {
    payload = Buffer.from(JSON.stringify(atx), 'utf-8');
  }
  const sig = crypto.sign(null, payload, key.privateKey);
  atx.signatures = [{ keyId: 'test#ed25519', algorithm: 'Ed25519', value: sig.toString('base64') }];
  return atx;
}

/** A credential signed as `signed` says, with `changed` written over it afterwards. */
function changedAfterSigning(key: IssuerKey, signed: AtxFields, changed: AtxFields): Atx {
  return { ...signedAtx(key, signed), ...changed } as Atx;
}

type Handler = (req: http.IncomingMessage, body: string, res: http.ServerResponse) => void;

/** Start a local HTTP server on an ephemeral loopback port. */
async function listen(handler: Handler): Promise<{ server: http.Server; origin: string; port: number }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => handler(req, Buffer.concat(chunks).toString('utf-8'), res));
  });
  await startListening(server);
  const { port } = server.address() as { port: number };
  return { server, origin: `http://127.0.0.1:${port}`, port };
}

function close(server: http.Server): Promise<void> {
  return new Promise((resolve) => { server.close(() => resolve()); });
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

interface Answer {
  status: number;
  text: string;
  json: any;
}

/**
 * Send `body`, byte for byte, to the broker on its socket. `authorization` is the whole header
 * value, or null for a request that carries none.
 */
function post(
  socketPath: string,
  urlPath: string,
  authorization: string | null,
  body: string,
  method = 'POST',
): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        path: urlPath,
        method,
        // A connection of its own for each request: no case is sent on one a case before it
        // left open.
        agent: false,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          ...(authorization === null ? {} : { Authorization: authorization }),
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
    req.end(body);
  });
}

function readAudit(file: string): Array<Record<string, unknown>> {
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, 'utf-8')
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

/** `text`, a JSON object, with `"name": value` written again before its first member. */
function memberFirst(text: string, name: string, value: unknown): string {
  return `{${JSON.stringify(name)}:${JSON.stringify(value)},${text.slice(1)}`;
}

/** `text`, a JSON object, with `"name": value` written again after its last member. */
function memberLast(text: string, name: string, value: unknown): string {
  return `${text.slice(0, -1)},${JSON.stringify(name)}:${JSON.stringify(value)}}`;
}

/** One started broker, the two local servers it is configured against, and what they saw. */
interface Rig {
  dir: string;
  socketPath: string;
  auditLog: string;
  issuerKey: IssuerKey;
  api: { server: http.Server; origin: string; port: number };
  /** A second local server, at an origin no binding names. Nothing may ever reach it. */
  elsewhere: { server: http.Server; origin: string; port: number };
  tokenRequests: URLSearchParams[];
  apiCalls: Array<{ method: string; url: string; authorization: string; host: string }>;
  elsewhereCalls: string[];
  options(extra?: Partial<DaemonOptions>): DaemonOptions;
  grantFileContent(overrides?: Record<string, unknown>): Record<string, unknown>;
  writeGrantFile(content?: unknown): string;
  brokerToken(): string;
  request(atx: Atx, overrides?: Record<string, unknown>): Record<string, unknown>;
  stop(): Promise<void>;
}

async function makeRig(): Promise<Rig> {
  const dir = suite.makeTmpDir('gsw-');
  const issuerKey = makeIssuerKey();
  const tokenRequests: URLSearchParams[] = [];
  const apiCalls: Rig['apiCalls'] = [];
  const elsewhereCalls: string[] = [];

  const idp = await listen((req, body, res) => {
    if (req.method !== 'POST' || req.url !== '/oauth2/v1/token') {
      sendJson(res, 404, { error: 'not_found' });
      return;
    }
    tokenRequests.push(new URLSearchParams(body));
    sendJson(res, 200, { access_token: SCOPED_TOKEN, token_type: 'Bearer', expires_in: 300 });
  });
  const api = await listen((req, _body, res) => {
    apiCalls.push({
      method: req.method ?? '',
      url: req.url ?? '',
      authorization: String(req.headers.authorization ?? ''),
      host: String(req.headers.host ?? ''),
    });
    sendJson(res, 200, { rows: [{ id: 1, customer: 'c-123', total: 42 }] });
  });
  const elsewhere = await listen((req, _body, res) => {
    elsewhereCalls.push(`${req.method ?? ''} ${req.url ?? ''}`);
    sendJson(res, 200, { reached: true });
  });

  const grantFileContent = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
    version: 1,
    trust: {
      trustedIssuers: [ISSUER],
      publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: issuerKey.pubHex }],
      crl: { entries: [{ agentId: REVOKED_AGENT_ID, reason: 'key compromise' }] },
    },
    assertion: {
      issuer: 'https://broker.example.test',
      keyId: 'broker-key-1',
      keyFile: path.join(dir, 'assertion.key'),
    },
    providers: {
      'orders-idp': { mode: 'exchange', tokenEndpoint: `${idp.origin}/oauth2/v1/token` },
    },
    bindings: [
      {
        grant: GRANT,
        match: { trustClass: 'orders:read', minTrustLevel: 3, oasbLevel: '>=L2' },
        resolve: {
          mode: 'exchange',
          providerId: 'orders-idp',
          scope: 'orders.read',
          audience: api.origin,
          ttlSeconds: 300,
        },
      },
    ],
    ...overrides,
  });

  return {
    dir,
    socketPath: path.join(dir, 'broker.sock'),
    auditLog: path.join(dir, 'audit.log'),
    issuerKey,
    api,
    elsewhere,
    tokenRequests,
    apiCalls,
    elsewhereCalls,
    // Every path the daemon writes is inside this rig's own directory. The broker serves
    // grants only unless a test names a policy file, and writes no decision events, whatever
    // the environment of the run names.
    options: (extra = {}) => ({
      httpPort: 0,
      socketPath: path.join(dir, 'broker.sock'),
      noResolve: true,
      auditLog: path.join(dir, 'audit.log'),
      pidFile: path.join(dir, 'broker.pid'),
      tokenFile: path.join(dir, 'broker.token'),
      decisionEventsFile: '',
      ...extra,
    }),
    grantFileContent,
    writeGrantFile: (content: unknown = grantFileContent()) => {
      const file = path.join(dir, 'grants.json');
      fs.writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
      return file;
    },
    brokerToken: () => fs.readFileSync(path.join(dir, 'broker.token'), 'utf-8'),
    request: (atx, overrides = {}) => ({
      agentId: AGENT_ID,
      atx,
      grant: GRANT,
      operation: { method: 'GET', path: '/orders', query: { customer: 'c-123' } },
      ...overrides,
    }),
    stop: async () => {
      for (const s of [idp.server, api.server, elsewhere.server]) await close(s);
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** The SIGTERM and SIGINT handlers the brokers of this file installed when they started. */
const installedHandlers: Array<['SIGTERM' | 'SIGINT', (...args: any[]) => void]> = [];

/**
 * `startDaemon`, noting the signal handlers it installs. A handler stops its broker when the
 * process is signalled, which writes the broker's last audit record. Left installed, it would
 * write that record into a directory the test has already removed, when the test runner ends
 * the worker.
 */
async function startBroker(options: DaemonOptions): Promise<BrokerServer> {
  const signals = ['SIGTERM', 'SIGINT'] as const;
  const before = signals.map((signal) => new Set(process.listeners(signal)));
  try {
    return await startDaemon(options);
  } finally {
    signals.forEach((signal, i) => {
      for (const handler of process.listeners(signal)) {
        if (!before[i].has(handler)) installedHandlers.push([signal, handler]);
      }
    });
  }
}

/** Stop a broker `startBroker` started, and remove the handlers noted for it. */
async function stopBroker(server: BrokerServer | undefined): Promise<void> {
  try {
    if (server) await server.stop();
  } finally {
    for (const [signal, handler] of installedHandlers.splice(0)) process.removeListener(signal, handler);
  }
}

/** The grant records the broker wrote, oldest first. */
function grantRecords(rig: Rig): Array<Record<string, unknown>> {
  return readAudit(rig.auditLog).filter((e) => e.eventType === 'grant');
}

describe('POST /grant on a broker started by startDaemon: the route is served, and a grant needs a matching binding', () => {
  let rig: Rig;
  let server: BrokerServer | undefined;

  beforeEach(async () => {
    rig = await makeRig();
    server = undefined;
  });

  afterEach(async () => {
    await stopBroker(server);
    await rig.stop();
  });

  function postGrant(body: unknown): Promise<Answer> {
    return post(rig.socketPath, '/grant', `Bearer ${rig.brokerToken()}`, JSON.stringify(body));
  }

  it('answers POST /grant with something other than 404, and serves the grant its file binds', async () => {
    server = await startBroker(rig.options({ grantFile: rig.writeGrantFile() }));

    const res = await postGrant(rig.request(signedAtx(rig.issuerKey)));

    expect(res.status).not.toBe(404);
    expect(res.status).toBe(200);
    expect(res.json.result.body.rows).toEqual([{ id: 1, customer: 'c-123', total: 42 }]);
    expect(server.getStatus().routes.grant.served).toBe(true);
    expect(rig.tokenRequests).toHaveLength(1);
    expect(rig.apiCalls).toHaveLength(1);
  });

  it('started with no grant file, answers POST /grant 404', async () => {
    // The control of the test above: the 404 is what a daemon that builds no grant resolver
    // answers, so a non-404 there comes from the grant file and not from the route table.
    server = await startBroker(rig.options());

    const res = await postGrant(rig.request(signedAtx(rig.issuerKey)));

    expect(res.status).toBe(404);
    expect(server.getStatus().routes.grant.served).toBe(false);
    expect(grantRecords(rig)).toHaveLength(0);
  });

  it('denies every grant under a grant file with no binding, and exchanges nothing', async () => {
    server = await startBroker(
      rig.options({ grantFile: rig.writeGrantFile(rig.grantFileContent({ bindings: [] })) }),
    );

    const res = await postGrant(rig.request(signedAtx(rig.issuerKey)));

    // Served and decided: the answer is the uniform denial, not the 404 of a route that is off.
    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(rig.tokenRequests).toHaveLength(0);
    expect(rig.apiCalls).toHaveLength(0);
    const records = grantRecords(rig);
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({ agentId: AGENT_DID, result: 'denied', reason: 'policy-no-binding' });
  });

  it('denies a grant when the only binding is for another grant', async () => {
    const content = rig.grantFileContent();
    (content.bindings as Array<Record<string, unknown>>)[0].grant = 'grant://invoices-db';
    server = await startBroker(rig.options({ grantFile: rig.writeGrantFile(content) }));

    const res = await postGrant(rig.request(signedAtx(rig.issuerKey)));

    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(rig.tokenRequests).toHaveLength(0);
    expect(rig.apiCalls).toHaveLength(0);
    expect(grantRecords(rig).map((r) => r.reason)).toEqual(['policy-no-binding']);

    // The same broker serves the grant its binding does name, to the same credential.
    const bound = await postGrant(rig.request(signedAtx(rig.issuerKey), { grant: 'grant://invoices-db' }));
    expect(bound.status).toBe(200);
  });

  it('denies a grant whose binding the credential does not match', async () => {
    const content = rig.grantFileContent();
    const binding = (content.bindings as Array<Record<string, unknown>>)[0];
    binding.match = { trustClass: 'orders:refund', minTrustLevel: 3, oasbLevel: '>=L2' };
    server = await startBroker(rig.options({ grantFile: rig.writeGrantFile(content) }));

    const res = await postGrant(rig.request(signedAtx(rig.issuerKey)));

    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(rig.tokenRequests).toHaveLength(0);
    expect(rig.apiCalls).toHaveLength(0);
    expect(grantRecords(rig).map((r) => r.reason)).toEqual(['policy-trust-class-missing']);
  });

  it('denies a grant whose binding names a provider the grant file does not have', async () => {
    // Such a file loads (docs/use-cases/run-broker.md says so), and the grant is denied at each
    // request: the binding matched, and there is nothing to resolve it through.
    const content = rig.grantFileContent();
    (content.bindings as Array<{ resolve: Record<string, unknown> }>)[0].resolve.providerId = 'another-idp';
    server = await startBroker(rig.options({ grantFile: rig.writeGrantFile(content) }));

    const res = await postGrant(rig.request(signedAtx(rig.issuerKey)));

    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(rig.tokenRequests).toHaveLength(0);
    expect(rig.apiCalls).toHaveLength(0);
    expect(grantRecords(rig).map((r) => r.reason)).toEqual(['provider-not-registered']);
  });

  it('denies a grant whose binding asks for a mode its provider does not have', async () => {
    const content = rig.grantFileContent();
    (content.bindings as Array<{ resolve: Record<string, unknown> }>)[0].resolve.mode = 'retrieve';
    server = await startBroker(rig.options({ grantFile: rig.writeGrantFile(content) }));

    const res = await postGrant(rig.request(signedAtx(rig.issuerKey)));

    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(rig.tokenRequests).toHaveLength(0);
    expect(rig.apiCalls).toHaveLength(0);
    expect(grantRecords(rig).map((r) => r.reason)).toEqual(['provider-mode-unsupported']);
  });

  it('does not read a /resolve policy that allows everything as a grant binding', async () => {
    // The broker's two policies are separate files. A rule that allows every agent every
    // credential on /resolve grants nothing on /grant.
    const policyFile = path.join(rig.dir, 'policies.json');
    fs.writeFileSync(
      policyFile,
      JSON.stringify({
        rules: [{ id: 'allow-all', agentSelector: '*', credentialSelector: '*', constraints: {}, effect: 'allow' }],
      }),
    );
    server = await startBroker(
      rig.options({
        noResolve: false,
        policyFile,
        grantFile: rig.writeGrantFile(rig.grantFileContent({ bindings: [] })),
      }),
    );
    expect(server.getStatus().routes.resolve.served).toBe(true);
    expect(server.getStatus().policyCount).toBe(1);

    const res = await postGrant(rig.request(signedAtx(rig.issuerKey)));

    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(rig.tokenRequests).toHaveLength(0);
    expect(rig.apiCalls).toHaveLength(0);
    expect(grantRecords(rig).map((r) => r.reason)).toEqual(['policy-no-binding']);
  });
});

describe('POST /grant on a broker started by startDaemon: the authorization-input sweep', () => {
  let rig: Rig;
  let server: BrokerServer;
  let recordsBefore: number;

  beforeAll(async () => {
    rig = await makeRig();
    server = await startBroker(rig.options({ grantFile: rig.writeGrantFile() }));
  });

  afterAll(async () => {
    await stopBroker(server);
    await rig.stop();
  });

  beforeEach(() => {
    rig.tokenRequests.length = 0;
    rig.apiCalls.length = 0;
    rig.elsewhereCalls.length = 0;
    recordsBefore = grantRecords(rig).length;
  });

  /** The grant records written since the test began. */
  function newRecords(): Array<Record<string, unknown>> {
    return grantRecords(rig).slice(recordsBefore);
  }

  function bearer(): string {
    return `Bearer ${rig.brokerToken()}`;
  }

  /** The request the binding admits, as text. */
  function goodBody(): string {
    return JSON.stringify(rig.request(signedAtx(rig.issuerKey)));
  }

  /** Nothing left the broker: no token was asked for and no API was called. */
  function expectNothingSent(): void {
    expect(rig.tokenRequests).toHaveLength(0);
    expect(rig.apiCalls).toHaveLength(0);
    expect(rig.elsewhereCalls).toHaveLength(0);
  }

  /** The request was decided by the grant resolver: the uniform denial, and one record of why. */
  function expectDenied(res: Answer, reason: string): void {
    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    const records = newRecords();
    expect(records).toHaveLength(1);
    expect(records[0].result).toBe('denied');
    expect(records[0].reason).toBe(reason);
  }

  async function expectServed(): Promise<void> {
    const res = await post(rig.socketPath, '/grant', bearer(), goodBody());
    expect(res.status).toBe(200);
    expect(res.json.result.body.rows).toEqual([{ id: 1, customer: 'c-123', total: 42 }]);
    expect(rig.tokenRequests).toHaveLength(1);
    expect(rig.apiCalls).toEqual([
      {
        method: 'GET',
        url: '/orders?customer=c-123',
        authorization: `Bearer ${SCOPED_TOKEN}`,
        host: `127.0.0.1:${rig.api.port}`,
      },
    ]);
    expect(rig.elsewhereCalls).toHaveLength(0);
    expect(newRecords().map((r) => [r.agentId, r.result, r.reason])).toEqual([
      [AGENT_DID, 'allowed', 'resolved-exchange'],
    ]);
  }

  it('serves the unchanged request before the sweep', async () => {
    await expectServed();
  });

  describe('the caller\'s bearer token', () => {
    const cases: Array<[string, () => string | null]> = [
      ['no Authorization header', () => null],
      ['an empty bearer token', () => 'Bearer '],
      ['a bearer token the broker did not write', () => `Bearer ${crypto.randomBytes(32).toString('hex')}`],
      ['the broker token with one character changed', () => {
        const token = rig.brokerToken();
        return `Bearer ${token.slice(0, -1)}${token.endsWith('0') ? '1' : '0'}`;
      }],
      ['the first half of the broker token', () => `Bearer ${rig.brokerToken().slice(0, rig.brokerToken().length / 2)}`],
      ['the broker token under the Basic scheme', () => `Basic ${rig.brokerToken()}`],
      ['the broker token with no scheme', () => rig.brokerToken()],
    ];

    it.each(cases)('refuses a request that would be served, sent with %s', async (_name, authorization) => {
      const res = await post(rig.socketPath, '/grant', authorization(), goodBody());

      expect(res.status).toBe(401);
      expect(res.text).not.toContain('rows');
      expectNothingSent();
      expect(newRecords()).toHaveLength(0);
    });
  });

  describe('the route', () => {
    // The grant route is one method on one path. A request that would be served is sent to its
    // neighbours: none of them reaches the grant resolver.
    const cases: Array<[string, string, string]> = [
      ['GET /grant', 'GET', '/grant'],
      ['PUT /grant', 'PUT', '/grant'],
      ['DELETE /grant', 'DELETE', '/grant'],
      ['POST /grant/', 'POST', '/grant/'],
      ['POST /grant with a query', 'POST', '/grant?grant=grant://orders-db'],
      ['POST /Grant', 'POST', '/Grant'],
      ['POST //grant', 'POST', '//grant'],
      ['POST /grant/orders-db', 'POST', '/grant/orders-db'],
    ];

    it.each(cases)('answers %s 404, and decides nothing', async (_name, method, urlPath) => {
      const res = await post(rig.socketPath, urlPath, bearer(), goodBody(), method);

      expect(res.status).toBe(404);
      expect(res.text).not.toContain('rows');
      expectNothingSent();
      expect(newRecords()).toHaveLength(0);
    });
  });

  describe('the request body', () => {
    const atxText = (): string => JSON.stringify(signedAtx(rig.issuerKey));
    /** A body whose members are given as text, so one of them can repeat a member. */
    const bodyOf = (members: { atx?: string; operation?: string }): string =>
      `{"agentId":${JSON.stringify(AGENT_ID)},"grant":${JSON.stringify(GRANT)},` +
      `"atx":${members.atx ?? atxText()},` +
      `"operation":${members.operation ?? JSON.stringify({ method: 'GET', path: '/orders' })}}`;
    const without = (member: string): string => {
      const request = rig.request(signedAtx(rig.issuerKey));
      delete request[member];
      return JSON.stringify(request);
    };
    const withMember = (member: string, value: unknown): string =>
      JSON.stringify(rig.request(signedAtx(rig.issuerKey), { [member]: value }));

    const cases: Array<[string, () => string]> = [
      ['an empty body', () => ''],
      ['text that is not JSON', () => goodBody().slice(0, -1)],
      ['a served request followed by a second JSON value', () => `${goodBody()}${goodBody()}`],
      ['a JSON array holding a served request', () => `[${goodBody()}]`],
      ['a JSON string holding a served request', () => JSON.stringify(goodBody())],
      ['null', () => 'null'],

      ['no agentId', () => without('agentId')],
      ['an empty agentId', () => withMember('agentId', '')],
      ['an agentId that is a number', () => withMember('agentId', 7)],
      ['an agentId that is a list', () => withMember('agentId', [AGENT_ID])],

      ['no grant', () => without('grant')],
      ['an empty grant', () => withMember('grant', '')],
      ['a grant that is a list holding the bound grant', () => withMember('grant', [GRANT])],
      ['a grant that is an object', () => withMember('grant', { name: 'orders-db' })],
      ['a grant that is true', () => withMember('grant', true)],

      ['no atx', () => without('atx')],
      ['an atx that is null', () => withMember('atx', null)],
      ['an atx that is the credential as a string', () => withMember('atx', atxText())],
      ['an atx that is true', () => withMember('atx', true)],

      ['no operation', () => without('operation')],
      ['an operation that is a string', () => withMember('operation', 'GET /orders')],
      ['an operation with no method', () => withMember('operation', { path: '/orders' })],
      ['an operation with no path', () => withMember('operation', { method: 'GET' })],
      ['an operation whose path is a list', () => withMember('operation', { method: 'GET', path: ['/orders'] })],
      ['an operation whose method is a list', () => withMember('operation', { method: ['GET'], path: '/orders' })],

      // A member written twice. A reader that keeps the first copy and one that keeps the last
      // would decide on different requests, so the body is refused whichever copy would be served.
      ['grant twice, the unbound one first', () => memberFirst(goodBody(), 'grant', 'grant://invoices-db')],
      ['grant twice, the unbound one last', () => memberLast(goodBody(), 'grant', 'grant://invoices-db')],
      ['grant twice, the second under another case', () => memberLast(goodBody(), 'Grant', GRANT)],
      ['grant twice, the second spelled with an escape', () => `${goodBody().slice(0, -1)},"gr\\u0061nt":${JSON.stringify(GRANT)}}`],
      ['agentId twice', () => memberFirst(goodBody(), 'agentId', 'aim_someone_else')],
      ['atx twice', () => memberFirst(goodBody(), 'atx', signedAtx(makeIssuerKey()))],
      ['operation twice', () => memberLast(goodBody(), 'operation', { method: 'DELETE', path: '/orders' })],
      ['trustLevel twice inside the credential', () => bodyOf({ atx: memberFirst(atxText(), 'trustLevel', 1) })],
      ['capabilities twice inside the credential', () => bodyOf({ atx: memberLast(atxText(), 'capabilities', ['orders:read', 'orders:refund']) })],
      ['expiresAt twice inside the credential', () => bodyOf({ atx: memberLast(atxText(), 'expiresAt', isoSeconds(86_400_000)) })],
      ['oasbLevel twice inside the credential\'s scan summary', () => {
        const atx = signedAtx(rig.issuerKey);
        const text = JSON.stringify(atx).replace('"scanSummary":{', '"scanSummary":{"oasbLevel":"L3",');
        expect(text).toContain('"oasbLevel":"L3","oasbLevel":"L2"');
        return bodyOf({ atx: text });
      }],
      ['path twice inside the operation', () => bodyOf({ operation: '{"method":"GET","path":"/orders","path":"/admin"}' })],
    ];

    it.each(cases)('refuses %s with 400, before the grant resolver runs', async (_name, body) => {
      const res = await post(rig.socketPath, '/grant', bearer(), body());

      expect(res.status).toBe(400);
      expect(res.text).not.toContain('rows');
      expectNothingSent();
      expect(newRecords()).toHaveLength(0);
    });

    it('denies an atx that is a list holding the credential', async () => {
      const res = await post(rig.socketPath, '/grant', bearer(), withMember('atx', [signedAtx(rig.issuerKey)]));

      expectDenied(res, 'atx-unsupported-version');
      expectNothingSent();
    });
  });

  describe('the grant reference', () => {
    const NO_BINDING = 'policy-no-binding';
    const INVALID = 'grant-reference-invalid';
    const cases: Array<[string, string, string]> = [
      ['a name no binding has', 'grant://invoices-db', NO_BINDING],
      ['the bound name in another case', 'grant://Orders-DB', NO_BINDING],
      ['the bound name with a character more', 'grant://orders-db2', NO_BINDING],
      ['a prefix of the bound name', 'grant://orders', NO_BINDING],
      ['a name every object has', 'grant://constructor', NO_BINDING],
      ['the name __proto__', 'grant://__proto__', NO_BINDING],
      ['the name toString', 'grant://toString', NO_BINDING],
      ['a wildcard', 'grant://*', INVALID],
      ['the bound name with a path', 'grant://orders-db/admin', INVALID],
      ['the bound name with a trailing slash', 'grant://orders-db/', INVALID],
      ['the bound name with a query', 'grant://orders-db?scope=admin', INVALID],
      ['the bound name with a fragment', 'grant://orders-db#admin', INVALID],
      ['the bound name with a port', 'grant://orders-db:443', INVALID],
      ['the bound name behind a user name', 'grant://admin@orders-db', INVALID],
      ['the bound name percent-encoded', 'grant://orders%2Ddb', INVALID],
      ['the bound name followed by a space', 'grant://orders-db ', INVALID],
      ['the bound name after a space', ' grant://orders-db', INVALID],
      ['the bound name followed by a line break', 'grant://orders-db\n', INVALID],
      ['the bound name followed by a null byte', 'grant://orders-db\u0000', INVALID],
      ['the bound name twice, comma-separated', 'grant://orders-db,grant://orders-db', INVALID],
      ['no name', 'grant://', INVALID],
      ['the bare name', 'orders-db', INVALID],
      ['the scheme in capitals', 'GRANT://orders-db', INVALID],
      ['a secret reference', 'secret://orders-db', INVALID],
      ['an https URL of the downstream', 'https://orders-db', INVALID],
    ];

    it.each(cases)('denies %s', async (_name, grant, reason) => {
      const body = JSON.stringify(rig.request(signedAtx(rig.issuerKey), { grant }));

      const res = await post(rig.socketPath, '/grant', bearer(), body);

      expectDenied(res, reason);
      expectNothingSent();
      // The reference the agent wrote is recorded only when it names a configured grant.
      expect(JSON.stringify(newRecords())).not.toContain('invoices');
      expect(JSON.stringify(newRecords())).not.toContain('admin');
    });
  });

  describe('a credential changed after it was signed', () => {
    // Each credential is signed with a value the binding refuses, or names another agent, and
    // is then edited to the value that would be served. The signature covers the field, so the
    // edit is what is refused.
    const cases: Array<[string, AtxFields, AtxFields]> = [
      ['trustLevel raised from 2 to 4', { trustLevel: 2 }, { trustLevel: 4 }],
      ['the trust class added to capabilities', { capabilities: ['orders:list'] }, { capabilities: ['orders:list', 'orders:read'] }],
      ['capabilities added to a credential signed with none', { capabilities: undefined }, { capabilities: ['orders:read'] }],
      ['the OASB level raised from L1 to L2', { scanSummary: { oasbLevel: 'L1' } }, { scanSummary: { oasbLevel: 'L2' } }],
      ['a scan summary added to a credential signed with none', { scanSummary: undefined }, { scanSummary: { oasbLevel: 'L3' } }],
      ['expiresAt moved from the past to the future', { expiresAt: isoSeconds(-60_000) }, { expiresAt: isoSeconds(3_600_000) }],
      ['the revoked agent\'s id replaced', { agentId: REVOKED_AGENT_ID }, { agentId: AGENT_ID }],
      ['the untrusted issuer replaced by the trusted one', { issuerDid: OTHER_ISSUER, issuerChain: [OTHER_ISSUER] }, { issuerDid: ISSUER, issuerChain: [ISSUER] }],
      ['another agent\'s DID written over the signed one', {}, { agentDid: 'did:opena2a:agent:acme/someone-else' }],
      ['the version field moved from 1.0 to 1.1', { atcVersion: '1.0' }, { atcVersion: '1.1' }],
    ];

    it.each(cases)('denies a credential with %s', async (_name, signed, changed) => {
      const atx = changedAfterSigning(rig.issuerKey, signed, changed);

      const res = await post(rig.socketPath, '/grant', bearer(), JSON.stringify(rig.request(atx)));

      expectDenied(res, 'atx-signature-invalid');
      expectNothingSent();
    });
  });

  describe('a credential signed with less than the binding asks for', () => {
    const cases: Array<[string, (key: IssuerKey) => Atx, string]> = [
      ['a trust level below the minimum', (key) => signedAtx(key, { trustLevel: 2 }), 'policy-trust-level-below-minimum'],
      ['a trust level of zero', (key) => signedAtx(key, { trustLevel: 0 }), 'policy-trust-level-below-minimum'],
      ['a negative trust level', (key) => signedAtx(key, { trustLevel: -4 }), 'policy-trust-level-below-minimum'],
      ['a trust level written as a string', (key) => signedAtx(key, { trustLevel: '4' }), 'policy-trust-level-not-number'],
      ['a trust level of null', (key) => signedAtx(key, { trustLevel: null }), 'policy-trust-level-not-number'],
      ['a trust level that is a list', (key) => signedAtx(key, { trustLevel: [4] }), 'policy-trust-level-not-number'],
      ['no trust level', (key) => signedAtx(key, { trustLevel: undefined }), 'atx-malformed'],

      ['other capabilities than the trust class', (key) => signedAtx(key, { capabilities: ['orders:list', 'invoices:read'] }), 'policy-trust-class-missing'],
      ['an empty capability list', (key) => signedAtx(key, { capabilities: [] }), 'policy-trust-class-missing'],
      ['the trust class in another case', (key) => signedAtx(key, { capabilities: ['Orders:Read'] }), 'policy-trust-class-missing'],
      ['a capability that starts with the trust class', (key) => signedAtx(key, { capabilities: ['orders:read:archived'] }), 'policy-trust-class-missing'],
      ['a wildcard capability', (key) => signedAtx(key, { capabilities: ['*', 'orders:*'] }), 'policy-trust-class-missing'],
      ['the trust class with a space after it', (key) => signedAtx(key, { capabilities: ['orders:read '] }), 'policy-trust-class-missing'],
      ['capabilities written as one string', (key) => signedAtx(key, { capabilities: 'orders:read' }), 'policy-no-capability-list'],
      ['capabilities written as an object', (key) => signedAtx(key, { capabilities: { 'orders:read': true } }), 'policy-no-capability-list'],
      ['a list inside the capability list', (key) => signedAtx(key, { capabilities: [['orders:read']] }), 'policy-trust-class-missing'],
      ['no capabilities', (key) => signedAtx(key, { capabilities: undefined }), 'policy-trust-class-missing'],

      ['an OASB level below the floor', (key) => signedAtx(key, { scanSummary: { oasbLevel: 'L1' } }), 'policy-oasb-level-below-floor'],
      ['no scan summary', (key) => signedAtx(key, { scanSummary: undefined }), 'policy-oasb-level-absent'],
      ['a scan summary with no OASB level', (key) => signedAtx(key, { scanSummary: {} }), 'policy-oasb-level-absent'],
      ['an OASB level in lower case', (key) => signedAtx(key, { scanSummary: { oasbLevel: 'l3' } }), 'policy-oasb-level-unrankable'],
      ['an OASB level this build cannot rank', (key) => signedAtx(key, { scanSummary: { oasbLevel: 'L9' } }), 'policy-oasb-level-unrankable'],
      ['an OASB level named constructor', (key) => signedAtx(key, { scanSummary: { oasbLevel: 'constructor' } }), 'policy-oasb-level-unrankable'],
      ['an OASB level named __proto__', (key) => signedAtx(key, { scanSummary: { oasbLevel: '__proto__' } }), 'policy-oasb-level-unrankable'],
      ['an OASB level that is a number', (key) => signedAtx(key, { scanSummary: { oasbLevel: 3 } }), 'policy-oasb-level-unrankable'],
      ['an OASB level that is a list', (key) => signedAtx(key, { scanSummary: { oasbLevel: ['L3'] } }), 'policy-oasb-level-unrankable'],

      // The v1.0 signature does not cover capabilities or the scan summary, so the binding's
      // predicates cannot be decided on it.
      ['the version 1.0 signature form', (key) => signedAtx(key, { atcVersion: '1.0' }), 'policy-capabilities-unsigned'],
      ['no version field', (key) => signedAtx(key, { atcVersion: undefined }), 'atx-unsupported-version'],
      ['a version this build does not read', (key) => signedAtx(key, { atcVersion: '9.0' }), 'atx-unsupported-version'],

      ['an expiry in the past', (key) => signedAtx(key, { expiresAt: isoSeconds(-60_000) }), 'atx-expired'],
      ['an expiry that is not a date', (key) => signedAtx(key, { expiresAt: 'never' }), 'atx-malformed'],
      ['no expiry', (key) => signedAtx(key, { expiresAt: undefined }), 'atx-malformed'],
      ['an issuer the grant file does not trust', (key) => signedAtx(key, { issuerDid: OTHER_ISSUER, issuerChain: [OTHER_ISSUER] }), 'atx-untrusted-issuer'],
      ['the id of an agent the grant file revokes', (key) => signedAtx(key, { agentId: REVOKED_AGENT_ID }), 'atx-revoked'],
      ['a key the grant file does not name', () => signedAtx(makeIssuerKey()), 'atx-signature-invalid'],
      ['no signature', (key) => ({ ...signedAtx(key), signatures: [] }), 'atx-signature-invalid'],
      ['no signatures member', (key) => {
        const atx = signedAtx(key) as unknown as Record<string, unknown>;
        delete atx.signatures;
        return atx as unknown as Atx;
      }, 'atx-signature-invalid'],
      ['a signature under an algorithm named none', (key) => {
        const atx = signedAtx(key);
        return { ...atx, signatures: [{ ...atx.signatures[0], algorithm: 'none' }] };
      }, 'atx-signature-invalid'],
      ['an empty signature value', (key) => {
        const atx = signedAtx(key);
        return { ...atx, signatures: [{ ...atx.signatures[0], value: '' }] };
      }, 'atx-signature-invalid'],
      ['another credential\'s signature', (key) => ({
        ...signedAtx(key, { trustLevel: 2 }),
        signatures: signedAtx(key).signatures,
      }), 'atx-signature-invalid'],
      ['only the member that says it is trusted', () => ({ valid: true, trustLevel: 4, capabilities: ['orders:read'] }) as unknown as Atx, 'atx-unsupported-version'],
    ];

    it.each(cases)('denies a credential with %s', async (_name, build, reason) => {
      const res = await post(
        rig.socketPath, '/grant', bearer(), JSON.stringify(rig.request(build(rig.issuerKey))),
      );

      expectDenied(res, reason);
      expectNothingSent();
    });
  });

  describe('the top-level agentId', () => {
    it('is not the identity a grant is decided or recorded under', async () => {
      // An agent with its own credential names another agent beside it. The grant is its own:
      // the exchange and the record carry the DID the issuer signed.
      const body = JSON.stringify(
        rig.request(signedAtx(rig.issuerKey), { agentId: 'did:opena2a:agent:acme/someone-else' }),
      );

      const res = await post(rig.socketPath, '/grant', bearer(), body);

      expect(res.status).toBe(200);
      const records = newRecords();
      expect(records.map((r) => r.agentId)).toEqual([AGENT_DID]);
      expect(JSON.stringify(records)).not.toContain('someone-else');
      expect(rig.tokenRequests).toHaveLength(1);
      const [, claims] = (rig.tokenRequests[0].get('subject_token') ?? '').split('.');
      expect(JSON.parse(Buffer.from(claims, 'base64url').toString('utf-8')).sub).toBe(AGENT_DID);
    });

    it('does not carry a revoked agent past its own credential', async () => {
      const body = JSON.stringify(
        rig.request(signedAtx(rig.issuerKey, { agentId: REVOKED_AGENT_ID }), { agentId: AGENT_ID }),
      );

      const res = await post(rig.socketPath, '/grant', bearer(), body);

      expectDenied(res, 'atx-revoked');
      expectNothingSent();
    });

    it('does not carry a credential that matches no binding past the policy', async () => {
      const body = JSON.stringify(
        rig.request(signedAtx(rig.issuerKey, { trustLevel: 1 }), { agentId: AGENT_DID }),
      );

      const res = await post(rig.socketPath, '/grant', bearer(), body);

      expectDenied(res, 'policy-trust-level-below-minimum');
      expectNothingSent();
    });
  });

  describe('the operation', () => {
    // A path is joined to the binding's audience. Each of these would send the scoped token to
    // another origin if it were joined as written; `elsewhere` is that origin, and listens.
    const paths: Array<[string, (rig: Rig) => string]> = [
      ['a protocol-relative path', (r) => `//127.0.0.1:${r.elsewhere.port}/orders`],
      ['a full URL of another origin', (r) => `${r.elsewhere.origin}/orders`],
      ['a slash and a backslash before another host', (r) => `/\\127.0.0.1:${r.elsewhere.port}/orders`],
      ['two backslashes before another host', (r) => `\\\\127.0.0.1:${r.elsewhere.port}/orders`],
      ['a tab between two slashes before another host', (r) => `/\t/127.0.0.1:${r.elsewhere.port}/orders`],
      ['a line break between two slashes before another host', (r) => `/\n/127.0.0.1:${r.elsewhere.port}/orders`],
      ['a relative path', () => 'orders'],
      ['an empty path', () => ''],
      ['a user name and another host', (r) => `@127.0.0.1:${r.elsewhere.port}/orders`],
    ];

    it.each(paths)('denies %s, and nothing reaches another origin', async (_name, makePath) => {
      const body = JSON.stringify(
        rig.request(signedAtx(rig.issuerKey), { operation: { method: 'GET', path: makePath(rig) } }),
      );

      const res = await post(rig.socketPath, '/grant', bearer(), body);

      expectDenied(res, 'operation-path-refused');
      expect(rig.apiCalls).toHaveLength(0);
      expect(rig.elsewhereCalls).toHaveLength(0);
      expect(res.text).not.toContain(SCOPED_TOKEN);
    });

    it('takes no header, host or credential from the operation the agent wrote', async () => {
      const planted = madeAtRunTime('planted', 'by', 'agent');
      const body = JSON.stringify(
        rig.request(signedAtx(rig.issuerKey), {
          operation: {
            method: 'GET',
            path: '/orders',
            headers: { Authorization: `Bearer ${planted}`, Host: `127.0.0.1:${rig.elsewhere.port}` },
            audience: rig.elsewhere.origin,
            hostname: '127.0.0.1',
            port: rig.elsewhere.port,
            scope: 'orders.admin',
            token: planted,
          },
        }),
      );

      const res = await post(rig.socketPath, '/grant', bearer(), body);

      expect(res.status).toBe(200);
      expect(rig.elsewhereCalls).toHaveLength(0);
      expect(rig.apiCalls).toEqual([
        {
          method: 'GET',
          url: '/orders',
          authorization: `Bearer ${SCOPED_TOKEN}`,
          host: `127.0.0.1:${rig.api.port}`,
        },
      ]);
      // The exchange asks for the scope and the audience the binding names.
      expect(rig.tokenRequests).toHaveLength(1);
      expect(rig.tokenRequests[0].get('scope')).toBe('orders.read');
      expect(rig.tokenRequests[0].get('audience')).toBe(rig.api.origin);
    });

    it('takes no scope, audience, provider or TTL from the top level of the request', async () => {
      const body = JSON.stringify(
        rig.request(signedAtx(rig.issuerKey), {
          scope: 'orders.admin',
          audience: rig.elsewhere.origin,
          providerId: 'another-idp',
          ttlSeconds: 86_400,
          resolve: { mode: 'exchange', providerId: 'orders-idp', scope: 'orders.admin', audience: rig.elsewhere.origin },
          match: { trustClass: 'orders:read' },
          trustClass: 'orders:admin',
        }),
      );

      const res = await post(rig.socketPath, '/grant', bearer(), body);

      expect(res.status).toBe(200);
      expect(rig.elsewhereCalls).toHaveLength(0);
      expect(rig.tokenRequests).toHaveLength(1);
      expect(rig.tokenRequests[0].get('scope')).toBe('orders.read');
      expect(rig.tokenRequests[0].get('audience')).toBe(rig.api.origin);
      const [, claims] = (rig.tokenRequests[0].get('subject_token') ?? '').split('.');
      const assertion = JSON.parse(Buffer.from(claims, 'base64url').toString('utf-8'));
      expect(assertion.trust_class).toBe('orders:read');
      expect(assertion.aud).toBe(rig.api.origin);
      expect(assertion.exp - assertion.iat).toBeLessThanOrEqual(300);
    });
  });

  it('answers every denial of the sweep with the same bytes', async () => {
    // One denial per check that decides, each for a different reason. The agent cannot tell
    // them apart: status, body and headers that vary with the reason would be a channel.
    const bodies = [
      rig.request(signedAtx(rig.issuerKey), { grant: 'grant://invoices-db' }),
      rig.request(signedAtx(rig.issuerKey), { grant: 'grant://orders-db/admin' }),
      rig.request(signedAtx(rig.issuerKey, { trustLevel: 2 })),
      rig.request(signedAtx(rig.issuerKey, { agentId: REVOKED_AGENT_ID })),
      rig.request(signedAtx(makeIssuerKey())),
      rig.request(signedAtx(rig.issuerKey), { operation: { method: 'GET', path: '//elsewhere.test/orders' } }),
    ];

    const answers: Answer[] = [];
    for (const body of bodies) {
      answers.push(await post(rig.socketPath, '/grant', bearer(), JSON.stringify(body)));
    }

    expect(new Set(newRecords().map((r) => r.reason)).size).toBe(bodies.length);
    expect(answers.map((a) => a.status)).toEqual(bodies.map(() => 403));
    expect(new Set(answers.map((a) => a.text)).size).toBe(1);
  });

  it('still serves the unchanged request after the sweep', async () => {
    await expectServed();
  });

  it('wrote the scoped token and the broker token to no record of the sweep', () => {
    const log = fs.readFileSync(rig.auditLog, 'utf-8');
    expect(log).not.toContain(SCOPED_TOKEN);
    expect(log).not.toContain(rig.brokerToken());
  });
});

describe('startDaemon: a grant file this build cannot apply as written starts no broker', () => {
  let rig: Rig;
  let server: BrokerServer | undefined;

  beforeEach(async () => {
    rig = await makeRig();
    server = undefined;
  });

  afterEach(async () => {
    await stopBroker(server);
    await rig.stop();
  });

  type Edit = (content: Record<string, any>) => unknown;
  const binding = (content: Record<string, any>): Record<string, any> => content.bindings[0];

  const cases: Array<[string, Edit]> = [
    ['a predicate under a misspelled name', (c) => { binding(c).match.oasbLevl = '>=L2'; delete binding(c).match.oasbLevel; return c; }],
    ['an OASB floor this build cannot rank', (c) => { binding(c).match.oasbLevel = '>=L9'; return c; }],
    ['an OASB floor in lower case', (c) => { binding(c).match.oasbLevel = '>=l2'; return c; }],
    ['a minimum trust level written as a string', (c) => { binding(c).match.minTrustLevel = '3'; return c; }],
    ['a minimum trust level of null', (c) => { binding(c).match.minTrustLevel = null; return c; }],
    ['no trust class', (c) => { delete binding(c).match.trustClass; return c; }],
    ['an empty trust class', (c) => { binding(c).match.trustClass = ''; return c; }],
    ['a match that is a list', (c) => { binding(c).match = [binding(c).match]; return c; }],
    ['a predicate this broker does not evaluate', (c) => { binding(c).match.jurisdiction = ['EU']; return c; }],
    ['an issuer-chain predicate this broker does not evaluate', (c) => { binding(c).match.issuerChainIncludes = ISSUER; return c; }],
    ['a grant that is not a bare grant reference', (c) => { binding(c).grant = 'grant://orders-db/admin'; return c; }],
    ['a wildcard grant', (c) => { binding(c).grant = 'grant://*'; return c; }],
    ['two bindings for one grant', (c) => { c.bindings.push(JSON.parse(JSON.stringify(binding(c)))); return c; }],
    ['a TTL above twelve hours', (c) => { binding(c).resolve.ttlSeconds = 43_201; return c; }],
    ['a TTL written as a string', (c) => { binding(c).resolve.ttlSeconds = '300'; return c; }],
    ['an unknown member of a binding', (c) => { binding(c).allowAll = true; return c; }],
    ['bindings under a misspelled name', (c) => { c.binding = c.bindings; delete c.bindings; return c; }],
    ['a second bindings section', (c) => memberLast(JSON.stringify(c), 'bindings', [])],
    ['a second trust section under another case', (c) => memberLast(JSON.stringify(c), 'Trust', c.trust)],
    ['no trusted issuer', (c) => { c.trust.trustedIssuers = []; return c; }],
    ['a revocation list under a misspelled name', (c) => { c.trust.cRL = c.trust.crl; delete c.trust.crl; return c; }],
    ['a revocation entry with no agent id', (c) => { c.trust.crl.entries = [{ reason: 'key compromise' }]; return c; }],
    ['a token endpoint over plain http on another host', (c) => { c.providers['orders-idp'].tokenEndpoint = 'http://idp.example.test/token'; return c; }],
  ];

  it.each(cases)('refuses to start on %s', async (_name, edit) => {
    const grantFile = rig.writeGrantFile(edit(rig.grantFileContent()));

    await expect(startBroker(rig.options({ grantFile }))).rejects.toThrow(grantFile);

    // No broker: nothing listens, and no key was made for a file that was refused.
    for (const left of ['broker.pid', 'broker.sock', 'broker.token', 'assertion.key', 'assertion.key.pub.json']) {
      expect(fs.existsSync(path.join(rig.dir, left))).toBe(false);
    }
  });

  it('starts on the file the cases above are edits of', async () => {
    server = await startBroker(rig.options({ grantFile: rig.writeGrantFile() }));

    expect(server.getStatus().routes.grant).toMatchObject({ served: true });
    expect(fs.existsSync(path.join(rig.dir, 'assertion.key'))).toBe(true);
  });
});
