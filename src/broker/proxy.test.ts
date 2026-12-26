/**
 * The proxy route, `/g/<grant>/<path>`, on the broker an operator starts.
 *
 * Every broker here is started by `startDaemon` from files on disk, as in daemon-grant.test.ts:
 * a grant file, and the agent's credential in a file named with `agentAtxFile`. The token
 * endpoint and the API are local HTTP servers, so the exchange and the downstream call travel
 * over the transports a deployment uses. The API records the method, URL, headers and body of
 * every request it receives.
 *
 * Every value that stands for a credential is made when the test runs, and a check on one
 * compares to a boolean, so a failure prints the message and never the value.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';

import { startDaemon, type DaemonOptions } from './daemon';
import type { BrokerServer } from './server';
import { parseProxyTarget } from './proxy';
import { verifyAuditLog } from './audit';
import { MAX_FIELD_LIST_ANSWER_BYTES, STAND_IN } from './answer-fields';
import { UNLABELLED_STAND_IN } from './answer-labels';
import { armChannelSpies } from './audit-record.test-support';
import type { Atx } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };

// @opena2a/atx-verify is ESM-only and this file compiles as CommonJS, so its values load
// through require(esm), as in daemon-grant.test.ts.
const { canonicalPayloadV11 } = require('@opena2a/atx-verify') as typeof import(
  '@opena2a/atx-verify',
  { with: { 'resolution-mode': 'import' } }
);

const ISSUER = 'did:opena2a:authority:issuer.test';
const AGENT_ID = 'aim_orders_reader';
const AGENT_DID = 'did:opena2a:agent:acme/orders-reader';
const ROWS = { rows: [{ id: 1, customer: 'c-1', total: 42 }] };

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

/** A signed credential that is valid on the wall clock, which is the clock a started daemon uses. */
function signedAtx(key: IssuerKey, overrides: Partial<Atx> = {}): Atx {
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
    capabilities: ['orders:read'],
    scanSummary: { oasbLevel: 'L2' },
    signatures: [],
    ...overrides,
  };
  const sig = crypto.sign(null, canonicalPayloadV11(atx), key.privateKey);
  atx.signatures = [{ keyId: 'test#ed25519', algorithm: 'Ed25519', value: sig.toString('base64') }];
  return atx;
}

type Handler = (req: http.IncomingMessage, body: string, res: http.ServerResponse) => void;

/** Start a local HTTP server on an ephemeral loopback port. */
async function listen(handler: Handler): Promise<{ server: http.Server; origin: string }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => handler(req, Buffer.concat(chunks).toString('utf-8'), res));
  });
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  const { port } = server.address() as { port: number };
  return { server, origin: `http://127.0.0.1:${port}` };
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

/** A loopback port nothing listens on. */
async function freePort(): Promise<number> {
  const probe = net.createServer();
  await new Promise<void>((resolve) => { probe.listen(0, '127.0.0.1', resolve); });
  const { port } = probe.address() as net.AddressInfo;
  await new Promise<void>((resolve) => { probe.close(() => resolve()); });
  return port;
}

interface Answer {
  status: number;
  text: string;
  json: any;
  headers: http.IncomingHttpHeaders;
}

/**
 * One request to the broker as an agent's API client would send it: the method, path, headers
 * and body are the caller's, and nothing is added but Content-Length.
 */
function request(
  target: { socketPath: string } | { port: number },
  method: string,
  urlPath: string,
  headers: Record<string, string>,
  body?: string,
): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        ...('socketPath' in target ? { socketPath: target.socketPath } : { host: '127.0.0.1', port: target.port }),
        path: urlPath,
        method,
        agent: false,
        headers: body === undefined ? headers : { ...headers, 'Content-Length': String(Buffer.byteLength(body)) },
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
          resolve({ status: res.statusCode ?? 0, text, json, headers: res.headers });
        });
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

function readAudit(file: string): Array<Record<string, unknown>> {
  return fs
    .readFileSync(file, 'utf-8')
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

interface ApiCall {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

describe('the proxy route /g/<grant>/<path> on a broker started by startDaemon', () => {
  let dir: string;
  let issuerKey: IssuerKey;
  let scopedToken: string;
  let idp: { server: http.Server; origin: string };
  let api: { server: http.Server; origin: string };
  let tokenRequests: number;
  let apiCalls: ApiCall[];
  let server: BrokerServer | undefined;
  /** When set, the grant file also holds `grant://orders-listed`: the same binding, with this field list. */
  let listedFields: string[] | undefined;
  /**
   * When set, the grant file also holds `grant://orders-labelled`: the same binding, with these
   * labels, read with the label map `orders-api`, whose file is written beside the grant file.
   */
  let labelled: { labels: string[]; patterns: unknown[]; standIn?: string; fields?: string[] } | undefined;
  /** Answers the API gives by path, set by a test, ahead of its fixed ones. */
  let apiAnswers: Map<string, { status: number; headers: Record<string, string>; body: string }>;

  const socketPath = () => path.join(dir, 'broker.sock');
  const auditFile = () => path.join(dir, 'audit.log');
  const atxFile = () => path.join(dir, 'agent.atx.json');

  function daemonOptions(extra: Partial<DaemonOptions> = {}): DaemonOptions {
    return {
      httpPort: 0,
      socketPath: socketPath(),
      noResolve: true,
      auditLog: auditFile(),
      pidFile: path.join(dir, 'broker.pid'),
      tokenFile: path.join(dir, 'broker.token'),
      ...extra,
    };
  }

  function writeGrantFile(): string {
    const file = path.join(dir, 'grants.json');
    const resolve = {
      mode: 'exchange',
      providerId: 'orders-idp',
      scope: 'orders.read',
      audience: api.origin,
      ttlSeconds: 300,
    };
    if (labelled !== undefined) {
      fs.writeFileSync(
        path.join(dir, 'orders-api.labels.json'),
        JSON.stringify({ version: 1, patterns: labelled.patterns }, null, 2),
      );
    }
    fs.writeFileSync(file, JSON.stringify({
      version: 1,
      ...(labelled === undefined ? {} : { labelMaps: { 'orders-api': 'orders-api.labels.json' } }),
      trust: {
        trustedIssuers: [ISSUER],
        publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: issuerKey.pubHex }],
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
          grant: 'grant://orders-db',
          match: { trustClass: 'orders:read', minTrustLevel: 3, oasbLevel: '>=L2' },
          resolve,
        },
        ...(listedFields === undefined ? [] : [{
          grant: 'grant://orders-listed',
          match: { trustClass: 'orders:read', minTrustLevel: 3, oasbLevel: '>=L2' },
          resolve,
          fields: listedFields,
        }]),
        ...(labelled === undefined ? [] : [{
          grant: 'grant://orders-labelled',
          match: { trustClass: 'orders:read', minTrustLevel: 3, oasbLevel: '>=L2' },
          resolve,
          labels: labelled.labels,
          labelMap: 'orders-api',
          ...(labelled.standIn === undefined ? {} : { standIn: labelled.standIn }),
          ...(labelled.fields === undefined ? {} : { fields: labelled.fields }),
        }]),
      ],
    }, null, 2));
    return file;
  }

  /** The agent's credential, in a file only this user can read. */
  function writeAtxFile(content: string = JSON.stringify(signedAtx(issuerKey)), mode = 0o600): string {
    fs.writeFileSync(atxFile(), content, { mode });
    fs.chmodSync(atxFile(), mode);
    return atxFile();
  }

  /** A broker with the proxy route on: a grant file and the agent's credential file. */
  async function startProxy(extra: Partial<DaemonOptions> = {}): Promise<void> {
    server = await startDaemon(daemonOptions({
      grantFile: writeGrantFile(),
      agentAtxFile: writeAtxFile(),
      ...extra,
    }));
  }

  function brokerToken(): string {
    return fs.readFileSync(path.join(dir, 'broker.token'), 'utf-8');
  }

  /** A proxied call over the socket with the broker token, as the guide tells a client to send it. */
  function proxied(
    method: string,
    urlPath: string,
    opts: { headers?: Record<string, string>; body?: string } = {},
  ): Promise<Answer> {
    return request(
      { socketPath: socketPath() },
      method,
      urlPath,
      { Authorization: `Bearer ${brokerToken()}`, ...opts.headers },
      opts.body,
    );
  }

  function auditReasons(eventType: string): unknown[] {
    return readAudit(auditFile()).filter((e) => e.eventType === eventType).map((e) => e.reason);
  }

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-daemon-'));
    issuerKey = makeIssuerKey();
    // Made here and never written to a file: the value that must reach the API and nothing else.
    scopedToken = crypto.randomBytes(24).toString('hex');
    tokenRequests = 0;
    apiCalls = [];
    server = undefined;
    listedFields = undefined;
    labelled = undefined;
    apiAnswers = new Map();

    idp = await listen((req, _body, res) => {
      if (req.method !== 'POST' || req.url !== '/oauth2/v1/token') {
        sendJson(res, 404, { error: 'not_found' });
        return;
      }
      tokenRequests++;
      sendJson(res, 200, { access_token: scopedToken, token_type: 'Bearer', expires_in: 300 });
    });
    api = await listen((req, body, res) => {
      apiCalls.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers, body });
      const pathname = (req.url ?? '').split('?')[0];
      const set = apiAnswers.get(pathname);
      if (set) {
        res.writeHead(set.status, set.headers);
        res.end(set.body);
      } else if (pathname === '/plain') {
        res.writeHead(200, { 'Content-Type': 'text/plain', 'X-Downstream-Trace': 'trace-1', 'Set-Cookie': 'sid=1' });
        res.end('plain text answer');
      } else if (pathname === '/missing') {
        sendJson(res, 404, { error: 'no such order' });
      } else if (pathname === '/empty') {
        res.writeHead(204);
        res.end();
      } else {
        res.writeHead(200, { 'Content-Type': 'application/json', 'X-Downstream-Trace': 'trace-1' });
        res.end(JSON.stringify(ROWS));
      }
    });
  });

  afterEach(async () => {
    if (server) await server.stop();
    for (const s of [idp.server, api.server]) {
      await new Promise<void>((resolve) => { s.close(() => resolve()); });
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const receivedScoped = (call: ApiCall) => call.headers.authorization === `Bearer ${scopedToken}`;

  describe('a: the route', () => {
    it('GET /g/orders-db/orders?customer=c-1 answers with the API\'s status and body, and the API saw the scoped credential', async () => {
      await startProxy();

      const res = await proxied('GET', '/g/orders-db/orders?customer=c-1');

      expect(res.status).toBe(200);
      expect(res.json).toEqual(ROWS);
      expect(res.headers['content-type']).toBe('application/json');

      expect(apiCalls.map((c) => `${c.method} ${c.url}`)).toEqual(['GET /orders?customer=c-1']);
      expect(receivedScoped(apiCalls[0]), 'the API did not receive the scoped credential').toBe(true);
      expect(tokenRequests).toBe(1);

      // The record is the one a grant writes: the verified agent, the binding, the mode.
      const granted = readAudit(auditFile()).filter((e) => e.eventType === 'grant');
      expect(granted).toHaveLength(1);
      expect(granted[0]).toMatchObject({
        agentId: AGENT_DID,
        credentialName: 'grant://orders-db',
        policyId: 'grant://orders-db',
        result: 'allowed',
        reason: 'resolved-exchange',
      });
    });

    it('answers on the loopback HTTP port as on the socket', async () => {
      const port = await freePort();
      await startProxy({ httpPort: port });

      const res = await request(
        { port }, 'GET', '/g/orders-db/orders?customer=c-1',
        { Authorization: `Bearer ${brokerToken()}` },
      );

      expect(res.status).toBe(200);
      expect(res.json).toEqual(ROWS);
      expect(apiCalls.map((c) => `${c.method} ${c.url}`)).toEqual(['GET /orders?customer=c-1']);
    });

    it('sends the grant\'s root path when the URL names the grant alone', async () => {
      await startProxy();

      expect((await proxied('GET', '/g/orders-db')).status).toBe(200);
      expect((await proxied('GET', '/g/orders-db/')).status).toBe(200);

      expect(apiCalls.map((c) => `${c.method} ${c.url}`)).toEqual(['GET /', 'GET /']);
    });

    it('passes the API\'s own status through, a text body as text/plain, and no response header', async () => {
      await startProxy();

      const missing = await proxied('GET', '/g/orders-db/missing');
      expect(missing.status).toBe(404);
      expect(missing.json).toEqual({ error: 'no such order' });

      const plain = await proxied('GET', '/g/orders-db/plain');
      expect(plain.status).toBe(200);
      expect(plain.text).toBe('plain text answer');
      expect(plain.headers['content-type']).toBe('text/plain; charset=utf-8');
      expect(plain.headers['x-downstream-trace']).toBeUndefined();
      expect(plain.headers['set-cookie']).toBeUndefined();

      const empty = await proxied('DELETE', '/g/orders-db/empty');
      expect(empty.status).toBe(204);
      expect(empty.text).toBe('');

      expect(apiCalls.map((c) => `${c.method} ${c.url}`)).toEqual(['GET /missing', 'GET /plain', 'DELETE /empty']);
    });

    it('leaves /grant, /health and /status answering as before on the same broker', async () => {
      await startProxy();
      const headers = { Authorization: `Bearer ${brokerToken()}`, 'Content-Type': 'application/json' };
      const target = { socketPath: socketPath() };

      expect((await request(target, 'GET', '/health', headers)).status).toBe(200);
      const status = await request(target, 'GET', '/status', headers);
      expect(Object.keys(status.json.routes).sort()).toEqual(['grant', 'resolve']);

      const grant = await request(target, 'POST', '/grant', headers, JSON.stringify({
        agentId: AGENT_ID,
        atx: signedAtx(issuerKey),
        grant: 'grant://orders-db',
        operation: { method: 'GET', path: '/orders', query: { customer: 'c-1' } },
      }));
      expect(grant.status).toBe(200);
      expect(grant.json).toEqual({ result: { status: 200, body: ROWS } });

      // A path that only resembles the prefix is not the route.
      expect((await request(target, 'GET', '/g', headers)).status).toBe(404);
      expect((await request(target, 'GET', '/grants/orders-db', headers)).status).toBe(404);
    });
  });

  describe('b: bodies, queries and methods', () => {
    it('a POST with a JSON body reaches the API as JSON', async () => {
      await startProxy();
      const sent = { customer: 'c-1', items: [{ sku: 'a', n: 2 }], note: null };

      const res = await proxied('POST', '/g/orders-db/orders', {
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify(sent),
      });

      expect(res.status).toBe(200);
      expect(apiCalls).toHaveLength(1);
      expect(apiCalls[0].method).toBe('POST');
      expect(apiCalls[0].url).toBe('/orders');
      expect(apiCalls[0].headers['content-type']).toBe('application/json');
      expect(JSON.parse(apiCalls[0].body)).toEqual(sent);
      expect(receivedScoped(apiCalls[0]), 'the API did not receive the scoped credential').toBe(true);
    });

    it('forwards PUT, PATCH and DELETE under their own method', async () => {
      await startProxy();
      const json = { headers: { 'Content-Type': 'application/json' }, body: '{"total":43}' };

      expect((await proxied('PUT', '/g/orders-db/orders/1', json)).status).toBe(200);
      expect((await proxied('PATCH', '/g/orders-db/orders/1', json)).status).toBe(200);
      expect((await proxied('DELETE', '/g/orders-db/orders/1')).status).toBe(200);

      expect(apiCalls.map((c) => `${c.method} ${c.url}`)).toEqual([
        'PUT /orders/1', 'PATCH /orders/1', 'DELETE /orders/1',
      ]);
    });

    it('answers 400 to a body that repeats a member, and the API counts zero requests', async () => {
      await startProxy();

      const res = await proxied('POST', '/g/orders-db/orders', {
        headers: { 'Content-Type': 'application/json' },
        body: '{"customer":"c-1","total":1,"Total":9000}',
      });

      expect(res.status).toBe(400);
      expect(res.json.error).toContain('Duplicate member');
      expect(apiCalls).toHaveLength(0);
      expect(tokenRequests).toBe(0);
    });

    it('answers 400 to a body that is not JSON, and the API counts zero requests', async () => {
      await startProxy();

      const res = await proxied('POST', '/g/orders-db/orders', {
        headers: { 'Content-Type': 'application/json' },
        body: '{"customer":',
      });

      expect(res.status).toBe(400);
      expect(res.json).toEqual({ error: 'Invalid JSON' });
      expect(apiCalls).toHaveLength(0);
    });

    it('answers 415 to a body with another content type, or none, and the API counts zero requests', async () => {
      await startProxy();

      const form = await proxied('POST', '/g/orders-db/orders', {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'customer=c-1',
      });
      const text = await proxied('POST', '/g/orders-db/orders', {
        headers: { 'Content-Type': 'text/plain' },
        body: '{"customer":"c-1"}',
      });
      const untyped = await proxied('POST', '/g/orders-db/orders', { body: '{"customer":"c-1"}' });

      expect([form.status, text.status, untyped.status]).toEqual([415, 415, 415]);
      expect(apiCalls).toHaveLength(0);
      expect(tokenRequests).toBe(0);
    });

    it('answers 400 to a query key that appears twice, and the API counts zero requests', async () => {
      await startProxy();

      const res = await proxied('GET', '/g/orders-db/orders?customer=c-1&customer=c-2');

      expect(res.status).toBe(400);
      expect(res.json.error).toContain('Repeated query parameter "customer"');
      expect(apiCalls).toHaveLength(0);
      expect(tokenRequests).toBe(0);
    });

    it('answers 405 to a method it does not forward, and the API counts zero requests', async () => {
      await startProxy();

      const options = await proxied('OPTIONS', '/g/orders-db/orders');
      const head = await proxied('HEAD', '/g/orders-db/orders');

      expect(options.status).toBe(405);
      expect(options.headers.allow).toBe('GET, POST, PUT, PATCH, DELETE');
      expect(head.status).toBe(405);
      expect(apiCalls).toHaveLength(0);
      expect(tokenRequests).toBe(0);
    });
  });

  describe('c: refused and denied', () => {
    it('answers 401 without the broker token, or with another, and makes no call', async () => {
      await startProxy();
      const target = { socketPath: socketPath() };
      const other = crypto.randomBytes(32).toString('hex');

      const none = await request(target, 'GET', '/g/orders-db/orders', {});
      const wrong = await request(target, 'GET', '/g/orders-db/orders', { Authorization: `Bearer ${other}` });

      expect(none.status).toBe(401);
      expect(none.json).toEqual({ error: 'Unauthorized' });
      expect(wrong.status).toBe(401);
      expect(apiCalls).toHaveLength(0);
      expect(tokenRequests).toBe(0);
      expect(auditReasons('auth')).toEqual(['auth-refused-socket', 'auth-refused-socket']);
      expect(auditReasons('grant')).toEqual([]);
    });

    it('denies a grant the grant file does not name, recorded as policy-no-binding', async () => {
      await startProxy();

      const res = await proxied('GET', '/g/billing-db/invoices');

      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(apiCalls).toHaveLength(0);
      expect(tokenRequests).toBe(0);
      expect(auditReasons('grant')).toEqual(['policy-no-binding']);
    });

    it('denies a path that leaves the origin, recorded as operation-path-refused, with zero API requests', async () => {
      await startProxy();

      const res = await proxied('GET', '/g/orders-db//elsewhere.example/x');

      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(apiCalls).toHaveLength(0);
      expect(auditReasons('grant')).toEqual(['operation-path-refused']);
    });

    it('denies a grant name outside the grant grammar, recorded as grant-reference-invalid', async () => {
      await startProxy();

      const at = await proxied('GET', '/g/orders@db/orders');
      const encoded = await proxied('GET', '/g/orders%2Fdb/orders');
      const empty = await proxied('GET', '/g//orders');

      for (const res of [at, encoded, empty]) {
        expect(res.status).toBe(403);
        expect(res.json).toEqual({ error: 'denied' });
      }
      expect(apiCalls).toHaveLength(0);
      expect(tokenRequests).toBe(0);
      expect(auditReasons('grant')).toEqual([
        'grant-reference-invalid', 'grant-reference-invalid', 'grant-reference-invalid',
      ]);
    });

    it('denies a credential the grant file does not trust, like /grant does', async () => {
      await startProxy();
      // Renewed in place with a credential signed by a key the grant file does not name.
      writeAtxFile(JSON.stringify(signedAtx(makeIssuerKey())));

      const res = await proxied('GET', '/g/orders-db/orders');

      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(apiCalls).toHaveLength(0);
      expect(tokenRequests).toBe(0);
      expect(auditReasons('grant')).toHaveLength(1);
    });
  });

  describe('d: the agent credential file', () => {
    it('answers 404 on /g/ when the broker was started without an agent credential file', async () => {
      server = await startDaemon(daemonOptions({ grantFile: writeGrantFile() }));

      const res = await proxied('GET', '/g/orders-db/orders?customer=c-1');

      expect(res.status).toBe(404);
      expect(res.json).toEqual({ error: 'Not found' });
      expect(apiCalls).toHaveLength(0);
      expect(tokenRequests).toBe(0);
    });

    it('answers 404 on /g/ when the broker has an agent credential file and serves no grants', async () => {
      // Its own HOME, so no default grant file is found, with a fresh copy of the module that
      // resolves the default from it.
      const savedHome = process.env.HOME;
      process.env.HOME = dir;
      vi.resetModules();
      try {
        const daemon = await import('./daemon.js');
        server = await daemon.startDaemon(daemonOptions({ agentAtxFile: writeAtxFile() }));

        const res = await proxied('GET', '/g/orders-db/orders');

        expect(res.status).toBe(404);
        expect(res.json).toEqual({ error: 'Not found' });
        expect(apiCalls).toHaveLength(0);
      } finally {
        if (server) await server.stop();
        server = undefined;
        if (savedHome === undefined) delete process.env.HOME;
        else process.env.HOME = savedHome;
        vi.resetModules();
      }
    });

    function expectNothingStarted(): void {
      expect(fs.existsSync(path.join(dir, 'broker.pid'))).toBe(false);
      expect(fs.existsSync(socketPath())).toBe(false);
      expect(fs.existsSync(path.join(dir, 'broker.token'))).toBe(false);
      expect(fs.existsSync(path.join(dir, 'assertion.key'))).toBe(false);
    }

    it('refuses to start when the agent credential file does not exist, and leaves nothing behind', async () => {
      const missing = path.join(dir, 'no-such.atx.json');

      await expect(
        startDaemon(daemonOptions({ grantFile: writeGrantFile(), agentAtxFile: missing })),
      ).rejects.toThrow(`Agent credential file ${missing} does not exist`);

      expectNothingStarted();
    });

    it.skipIf(process.platform === 'win32')(
      'refuses to start when other users can read the agent credential file, and leaves nothing behind',
      async () => {
        const file = writeAtxFile(undefined, 0o644);

        await expect(
          startDaemon(daemonOptions({ grantFile: writeGrantFile(), agentAtxFile: file })),
        ).rejects.toThrow(/can be read or written by other users \(mode 644\)[\s\S]*chmod 600/);

        expectNothingStarted();
      },
    );

    it('answers 503 with fixed text and records the code when the file cannot be read at call time', async () => {
      await startProxy();
      const good = fs.readFileSync(atxFile(), 'utf-8');
      const answers: Answer[] = [];

      fs.rmSync(atxFile());
      answers.push(await proxied('GET', '/g/orders-db/orders'));
      writeAtxFile('not a credential');
      answers.push(await proxied('GET', '/g/orders-db/orders'));
      writeAtxFile(good.replace('{', '{"agentId":"aim_someone_else",'));
      answers.push(await proxied('GET', '/g/orders-db/orders'));
      writeAtxFile('{"version":"1.0.0"}');
      answers.push(await proxied('GET', '/g/orders-db/orders'));

      for (const res of answers) {
        expect(res.status).toBe(503);
        expect(res.json).toEqual({
          error: 'The proxy route is unavailable on this broker (see the broker audit log)',
        });
        expect(res.text).not.toContain(dir);
      }
      expect(apiCalls).toHaveLength(0);
      expect(tokenRequests).toBe(0);
      const records = readAudit(auditFile()).filter((e) => e.eventType === 'proxy');
      expect(records).toHaveLength(4);
      for (const record of records) {
        expect(record).toMatchObject({
          agentId: 'broker',
          credentialName: '',
          result: 'denied',
          reason: 'proxy-agent-credential-unreadable',
        });
      }
      expect(fs.readFileSync(auditFile(), 'utf-8')).not.toContain(dir);
      expect(auditReasons('grant')).toEqual([]);
    });

    it.skipIf(process.platform === 'win32')(
      'answers 503 when the file has become readable by other users since the start',
      async () => {
        await startProxy();
        fs.chmodSync(atxFile(), 0o644);

        const res = await proxied('GET', '/g/orders-db/orders');

        expect(res.status).toBe(503);
        expect(apiCalls).toHaveLength(0);
        expect(auditReasons('proxy')).toEqual(['proxy-agent-credential-unreadable']);
      },
    );

    it('uses a credential renewed in place, without a restart', async () => {
      await startProxy();
      fs.rmSync(atxFile());
      expect((await proxied('GET', '/g/orders-db/orders')).status).toBe(503);

      // The renewed credential names another agent, and the record names that one.
      const renewedDid = 'did:opena2a:agent:acme/orders-reader-2';
      writeAtxFile(JSON.stringify(signedAtx(issuerKey, { agentId: 'aim_orders_reader_2', agentDid: renewedDid })));
      const res = await proxied('GET', '/g/orders-db/orders');

      expect(res.status).toBe(200);
      expect(apiCalls).toHaveLength(1);
      const granted = readAudit(auditFile()).filter((e) => e.eventType === 'grant');
      expect(granted.map((e) => e.agentId)).toEqual([renewedDid]);
    });
  });

  describe('e: secrets', () => {
    it('keeps the broker token from the API, and the scoped token from every answer, audit line and output', async () => {
      const out: string[] = [];
      const collect = (...a: unknown[]) => { out.push(a.map(String).join(' ')); };
      const spies = [
        vi.spyOn(console, 'log').mockImplementation(collect),
        vi.spyOn(console, 'info').mockImplementation(collect),
        vi.spyOn(console, 'warn').mockImplementation(collect),
        vi.spyOn(console, 'error').mockImplementation(collect),
        vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
          out.push(String(chunk));
          return true;
        }),
        vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
          out.push(String(chunk));
          return true;
        }),
      ];
      const answers: Answer[] = [];
      let caller = '';
      try {
        await startProxy();
        caller = brokerToken();
        const json = { headers: { 'Content-Type': 'application/json' }, body: '{"customer":"c-1"}' };
        // Allowed, passed through, text, denied after the exchange, denied before it, refused.
        answers.push(await proxied('GET', '/g/orders-db/orders?customer=c-1'));
        answers.push(await proxied('POST', '/g/orders-db/orders', json));
        answers.push(await proxied('GET', '/g/orders-db/missing'));
        answers.push(await proxied('GET', '/g/orders-db/plain'));
        answers.push(await proxied('GET', '/g/orders-db//elsewhere.example/x'));
        answers.push(await proxied('GET', '/g/billing-db/invoices'));
        answers.push(await proxied('GET', '/g/orders-db/orders?a=1&a=2'));
      } finally {
        for (const spy of spies) spy.mockRestore();
      }

      expect(answers.map((a) => a.status)).toEqual([200, 200, 404, 200, 403, 403, 400]);

      // The scoped token was issued and did reach the API, so the checks below are not vacuous.
      expect(tokenRequests).toBeGreaterThanOrEqual(4);
      expect(apiCalls).toHaveLength(4);
      expect(apiCalls.every(receivedScoped), 'an API call went without the scoped credential').toBe(true);

      const received = JSON.stringify(apiCalls);
      expect(caller.length).toBe(64);
      expect(received.includes(caller), 'the broker token reached the API').toBe(false);

      const answered = answers.map((a) => a.text + JSON.stringify(a.headers)).join('\n');
      expect(answered.includes(scopedToken), 'the scoped token reached the agent').toBe(false);
      const auditText = fs.readFileSync(auditFile(), 'utf-8');
      expect(auditText.includes(scopedToken), 'the scoped token reached the audit log').toBe(false);
      expect(auditText.includes(caller), 'the broker token reached the audit log').toBe(false);
      const printed = out.join('\n');
      expect(printed.includes(scopedToken), 'the scoped token reached stdout or stderr').toBe(false);
      expect(printed.includes(caller), 'the broker token reached stdout or stderr').toBe(false);
    });
  });

  describe('f: headers the agent sends', () => {
    it('forwards no Authorization, Cookie or X-Api-Key from the agent, and no other header of its own', async () => {
      await startProxy();
      const cookie = `session=${crypto.randomBytes(16).toString('hex')}`;
      const apiKey = crypto.randomBytes(16).toString('hex');
      const marker = `marker-${crypto.randomBytes(8).toString('hex')}`;
      const caller = brokerToken();

      const res = await proxied('POST', '/g/orders-db/orders', {
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          'X-Api-Key': apiKey,
          'X-Request-Marker': marker,
          'User-Agent': marker,
        },
        body: '{"customer":"c-1"}',
      });

      expect(res.status).toBe(200);
      expect(apiCalls).toHaveLength(1);
      const headers = apiCalls[0].headers;
      // The one Authorization the API saw is the scoped credential, not the agent's.
      expect(receivedScoped(apiCalls[0]), 'the API did not receive the scoped credential').toBe(true);
      expect('cookie' in headers).toBe(false);
      expect('x-api-key' in headers).toBe(false);
      expect('x-request-marker' in headers).toBe(false);
      const received = JSON.stringify(apiCalls);
      expect(received.includes(caller), 'the broker token reached the API').toBe(false);
      expect(received.includes(cookie), 'the agent\'s Cookie reached the API').toBe(false);
      expect(received.includes(apiKey), 'the agent\'s X-Api-Key reached the API').toBe(false);
      expect(received.includes(marker), 'a header of the agent reached the API').toBe(false);
      // What the worker builds, and nothing else.
      expect(Object.keys(headers).sort()).toEqual([
        'accept', 'authorization', 'connection', 'content-length', 'content-type', 'host',
      ]);
    });
  });

  describe('g: a grant that lists the fields an agent may read', () => {
    /** A value made for this test, so finding it anywhere is finding this answer. */
    const fresh = () => `v-${crypto.randomBytes(12).toString('hex')}`;

    interface Listed {
      text: string;
      answer: { items: Array<Record<string, any>>; next: unknown };
      /** Every value of the answer that the field list does not name, as text. */
      unlisted: string[];
    }

    /** The API's answer at /orders-list: two orders with one customer, and values no path names. */
    function serveOrders(): Listed {
      const [name, email, note, trace] = [fresh(), `${fresh()}@example.test`, fresh(), fresh()];
      const total = 100_000 + crypto.randomInt(900_000) + 0.25;
      const answer = {
        items: [
          { id: 101, status: 'open', customer: { name, email }, total, note, vip: true },
          { id: 102, status: 'paid', customer: { name, email }, total: total + 1, note: null, vip: false },
        ],
        next: null,
      };
      // Not the compact form JSON.stringify writes, so an answer passed on untouched would differ
      // from one the broker parsed and wrote again.
      const text = JSON.stringify(answer, null, 2);
      apiAnswers.set('/orders-list', {
        status: 200,
        // The API also says an unlisted value in a header of its own.
        headers: { 'Content-Type': 'application/json', 'X-Customer': name, 'X-Trace': trace },
        body: text,
      });
      return { text, answer, unlisted: [name, email, note, trace, String(total), String(total + 1)] };
    }

    const FIELDS = ['items[].id', 'items[].status'];

    function grantRecords(): Array<Record<string, unknown>> {
      return readAudit(auditFile()).filter((e) => e.eventType === 'grant');
    }

    it('returns the answer\'s structure with real values only at the listed paths', async () => {
      listedFields = FIELDS;
      const { answer } = serveOrders();
      await startProxy();

      const res = await proxied('GET', '/g/orders-listed/orders-list?customer=c-1');

      expect(res.status).toBe(200);
      expect(res.headers['content-type']).toBe('application/json');
      const items = res.json.items as Array<Record<string, any>>;
      expect(items.map((i) => [i.id, i.status])).toEqual([[101, 'open'], [102, 'paid']]);
      // The same members, in the same order, at every level.
      expect(Object.keys(res.json)).toEqual(Object.keys(answer));
      expect(items.map((i) => Object.keys(i))).toEqual(answer.items.map((i) => Object.keys(i)));
      expect(Object.keys(items[0].customer)).toEqual(['name', 'email']);
      // Every other value is a stand-in that names its type.
      expect(items[0].customer.name).toMatch(/^stand-in:string:[0-9a-f]{32}$/);
      expect(items[0].total).toMatch(/^stand-in:number:[0-9a-f]{32}$/);
      expect(items[0].vip).toMatch(/^stand-in:boolean:[0-9a-f]{32}$/);
      expect(items[1].note).toMatch(/^stand-in:null:[0-9a-f]{32}$/);
      expect(res.json.next).toMatch(/^stand-in:null:[0-9a-f]{32}$/);
      // The same value has the same stand-in within the answer; different values differ.
      expect(items[0].customer.name === items[1].customer.name, 'one customer, two stand-ins').toBe(true);
      expect(items[0].customer.email === items[1].customer.email, 'one address, two stand-ins').toBe(true);
      expect(items[0].total === items[1].total, 'two totals, one stand-in').toBe(false);
      expect(items[1].note === res.json.next, 'two nulls, two stand-ins').toBe(true);

      // The API was called as under any grant, with the scoped credential.
      expect(apiCalls.map((c) => `${c.method} ${c.url}`)).toEqual(['GET /orders-list?customer=c-1']);
      expect(receivedScoped(apiCalls[0]), 'the API did not receive the scoped credential').toBe(true);
    });

    it('gives the same value a different stand-in in the next answer', async () => {
      listedFields = FIELDS;
      serveOrders();
      await startProxy();

      const first = await proxied('GET', '/g/orders-listed/orders-list');
      const second = await proxied('GET', '/g/orders-listed/orders-list');

      const standIns = (res: Answer): string[] => res.text.match(/stand-in:[a-z]+:[0-9a-f]{32}/g) ?? [];
      expect(standIns(first)).toHaveLength(11);
      expect(standIns(second)).toHaveLength(11);
      expect(standIns(first).filter((token) => standIns(second).includes(token))).toEqual([]);
    });

    it('sends an unlisted value nowhere in the body or the headers the agent receives', async () => {
      listedFields = FIELDS;
      const { unlisted } = serveOrders();
      await startProxy();

      const viaProxy = await proxied('GET', '/g/orders-listed/orders-list');
      // The same grant asked for through /grant is read under the same list.
      const viaGrant = await request(
        { socketPath: socketPath() }, 'POST', '/grant',
        { Authorization: `Bearer ${brokerToken()}`, 'Content-Type': 'application/json' },
        JSON.stringify({
          agentId: AGENT_ID,
          atx: signedAtx(issuerKey),
          grant: 'grant://orders-listed',
          operation: { method: 'GET', path: '/orders-list' },
        }),
      );

      expect(viaProxy.status).toBe(200);
      expect(viaGrant.status).toBe(200);
      expect(viaGrant.json.result.body.items.map((i: any) => i.id)).toEqual([101, 102]);
      for (const res of [viaProxy, viaGrant]) {
        const received = res.text + JSON.stringify(res.headers);
        for (const value of unlisted) {
          expect(received.includes(value), 'an unlisted value reached the agent').toBe(false);
        }
        expect(res.headers['x-customer']).toBeUndefined();
      }
    });

    it('records how many values were replaced, and no replaced value or stand-in', async () => {
      listedFields = FIELDS;
      const { unlisted } = serveOrders();
      await startProxy();

      const res = await proxied('GET', '/g/orders-listed/orders-list');

      const records = grantRecords();
      expect(records).toHaveLength(1);
      expect(records[0]).toMatchObject({
        credentialName: 'grant://orders-listed',
        policyId: 'grant://orders-listed',
        result: 'allowed',
        reason: 'resolved-exchange',
        // Two names, two addresses, two totals, two notes, two flags, and next.
        replacedValues: 11,
      });
      const log = fs.readFileSync(auditFile(), 'utf-8');
      for (const value of unlisted) {
        expect(log.includes(value), 'a replaced value is in the audit log').toBe(false);
      }
      for (const token of res.text.match(/stand-in:[a-z]+:[0-9a-f]{32}/g) ?? []) {
        expect(log.includes(token), 'a stand-in is in the audit log').toBe(false);
      }
      // The record with the count is signed and chained like every other.
      expect(verifyAuditLog(auditFile(), fs.readFileSync(`${auditFile()}.pub`, 'utf-8'))).toMatchObject({ valid: true });
    });

    it('refuses an answer that is not JSON with a code of its own, and passes none of it on', async () => {
      listedFields = FIELDS;
      const [inText, inString, inHeader] = [fresh(), fresh(), fresh()];
      apiAnswers.set('/report', {
        status: 200,
        headers: { 'Content-Type': 'text/csv', 'X-Report': inHeader },
        body: `id,customer\n101,${inText}\n`,
      });
      // A bare JSON string is JSON, and the worker hands it on as it hands on text.
      apiAnswers.set('/string', {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(inString),
      });
      // JSON cut short, as a dropped connection leaves it.
      apiAnswers.set('/cut', {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
        body: `{"items":[{"id":101,"customer":"${inText}"`,
      });
      await startProxy();

      for (const urlPath of ['/report', '/string', '/cut']) {
        const res = await proxied('GET', `/g/orders-listed${urlPath}`);
        expect(res.status, urlPath).toBe(403);
        expect(res.json, urlPath).toEqual({ error: 'denied' });
        const received = res.text + JSON.stringify(res.headers);
        for (const value of [inText, inString, inHeader]) {
          expect(received.includes(value), `${urlPath}: part of the refused answer reached the agent`).toBe(false);
        }
      }

      // The call reached the API each time: the refusal is of the answer, and the record says so.
      expect(apiCalls.map((c) => c.url)).toEqual(['/report', '/string', '/cut']);
      const records = grantRecords();
      expect(records.map((r) => [r.result, r.reason, r.policyId])).toEqual([
        ['denied', 'answer-unreadable', 'grant://orders-listed'],
        ['denied', 'answer-unreadable', 'grant://orders-listed'],
        ['denied', 'answer-unreadable', 'grant://orders-listed'],
      ]);
      expect(records.some((r) => 'replacedValues' in r)).toBe(false);
      const log = fs.readFileSync(auditFile(), 'utf-8');
      for (const value of [inText, inString, inHeader]) {
        expect(log.includes(value), 'part of the refused answer is in the audit log').toBe(false);
      }
    });

    it('refuses a JSON answer past the size bound, and reads the same answer under a grant with no list', async () => {
      listedFields = FIELDS;
      const marker = fresh();
      const big = JSON.stringify({ items: [{ id: 101, status: 'open', note: marker }], pad: 'x'.repeat(MAX_FIELD_LIST_ANSWER_BYTES) });
      apiAnswers.set('/big', { status: 200, headers: { 'Content-Type': 'application/json' }, body: big });
      await startProxy();

      const listed = await proxied('GET', '/g/orders-listed/big');
      expect(listed.status).toBe(403);
      expect(listed.json).toEqual({ error: 'denied' });
      expect(listed.text.includes(marker), 'part of the refused answer reached the agent').toBe(false);
      expect(grantRecords().map((r) => r.reason)).toEqual(['answer-unreadable']);

      const plain = await proxied('GET', '/g/orders-db/big');
      expect(plain.status).toBe(200);
      expect(plain.text === big, 'a grant with no list did not return the answer whole').toBe(true);
    });

    it('reads the API\'s error answer under the list too, and passes a status with no body', async () => {
      listedFields = ['error'];
      const detail = fresh();
      apiAnswers.set('/gone', {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ error: 'no such order', detail }),
      });
      await startProxy();

      const gone = await proxied('GET', '/g/orders-listed/gone');
      expect(gone.status).toBe(404);
      expect(gone.json.error).toBe('no such order');
      expect(STAND_IN.test(gone.json.detail)).toBe(true);
      expect(gone.text.includes(detail), 'an unlisted value reached the agent').toBe(false);

      const empty = await proxied('DELETE', '/g/orders-listed/empty');
      expect(empty.status).toBe(204);
      expect(empty.text).toBe('');
      expect(grantRecords().map((r) => [r.reason, r.replacedValues])).toEqual([
        ['resolved-exchange', 1],
        ['resolved-exchange', 0],
      ]);
    });

    it('a grant with no list answers byte for byte as before, on a broker that also holds one with a list', async () => {
      // The broker of sections a to f: no binding lists fields.
      const { text } = serveOrders();
      const compact = JSON.stringify(JSON.parse(text));
      await startProxy();
      const before = {
        json: await proxied('GET', '/g/orders-db/orders-list'),
        plain: await proxied('GET', '/g/orders-db/plain'),
        missing: await proxied('GET', '/g/orders-db/missing'),
        empty: await proxied('DELETE', '/g/orders-db/empty'),
      };
      await server!.stop();
      server = undefined;

      // The same grant, beside one that lists fields.
      listedFields = FIELDS;
      await startProxy({ pidFile: path.join(dir, 'broker-2.pid') });
      const after = {
        json: await proxied('GET', '/g/orders-db/orders-list'),
        plain: await proxied('GET', '/g/orders-db/plain'),
        missing: await proxied('GET', '/g/orders-db/missing'),
        empty: await proxied('DELETE', '/g/orders-db/empty'),
      };

      // What the route answered before a grant could list fields: the API's JSON written compactly.
      expect(before.json.text === compact, 'the answer is not the API\'s own').toBe(true);
      expect(before.plain.text).toBe('plain text answer');
      const dateless = (headers: http.IncomingHttpHeaders) => ({ ...headers, date: undefined });
      for (const name of ['json', 'plain', 'missing', 'empty'] as const) {
        expect(after[name].status, name).toBe(before[name].status);
        expect(after[name].text === before[name].text, `${name}: the body changed`).toBe(true);
        expect(dateless(after[name].headers), name).toEqual(dateless(before[name].headers));
      }
      expect(after.json.text.includes('stand-in:'), 'a grant with no list was given stand-ins').toBe(false);
      // Its record carries no count: nothing was read under a list.
      const records = grantRecords();
      expect(records).toHaveLength(8);
      expect(records.some((r) => 'replacedValues' in r)).toBe(false);
      expect(Object.keys(records[4])).toEqual(Object.keys(records[0]));
    });
  });

  describe('h: a grant that names the labels an agent may read', () => {
    /** A value made for this test, so finding it anywhere is finding this answer. */
    const fresh = () => `v-${crypto.randomBytes(12).toString('hex')}`;
    /** A value shaped like a person's contact. */
    const contact = () => `${fresh()}.${fresh()}@mail.example`;

    /** The map: it labels most fields of the orders answer, and nothing under `shipping`. */
    const PATTERNS = [
      { path: 'items[].id', label: 'public' },
      { path: 'items[].status', label: 'public' },
      { path: 'items[].tags[]', label: 'public' },
      { path: 'items[].customer.*', label: 'contact' },
      { path: 'items[].customer.phones[]', label: 'contact' },
      { path: 'items[].note', label: 'free-text' },
      { path: 'items[].total', label: 'amount' },
      { path: 'page.count', label: 'public' },
      { path: 'page.next', label: 'public' },
    ];
    const LABELS = ['public', 'amount'];

    interface Served {
      answer: Record<string, any>;
      /** The value of the field the API added, which no pattern labels. */
      planted: string;
      /** Every value of the fixture the grant does not serve, the planted one among them. */
      withheld: string[];
      /** Every value of the fixture made for this test, served or not. */
      all: string[];
    }

    /** The API's answer at /orders-list: nested objects and lists, and one field the map does not know. */
    function serveOrders(): Served {
      const [name, email, phoneA, phoneB, note, trace] = [fresh(), contact(), fresh(), fresh(), fresh(), fresh()];
      const [tagA, tagB] = [fresh(), fresh()];
      const planted = contact();
      const total = 100_000 + crypto.randomInt(900_000) + 0.25;
      const answer = {
        items: [
          {
            id: 101,
            status: 'open',
            tags: [tagA, tagB],
            customer: { name, email, phones: [phoneA, phoneB] },
            note,
            total,
            shipping: { contactEmail: planted },
          },
          { id: 102, status: 'paid', tags: [], customer: { name, email, phones: [phoneA] }, note: null, total: total + 1 },
        ],
        page: { count: 2, next: null },
      };
      apiAnswers.set('/orders-list', {
        status: 200,
        // The API also says a withheld value in a header of its own.
        headers: { 'Content-Type': 'application/json', 'X-Customer': name, 'X-Trace': trace },
        body: JSON.stringify(answer, null, 2),
      });
      const withheld = [name, email, phoneA, phoneB, note, trace, planted];
      return { answer, planted, withheld, all: [...withheld, tagA, tagB, String(total), String(total + 1)] };
    }

    function grantRecords(): Array<Record<string, unknown>> {
      return readAudit(auditFile()).filter((e) => e.eventType === 'grant');
    }

    /** The counts of one read of the fixture under LABELS. */
    const COUNTS = {
      amount: { served: 2, withheld: 0 },
      // Two names, two addresses and three telephone numbers.
      contact: { served: 0, withheld: 7 },
      'free-text': { served: 0, withheld: 2 },
      // Two ids, two statuses, two tags, and the two members of page.
      public: { served: 8, withheld: 0 },
    };

    it('serves the values whose label the grant names, and keeps the answer\'s shape around the rest', async () => {
      labelled = { labels: LABELS, patterns: PATTERNS };
      const { answer } = serveOrders();
      await startProxy();

      const res = await proxied('GET', '/g/orders-labelled/orders-list?customer=c-1');

      expect(res.status).toBe(200);
      expect(res.headers['content-type']).toBe('application/json');
      const items = res.json.items as Array<Record<string, any>>;
      expect(items.map((i) => [i.id, i.status])).toEqual([[101, 'open'], [102, 'paid']]);
      expect(items[0].tags).toEqual(answer.items[0].tags);
      expect(items[0].total === answer.items[0].total, 'an amount was not served').toBe(true);
      expect(res.json.page).toEqual({ count: 2, next: null });
      // The same members in the same order at every level, and each list its length.
      expect(Object.keys(res.json)).toEqual(Object.keys(answer));
      expect(items.map((i) => Object.keys(i))).toEqual(answer.items.map((i: object) => Object.keys(i)));
      expect(items[0].customer).toEqual({
        name: 'stand-in:contact',
        email: 'stand-in:contact',
        phones: ['stand-in:contact', 'stand-in:contact'],
      });
      expect(items[1].customer.phones).toEqual(['stand-in:contact']);
      expect(items[0].note).toBe('stand-in:free-text');
      expect(items[1].note).toBe('stand-in:free-text');

      expect(apiCalls.map((c) => `${c.method} ${c.url}`)).toEqual(['GET /orders-list?customer=c-1']);
      expect(receivedScoped(apiCalls[0]), 'the API did not receive the scoped credential').toBe(true);
    });

    it('withholds the field no pattern labels: a stand-in in the answer, counted as unlabelled, its value in no answer, record or log', async () => {
      labelled = { labels: LABELS, patterns: PATTERNS };
      const { planted, withheld } = serveOrders();
      // Everything the broker writes to stdout, stderr and the console from its start to its stop.
      const spies = armChannelSpies();
      let written: string;
      let viaProxy: Answer;
      let viaGrant: Answer;
      try {
        await startProxy();
        viaProxy = await proxied('GET', '/g/orders-labelled/orders-list');
        // The same grant asked for through /grant is read under the same labels.
        viaGrant = await request(
          { socketPath: socketPath() }, 'POST', '/grant',
          { Authorization: `Bearer ${brokerToken()}`, 'Content-Type': 'application/json' },
          JSON.stringify({
            agentId: AGENT_ID,
            atx: signedAtx(issuerKey),
            grant: 'grant://orders-labelled',
            operation: { method: 'GET', path: '/orders-list' },
          }),
        );
        await server!.stop();
        server = undefined;
        written = spies.text();
      } finally {
        spies.restore();
      }

      // The answer: the planted field is there, as the stand-in of a value with no label.
      expect(viaProxy.status).toBe(200);
      expect(viaGrant.status).toBe(200);
      expect(viaProxy.json.items[0].shipping).toEqual({ contactEmail: UNLABELLED_STAND_IN });
      expect(viaGrant.json.result.body.items[0].shipping).toEqual({ contactEmail: UNLABELLED_STAND_IN });

      // The record: one per read, and each counts the planted field as unlabelled.
      const records = grantRecords();
      expect(records).toHaveLength(2);
      expect(records.map((r) => r.unlabelled)).toEqual([1, 1]);

      // The value is in none of the three, and neither is any other withheld value.
      const log = fs.readFileSync(auditFile(), 'utf-8');
      const answers = [viaProxy, viaGrant].map((res) => res.text + JSON.stringify(res.headers)).join('\n');
      expect(answers.includes(planted), 'the planted value reached the agent').toBe(false);
      expect(JSON.stringify(records).includes(planted), 'the planted value is in the record').toBe(false);
      expect(log.includes(planted), 'the planted value is in the audit log').toBe(false);
      expect(written.includes(planted), 'the planted value was written to stdout, stderr or the console').toBe(false);
      for (const value of withheld) {
        expect(answers.includes(value), 'a withheld value reached the agent').toBe(false);
        expect(log.includes(value), 'a withheld value is in the audit log').toBe(false);
        expect(written.includes(value), 'a withheld value was written to stdout, stderr or the console').toBe(false);
      }
    });

    it('writes one record of the read: the grant, the upstream, the counts per label and the count unlabelled, and no value', async () => {
      labelled = { labels: LABELS, patterns: PATTERNS };
      const { all } = serveOrders();
      await startProxy();

      const res = await proxied('GET', '/g/orders-labelled/orders-list');
      expect(res.status).toBe(200);

      const records = grantRecords();
      expect(records).toHaveLength(1);
      expect(records[0]).toMatchObject({
        eventType: 'grant',
        credentialName: 'grant://orders-labelled',
        policyId: 'grant://orders-labelled',
        result: 'allowed',
        reason: 'resolved-exchange',
        upstream: 'orders-api',
        labelCounts: COUNTS,
        unlabelled: 1,
      });
      expect(Object.keys(records[0].labelCounts as object)).toEqual(['amount', 'contact', 'free-text', 'public']);
      // The count of a field list is not written under labels.
      expect('replacedValues' in records[0]).toBe(false);

      // A search of the record, and of the whole log, for every value of the fixture.
      const record = JSON.stringify(records[0]);
      const log = fs.readFileSync(auditFile(), 'utf-8');
      for (const value of all) {
        expect(record.includes(value), 'a value of the answer is in the record').toBe(false);
        expect(log.includes(value), 'a value of the answer is in the audit log').toBe(false);
      }
      // No member name or path of the answer either: the record names labels and nothing else of it.
      for (const name of ['customer', 'phones', 'contactEmail', 'shipping', 'items']) {
        expect(record.includes(name), `the member name ${name} is in the record`).toBe(false);
      }
      expect(record.includes('stand-in:'), 'a stand-in is in the record').toBe(false);
      // The record with the counts is signed and chained like every other.
      expect(verifyAuditLog(auditFile(), fs.readFileSync(`${auditFile()}.pub`, 'utf-8'))).toMatchObject({ valid: true });
    });

    it('under a grant that asks for a keyed token, tells equal values equal within one answer and not across two', async () => {
      labelled = { labels: LABELS, patterns: PATTERNS, standIn: 'token' };
      const { withheld } = serveOrders();
      await startProxy();

      const first = await proxied('GET', '/g/orders-labelled/orders-list');
      const second = await proxied('GET', '/g/orders-labelled/orders-list');

      const items = first.json.items as Array<Record<string, any>>;
      expect(items[0].customer.name).toMatch(/^stand-in:contact:[0-9a-f]{32}$/);
      expect(items[0].customer.name === items[1].customer.name, 'one customer, two tokens').toBe(true);
      expect(items[0].customer.name === items[0].customer.email, 'two values, one token').toBe(false);
      expect(items[0].note).toMatch(/^stand-in:free-text:[0-9a-f]{32}$/);
      // A value with no label gets no token, whatever the grant asks.
      expect(items[0].shipping.contactEmail).toBe(UNLABELLED_STAND_IN);

      const tokens = (res: Answer): string[] => res.text.match(/stand-in:[a-z-]+:[0-9a-f]{32}/g) ?? [];
      expect(tokens(first)).toHaveLength(9);
      expect(tokens(first).filter((token) => tokens(second).includes(token))).toEqual([]);

      const log = fs.readFileSync(auditFile(), 'utf-8');
      for (const token of tokens(first)) {
        expect(log.includes(token), 'a token is in the audit log').toBe(false);
      }
      for (const value of withheld) {
        expect((first.text + second.text).includes(value), 'a withheld value reached the agent').toBe(false);
      }
      expect(grantRecords().map((r) => [r.labelCounts, r.unlabelled])).toEqual([[COUNTS, 1], [COUNTS, 1]]);
    });

    it('refuses an answer that is not JSON, and records no count for it', async () => {
      labelled = { labels: LABELS, patterns: PATTERNS };
      const inText = fresh();
      apiAnswers.set('/report', { status: 200, headers: { 'Content-Type': 'text/csv' }, body: `id,customer\n101,${inText}\n` });
      await startProxy();

      const res = await proxied('GET', '/g/orders-labelled/report');
      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(res.text.includes(inText), 'part of the refused answer reached the agent').toBe(false);

      const records = grantRecords();
      expect(records.map((r) => [r.result, r.reason, r.policyId])).toEqual([
        ['denied', 'answer-unreadable', 'grant://orders-labelled'],
      ]);
      expect('labelCounts' in records[0] || 'unlabelled' in records[0] || 'upstream' in records[0]).toBe(false);
      expect(fs.readFileSync(auditFile(), 'utf-8').includes(inText), 'part of the refused answer is in the audit log').toBe(false);
    });

    it('does not start with a grant that names labels and lists fields together, and says why', async () => {
      labelled = { labels: LABELS, patterns: PATTERNS, fields: ['items[].id'] };
      await expect(startProxy()).rejects.toThrow(
        'Grant binding "grant://orders-labelled": carries both fields and labels.',
      );
      server = undefined;
    });

    it('does not start with a label map it cannot apply', async () => {
      labelled = { labels: LABELS, patterns: [...PATTERNS, { path: 'items[*].sku', label: 'public' }] };
      await expect(startProxy()).rejects.toThrow(/patterns\[9\]: path is "items\[\*\]\.sku", which is not a path this build reads/);
      server = undefined;
    });

    it('a grant with a field list, and one with neither, answer as before on a broker that also holds one with labels', async () => {
      listedFields = ['items[].id', 'items[].status'];
      labelled = { labels: LABELS, patterns: PATTERNS };
      const { answer } = serveOrders();
      await startProxy();

      const plain = await proxied('GET', '/g/orders-db/orders-list');
      const listed = await proxied('GET', '/g/orders-listed/orders-list');

      expect(plain.text === JSON.stringify(answer), 'a grant with neither did not return the answer whole').toBe(true);
      const items = listed.json.items as Array<Record<string, any>>;
      expect(items.map((i) => [i.id, i.status])).toEqual([[101, 'open'], [102, 'paid']]);
      expect(STAND_IN.test(items[0].customer.name)).toBe(true);
      expect(STAND_IN.test(items[0].shipping.contactEmail)).toBe(true);

      const records = grantRecords();
      // Two tags, the customer's seven values, two notes, two totals, the planted field, and page's two.
      expect(records.map((r) => r.replacedValues)).toEqual([undefined, 16]);
      expect(records.some((r) => 'labelCounts' in r || 'unlabelled' in r || 'upstream' in r)).toBe(false);
    });
  });
});

describe('parseProxyTarget', () => {
  it('reads the grant as written, the path after it, and the decoded query', () => {
    expect(parseProxyTarget('/g/orders-db/orders/1?customer=c%2D1&note=a+b')).toEqual({
      grant: 'grant://orders-db',
      path: '/orders/1',
      query: { customer: 'c-1', note: 'a b' },
    });
    expect(parseProxyTarget('/g/orders-db')).toEqual({ grant: 'grant://orders-db', path: '/' });
    expect(parseProxyTarget('/g/orders-db/?')).toEqual({ grant: 'grant://orders-db', path: '/' });
  });

  it('decodes nothing in the grant or the path, so neither can be rewritten on the way', () => {
    expect(parseProxyTarget('/g/orders%2Ddb/a%2Fb/%2E%2E/c')).toEqual({
      grant: 'grant://orders%2Ddb',
      path: '/a%2Fb/%2E%2E/c',
    });
    expect(parseProxyTarget('/g/orders-db//elsewhere.example/x')).toEqual({
      grant: 'grant://orders-db',
      path: '//elsewhere.example/x',
    });
  });

  it('refuses a repeated query key, and keeps a key named __proto__ as a key', () => {
    expect(parseProxyTarget('/g/orders-db/orders?a=1&b=2&a=3')).toEqual({
      error: 'Repeated query parameter "a" (an operation carries one value per parameter)',
    });
    const target = parseProxyTarget('/g/orders-db/orders?__proto__=x');
    expect('error' in target).toBe(false);
    expect(Object.keys((target as { query: Record<string, string> }).query)).toEqual(['__proto__']);
  });
});
