/**
 * Decision events on the broker an operator starts: a grant and a proxied call, refused and
 * allowed, each written once to the file `decisionEventsFile` names.
 *
 * Every broker here is started by `startDaemon` from files on disk, as in proxy.test.ts. The
 * token endpoint and the API are local HTTP servers.
 *
 * One marker is made when each test runs and planted wherever a credential, a header or a body
 * travels: in the scoped token the token endpoint issues, in headers and bodies of the agent's
 * request and of the API's answer, and in the agent's credential. Each test ends by searching
 * the events file for it. A check on the marker compares to a boolean, so a failure prints the
 * message and never the value.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';

import { DECISION_EVENTS_ENV, startDaemon, type DaemonOptions } from './daemon';
import type { BrokerServer } from './server';
import { DECISION_EVENT_NAMES, DECISION_EVENT_TABLE } from './decision-event-table';
import type { DecisionEvent } from './decision-events';
import type { Atx } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import { startListening } from './start-listening.test-support';

// @opena2a/atx-verify is ESM-only and this file compiles as CommonJS, so its values load
// through require(esm), as in proxy.test.ts.
const { canonicalPayloadV11 } = require('@opena2a/atx-verify') as typeof import(
  '@opena2a/atx-verify',
  { with: { 'resolution-mode': 'import' } }
);

const N = DECISION_EVENT_NAMES;
const TABLE_NAMES = new Set(DECISION_EVENT_TABLE.map((row) => row.upstream).filter((name) => name !== null));

const ISSUER = 'did:opena2a:authority:issuer.test';
const AGENT_ID = 'aim_orders_reader';
const AGENT_DID = 'did:opena2a:agent:acme/orders-reader';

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

async function listen(handler: Handler): Promise<{ server: http.Server; origin: string }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => handler(req, Buffer.concat(chunks).toString('utf-8'), res));
  });
  await startListening(server);
  const { port } = server.address() as { port: number };
  return { server, origin: `http://127.0.0.1:${port}` };
}

function request(
  socketPath: string,
  method: string,
  urlPath: string,
  headers: Record<string, string>,
  body?: string,
): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        path: urlPath,
        method,
        agent: false,
        headers: body === undefined ? headers : { ...headers, 'Content-Length': String(Buffer.byteLength(body)) },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString('utf-8') }));
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

describe('decision events on a broker started by startDaemon', () => {
  let dir: string;
  let issuerKey: IssuerKey;
  /** Planted in the scoped token, in headers, in bodies and in the agent's credential. */
  let marker: string;
  let idp: { server: http.Server; origin: string };
  let api: { server: http.Server; origin: string };
  let apiCalls: Array<{ authorization: string | undefined; body: string }>;
  let server: BrokerServer | undefined;

  const socketPath = () => path.join(dir, 'broker.sock');
  const auditFile = () => path.join(dir, 'audit.log');
  const atxFile = () => path.join(dir, 'agent.atx.json');
  const eventsFile = () => path.join(dir, 'events', 'decisions.jsonl');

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

  /** Two grants on one API: `orders-db`, and `orders-labelled`, read with the label map `orders-api`. */
  function writeGrantFile(): string {
    const file = path.join(dir, 'grants.json');
    const resolve = { mode: 'exchange', providerId: 'orders-idp', scope: 'orders.read', audience: api.origin, ttlSeconds: 300 };
    const match = { trustClass: 'orders:read', minTrustLevel: 3, oasbLevel: '>=L2' };
    fs.writeFileSync(
      path.join(dir, 'orders-api.labels.json'),
      JSON.stringify({ version: 1, patterns: [{ path: 'rows[].id', label: 'public' }, { path: 'rows[].note', label: 'free-text' }] }),
    );
    fs.writeFileSync(file, JSON.stringify({
      version: 1,
      labelMaps: { 'orders-api': 'orders-api.labels.json' },
      trust: { trustedIssuers: [ISSUER], publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: issuerKey.pubHex }] },
      assertion: { issuer: 'https://broker.example.test', keyId: 'broker-key-1', keyFile: path.join(dir, 'assertion.key') },
      providers: { 'orders-idp': { mode: 'exchange', tokenEndpoint: `${idp.origin}/oauth2/v1/token` } },
      bindings: [
        { grant: 'grant://orders-db', match, resolve },
        { grant: 'grant://orders-labelled', match, resolve, labels: ['public'], labelMap: 'orders-api' },
      ],
    }, null, 2));
    return file;
  }

  function writeAtxFile(atx: Atx = signedAtx(issuerKey)): string {
    fs.writeFileSync(atxFile(), JSON.stringify(atx), { mode: 0o600 });
    fs.chmodSync(atxFile(), 0o600);
    return atxFile();
  }

  async function startBroker(extra: Partial<DaemonOptions> = {}, atx?: Atx): Promise<void> {
    server = await startDaemon(daemonOptions({
      grantFile: writeGrantFile(),
      agentAtxFile: writeAtxFile(atx),
      decisionEventsFile: eventsFile(),
      ...extra,
    }));
  }

  function brokerToken(): string {
    return fs.readFileSync(path.join(dir, 'broker.token'), 'utf-8');
  }

  /** A call with the broker token and the marker in a header of the agent's own. */
  function call(method: string, urlPath: string, body?: unknown): Promise<{ status: number; text: string }> {
    return request(
      socketPath(),
      method,
      urlPath,
      {
        Authorization: `Bearer ${brokerToken()}`,
        'X-Planted': marker,
        Cookie: `sid=${marker}`,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      body === undefined ? undefined : JSON.stringify(body),
    );
  }

  function readEvents(): DecisionEvent[] {
    if (!fs.existsSync(eventsFile())) return [];
    return fs
      .readFileSync(eventsFile(), 'utf-8')
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => JSON.parse(line) as DecisionEvent);
  }

  function grantRecords(): Array<Record<string, unknown>> {
    return fs
      .readFileSync(auditFile(), 'utf-8')
      .split('\n')
      .filter((line) => line.trim() !== '')
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((entry) => entry.eventType === 'grant' || entry.eventType === 'proxy');
  }

  /** Exactly one event, every name of it a row of the table; returns its attributes. */
  function theOneEvent(): Record<string, string> {
    const events = readEvents();
    expect(events).toHaveLength(1);
    const [event] = events;
    expect(Object.keys(event)).toEqual(['timestamp', 'name', 'attributes']);
    expect(event.name).toBe(N.event);
    expect(Number.isNaN(Date.parse(event.timestamp))).toBe(false);
    for (const [key, value] of Object.entries(event.attributes)) {
      expect(TABLE_NAMES.has(key), `attribute ${key} is not in the table`).toBe(true);
      expect(typeof value).toBe('string');
    }
    expect(TABLE_NAMES.has(event.attributes[N.decision])).toBe(true);
    return event.attributes;
  }

  /** The sink holds the marker nowhere, and nothing else of a credential, a header or a body. */
  function expectNoMarkerInEvents(): void {
    const text = fs.existsSync(eventsFile()) ? fs.readFileSync(eventsFile(), 'utf-8') : '';
    expect(text.includes(marker), 'the marker is in an event').toBe(false);
    expect(text.includes(brokerToken()), 'the broker token is in an event').toBe(false);
    for (const absent of ['Bearer', 'sid=', AGENT_ID, AGENT_DID, 'orders-reader']) {
      expect(text.includes(absent), absent).toBe(false);
    }
  }

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'decision-events-daemon-'));
    issuerKey = makeIssuerKey();
    marker = crypto.randomBytes(24).toString('hex');
    apiCalls = [];
    server = undefined;

    idp = await listen((_req, _body, res) => {
      // The scoped token is the marker: the credential the API is to receive and nothing else.
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ access_token: marker, token_type: 'Bearer', expires_in: 300 }));
    });
    api = await listen((req, body, res) => {
      apiCalls.push({ authorization: req.headers.authorization, body });
      // The API says the marker too, in a header and in a field of its answer.
      res.writeHead(200, { 'Content-Type': 'application/json', 'X-Downstream-Trace': marker });
      res.end(JSON.stringify({ rows: [{ id: 1, note: marker, secret: marker }] }));
    });
  });

  afterEach(async () => {
    if (server) await server.stop();
    for (const s of [idp.server, api.server]) {
      await new Promise<void>((resolve) => { s.close(() => resolve()); });
    }
    vi.unstubAllEnvs();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('PROXIED CALL ALLOWED: one event, with the grant and the upstream\'s name as configured', async () => {
    await startBroker();

    const res = await call('POST', '/g/orders-labelled/orders', { note: marker });

    expect(res.status).toBe(200);
    // The call ran with the planted credential and body, and the withheld values did not come back.
    expect(apiCalls).toHaveLength(1);
    expect(apiCalls[0].authorization === `Bearer ${marker}`, 'the API did not receive the scoped credential').toBe(true);
    expect(apiCalls[0].body.includes(marker), 'the API did not receive the body').toBe(true);
    expect(res.text.includes(marker), 'a withheld value reached the agent').toBe(false);

    expect(theOneEvent()).toEqual({
      [N.decision]: N.allow,
      [N.reason]: 'resolved-exchange',
      [N.grant]: 'grant://orders-labelled',
      [N.upstream]: 'orders-api',
    });
    expect(grantRecords().map((r) => r.reason)).toEqual(['resolved-exchange']);
    expectNoMarkerInEvents();
  });

  it('PROXIED CALL REFUSED: one event, a refusal with the code of the check that decided', async () => {
    // The agent's credential holds a trust level below the binding's minimum, and the marker.
    await startBroker({}, signedAtx(issuerKey, { trustLevel: 1, contentHash: `sha256:${marker}` }));

    const res = await call('POST', '/g/orders-labelled/orders', { note: marker });

    expect(res.status).toBe(403);
    expect(JSON.parse(res.text)).toEqual({ error: 'denied' });
    expect(apiCalls).toHaveLength(0);

    expect(theOneEvent()).toEqual({
      [N.decision]: N.deny,
      [N.reason]: 'policy-trust-level-below-minimum',
      [N.grant]: 'grant://orders-labelled',
      [N.upstream]: 'orders-api',
    });
    // The record of the same refusal is the one written with the setting off: it holds no upstream.
    const records = grantRecords();
    expect(records.map((r) => r.reason)).toEqual(['policy-trust-level-below-minimum']);
    expect('upstream' in records[0]).toBe(false);
    expectNoMarkerInEvents();
  });

  it('PROXIED CALL REFUSED: a grant the file does not name is one event, and its name is not written', async () => {
    await startBroker();

    const res = await call('GET', `/g/${marker}/orders`);

    expect(res.status).toBe(403);
    expect(theOneEvent()).toEqual({ [N.decision]: N.deny, [N.reason]: 'policy-no-binding' });
    expectNoMarkerInEvents();
  });

  it('PROXIED CALL REFUSED: an agent credential file that cannot be read is one event, with the grant the URL named', async () => {
    await startBroker();
    fs.rmSync(atxFile());

    const res = await call('GET', '/g/orders-db/orders');

    expect(res.status).toBe(503);
    // The record of this refusal holds no grant. The event does: the URL named a configured one.
    expect(theOneEvent()).toEqual({
      [N.decision]: N.deny,
      [N.reason]: 'proxy-agent-credential-unreadable',
      [N.grant]: 'grant://orders-db',
    });
    expect(grantRecords().map((r) => [r.reason, r.credentialName, r.policyId])).toEqual([
      ['proxy-agent-credential-unreadable', '', ''],
    ]);
    expectNoMarkerInEvents();
  });

  it('PROXIED CALL REFUSED: the same refusal under a binding that names a label map carries the upstream too', async () => {
    await startBroker();
    fs.rmSync(atxFile());

    const res = await call('POST', '/g/orders-labelled/orders', { note: marker });

    expect(res.status).toBe(503);
    expect(theOneEvent()).toEqual({
      [N.decision]: N.deny,
      [N.reason]: 'proxy-agent-credential-unreadable',
      [N.grant]: 'grant://orders-labelled',
      [N.upstream]: 'orders-api',
    });
    expectNoMarkerInEvents();
  });

  it('PROXIED CALL REFUSED: an unreadable credential on a grant the file does not name writes no grant', async () => {
    await startBroker();
    fs.rmSync(atxFile());

    const res = await call('GET', `/g/${marker}/orders`);

    expect(res.status).toBe(503);
    expect(theOneEvent()).toEqual({ [N.decision]: N.deny, [N.reason]: 'proxy-agent-credential-unreadable' });
    expectNoMarkerInEvents();
  });

  it.each([
    ['expired', 'atx-expired', () => signedAtx(issuerKey, { issuedAt: isoSeconds(-7_200_000), expiresAt: isoSeconds(-3_600_000), contentHash: `sha256:${marker}` })],
    ['signed by a key the grant file does not name', 'atx-signature-invalid', () => signedAtx(makeIssuerKey(), { contentHash: `sha256:${marker}` })],
  ] as const)('PROXIED CALL REFUSED: a credential that is %s is refused before the policy is read, and the event still names the grant and its upstream', async (_what, code, atx) => {
    await startBroker({}, atx());

    const res = await call('POST', '/g/orders-labelled/orders', { note: marker });

    expect(res.status).toBe(403);
    expect(apiCalls).toHaveLength(0);
    expect(theOneEvent()).toEqual({
      [N.decision]: N.deny,
      [N.reason]: code,
      [N.grant]: 'grant://orders-labelled',
      [N.upstream]: 'orders-api',
    });
    expectNoMarkerInEvents();
  });

  it('GRANT REFUSED: a credential refused before the policy is read names the grant and its upstream', async () => {
    await startBroker();

    const res = await call('POST', '/grant', {
      agentId: AGENT_ID,
      atx: signedAtx(makeIssuerKey(), { contentHash: `sha256:${marker}` }),
      grant: 'grant://orders-labelled',
      operation: { method: 'GET', path: '/orders', query: { customer: marker } },
    });

    expect(res.status).toBe(403);
    const attributes = theOneEvent();
    expect(String(attributes[N.reason]).startsWith('atx-')).toBe(true);
    expect(attributes[N.grant]).toBe('grant://orders-labelled');
    expect(attributes[N.upstream]).toBe('orders-api');
    expectNoMarkerInEvents();
  });

  it('NO BROKER TOKEN: a proxied call names its grant in the URL, and the event carries it; a POST /grant does not', async () => {
    await startBroker();
    const wrong = { Authorization: `Bearer ${marker}`, 'X-Planted': marker };

    expect((await request(socketPath(), 'GET', '/g/orders-labelled/orders', wrong)).status).toBe(401);
    expect((await request(socketPath(), 'GET', `/g/${marker}/orders`, wrong)).status).toBe(401);
    // The grant of a POST /grant is in its body, and the body of a call with no token is not read.
    const body = JSON.stringify({ agentId: AGENT_ID, atx: signedAtx(issuerKey), grant: 'grant://orders-labelled', operation: { method: 'GET', path: '/orders' } });
    expect((await request(socketPath(), 'POST', '/grant', { ...wrong, 'Content-Type': 'application/json' }, body)).status).toBe(401);

    const refused = { [N.decision]: N.deny, [N.reason]: 'auth-refused-socket' };
    expect(readEvents().map((e) => e.attributes)).toEqual([
      { ...refused, [N.grant]: 'grant://orders-labelled', [N.upstream]: 'orders-api' },
      refused,
      refused,
    ]);
    expectNoMarkerInEvents();
  });

  it('a proxied call refused as malformed writes no record, and so no event', async () => {
    await startBroker();

    expect((await call('TRACE', '/g/orders-db/orders')).status).toBe(405);
    expect((await call('GET', '/g/orders-db/orders?a=1&a=2')).status).toBe(400);
    const text = await request(
      socketPath(), 'POST', '/g/orders-db/orders',
      { Authorization: `Bearer ${brokerToken()}`, 'Content-Type': 'text/plain' }, marker,
    );
    expect(text.status).toBe(415);

    expect(grantRecords().filter((r) => r.result === 'denied')).toEqual([]);
    expect(readEvents().filter((e) => e.attributes[N.decision] === N.deny)).toEqual([]);
  });

  it('GRANT REFUSED: a credential signed by a key the grant file does not name is one event', async () => {
    await startBroker();
    const stranger = signedAtx(makeIssuerKey(), { contentHash: `sha256:${marker}` });

    const res = await call('POST', '/grant', {
      agentId: AGENT_ID,
      atx: stranger,
      grant: 'grant://orders-db',
      operation: { method: 'GET', path: '/orders', query: { customer: marker } },
    });

    expect(res.status).toBe(403);
    expect(apiCalls).toHaveLength(0);
    const attributes = theOneEvent();
    expect(attributes[N.decision]).toBe(N.deny);
    expect(attributes[N.grant]).toBe('grant://orders-db');
    expect(attributes[N.upstream]).toBeUndefined();
    const [record] = grantRecords();
    expect(record.result).toBe('denied');
    expect(attributes[N.reason]).toBe(record.reason);
    expect(String(record.reason).startsWith('atx-')).toBe(true);
    // The signature the agent presented is a credential too.
    expect(fs.readFileSync(eventsFile(), 'utf-8').includes(stranger.signatures[0].value)).toBe(false);
    expectNoMarkerInEvents();
  });

  it('GRANT ALLOWED: one event, and no upstream name under a binding that names no label map', async () => {
    await startBroker();

    const res = await call('POST', '/grant', {
      agentId: AGENT_ID,
      atx: signedAtx(issuerKey),
      grant: 'grant://orders-db',
      operation: { method: 'GET', path: '/orders' },
    });

    expect(res.status).toBe(200);
    expect(theOneEvent()).toEqual({
      [N.decision]: N.allow,
      [N.reason]: 'resolved-exchange',
      [N.grant]: 'grant://orders-db',
    });
    expectNoMarkerInEvents();
  });

  it('OFF: a broker started without the setting makes the same decisions and writes no events file', async () => {
    await startBroker({ decisionEventsFile: undefined });

    expect((await call('POST', '/g/orders-labelled/orders', { note: marker })).status).toBe(200);
    expect((await call('GET', `/g/${marker}/orders`)).status).toBe(403);

    expect(grantRecords().map((r) => r.reason)).toEqual(['resolved-exchange', 'policy-no-binding']);
    expect(fs.existsSync(eventsFile())).toBe(false);
    expect(fs.existsSync(path.dirname(eventsFile()))).toBe(false);
  });

  it('the environment names the file for a broker started without the option, and an empty value names none', async () => {
    vi.stubEnv(DECISION_EVENTS_ENV, eventsFile());
    await startBroker({ decisionEventsFile: undefined });
    expect((await call('GET', `/g/${marker}/orders`)).status).toBe(403);
    expect(theOneEvent()[N.reason]).toBe('policy-no-binding');
    await server!.stop();
    server = undefined;

    // stop() leaves the PID file to the signal handler, which a test does not run.
    fs.rmSync(path.join(dir, 'broker.pid'));
    fs.rmSync(path.dirname(eventsFile()), { recursive: true });
    vi.stubEnv(DECISION_EVENTS_ENV, '');
    await startBroker({ decisionEventsFile: undefined });
    expect((await call('GET', `/g/${marker}/orders`)).status).toBe(403);
    expect(fs.existsSync(eventsFile())).toBe(false);
  });

  it('a start is refused for a file the broker cannot append to, and leaves no PID file, socket or token', async () => {
    const blocked = path.join(dir, 'a-directory');
    fs.mkdirSync(blocked);

    await expect(startBroker({ decisionEventsFile: blocked })).rejects.toThrow(/cannot be opened for writing/);

    for (const left of ['broker.pid', 'broker.sock', 'broker.token', 'assertion.key']) {
      expect(fs.existsSync(path.join(dir, left)), left).toBe(false);
    }
  });
});
