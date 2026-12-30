/**
 * `POST /grant` on the broker an operator starts.
 *
 * Every broker in this file is started by `startDaemon` from files on disk, the way
 * `broker start` does it. The test hands nothing to `BrokerServer`, so a daemon that builds
 * no grant resolver fails here with the 404 an operator would get. The identity provider, the
 * downstream API and AIM are local HTTP servers, so the token exchange and the downstream call
 * travel over the transports a deployment uses rather than over test doubles.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';

import { startDaemon, type DaemonOptions } from './daemon';
import { aimAgentAnswer, aimAgentAnswerWithout } from './aim-answer.test-support';
import type { BrokerServer } from './server';
import { HttpsTokenExchangeTransport, TokenExchangeRefusedError } from './cpi/http-transport';
import type { Atx } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };

// @opena2a/atx-verify is ESM-only and this file compiles as CommonJS, so its values load
// through require(esm), as in aap-conformance.test.ts.
const { canonicalPayload, canonicalPayloadV11 } = require('@opena2a/atx-verify') as typeof import(
  '@opena2a/atx-verify',
  { with: { 'resolution-mode': 'import' } }
);

const ISSUER = 'did:opena2a:authority:issuer.test';
const AGENT_ID = 'aim_orders_reader';
const BROKER_ISSUER = 'https://broker.example.test';
const BROKER_KEY_ID = 'broker-key-1';
// The value that must reach the downstream API and never the agent.
const SCOPED_TOKEN = 'scoped-token-must-not-leak';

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

/** A signed ATX that is valid on the wall clock, which is the clock a started daemon uses. */
function signedAtx(key: IssuerKey, overrides: Partial<Atx> = {}): Atx {
  const atx: Atx = {
    atcVersion: '1.1',
    agentId: AGENT_ID,
    agentDid: 'did:opena2a:agent:acme/orders-reader',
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
  const payload = atx.atcVersion === '1.1' ? canonicalPayloadV11(atx) : canonicalPayload(atx);
  const sig = crypto.sign(null, payload, key.privateKey);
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

function brokerRequest(
  socketPath: string,
  method: string,
  urlPath: string,
  token: string,
  body?: unknown,
): Promise<{ status: number; text: string; json: any }> {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? '' : JSON.stringify(body);
    const req = http.request(
      {
        socketPath,
        path: urlPath,
        method,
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

/** A loopback port nothing listens on. */
async function closedPort(): Promise<number> {
  const probe = net.createServer();
  await new Promise<void>((resolve) => { probe.listen(0, '127.0.0.1', resolve); });
  const { port } = probe.address() as net.AddressInfo;
  await new Promise<void>((resolve) => { probe.close(() => resolve()); });
  return port;
}

function readAudit(file: string): Array<Record<string, unknown>> {
  return fs
    .readFileSync(file, 'utf-8')
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe('POST /grant on a broker started by startDaemon', () => {
  let dir: string;
  let issuerKey: IssuerKey;
  let idp: { server: http.Server; origin: string };
  let api: { server: http.Server; origin: string };
  let tokenRequests: URLSearchParams[];
  let apiCalls: Array<{ method: string; url: string; authorization: string }>;
  let server: BrokerServer | undefined;
  const extraServers: http.Server[] = [];

  /**
   * Every path the daemon writes, inside this test's own directory. The broker serves grants
   * only, so it reads no policy file, the default under the HOME of the run included.
   */
  function daemonOptions(extra: Partial<DaemonOptions> = {}): DaemonOptions {
    return {
      httpPort: 0,
      socketPath: path.join(dir, 'broker.sock'),
      noResolve: true,
      auditLog: path.join(dir, 'audit.log'),
      pidFile: path.join(dir, 'broker.pid'),
      tokenFile: path.join(dir, 'broker.token'),
      ...extra,
    };
  }

  /** The grant file an operator would write for one grant served through one provider. */
  function grantFileContent(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      version: 1,
      trust: {
        trustedIssuers: [ISSUER],
        publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: issuerKey.pubHex }],
      },
      assertion: {
        issuer: BROKER_ISSUER,
        keyId: BROKER_KEY_ID,
        keyFile: path.join(dir, 'assertion.key'),
      },
      providers: {
        'orders-idp': { mode: 'exchange', tokenEndpoint: `${idp.origin}/oauth2/v1/token` },
      },
      bindings: [
        {
          grant: 'grant://orders-db',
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
    };
  }

  function writeGrantFile(content: unknown = grantFileContent()): string {
    const file = path.join(dir, 'grants.json');
    fs.writeFileSync(file, JSON.stringify(content, null, 2));
    return file;
  }

  function grantRequest(atx: Atx): Record<string, unknown> {
    return {
      agentId: AGENT_ID,
      atx,
      grant: 'grant://orders-db',
      operation: { method: 'GET', path: '/orders', query: { customer: 'c-123' } },
    };
  }

  function brokerToken(): string {
    return fs.readFileSync(path.join(dir, 'broker.token'), 'utf-8');
  }

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'grant-daemon-'));
    issuerKey = makeIssuerKey();
    tokenRequests = [];
    apiCalls = [];
    server = undefined;

    idp = await listen((req, body, res) => {
      if (req.method !== 'POST' || req.url !== '/oauth2/v1/token') {
        sendJson(res, 404, { error: 'not_found' });
        return;
      }
      tokenRequests.push(new URLSearchParams(body));
      sendJson(res, 200, { access_token: SCOPED_TOKEN, token_type: 'Bearer', expires_in: 300 });
    });
    api = await listen((req, _body, res) => {
      apiCalls.push({
        method: req.method ?? '',
        url: req.url ?? '',
        authorization: String(req.headers.authorization ?? ''),
      });
      sendJson(res, 200, { rows: [{ id: 1, customer: 'c-123', total: 42 }] });
    });
  });

  afterEach(async () => {
    if (server) await server.stop();
    for (const s of [idp.server, api.server, ...extraServers.splice(0)]) {
      await new Promise<void>((resolve) => { s.close(() => resolve()); });
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('serves a grant end to end from a grant file, and only the result reaches the agent', async () => {
    const grantFile = writeGrantFile();
    server = await startDaemon(daemonOptions({ grantFile }));
    const socketPath = path.join(dir, 'broker.sock');

    // Same server, same token: /health answers, so a 404 on /grant would be an endpoint that
    // is switched off and not a broker that is down.
    expect((await brokerRequest(socketPath, 'GET', '/health', brokerToken())).status).toBe(200);

    const request = grantRequest(signedAtx(issuerKey));
    const res = await brokerRequest(socketPath, 'POST', '/grant', brokerToken(), request);

    expect(res.status).toBe(200);
    expect(res.json.result.status).toBe(200);
    expect(res.json.result.body.rows).toEqual([{ id: 1, customer: 'c-123', total: 42 }]);

    // The scoped token reached the downstream API, on the operation the agent asked for.
    expect(apiCalls).toEqual([
      { method: 'GET', url: '/orders?customer=c-123', authorization: `Bearer ${SCOPED_TOKEN}` },
    ]);

    // One RFC 8693 exchange, carrying a broker assertion signed by the key whose public half
    // the daemon wrote beside the key file for the operator to register.
    expect(tokenRequests).toHaveLength(1);
    const exchange = tokenRequests[0];
    expect(exchange.get('grant_type')).toBe('urn:ietf:params:oauth:grant-type:token-exchange');
    expect(exchange.get('scope')).toBe('orders.read');
    expect(exchange.get('audience')).toBe(api.origin);
    const assertion = exchange.get('subject_token') ?? '';
    const [headerPart, claimsPart, signaturePart] = assertion.split('.');
    const header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf-8'));
    const claims = JSON.parse(Buffer.from(claimsPart, 'base64url').toString('utf-8'));
    expect(header).toEqual({ alg: 'EdDSA', typ: 'JWT', kid: BROKER_KEY_ID });
    expect(claims.iss).toBe(BROKER_ISSUER);
    expect(claims.sub).toBe('did:opena2a:agent:acme/orders-reader');
    expect(claims.aud).toBe(api.origin);
    expect(claims.trust_class).toBe('orders:read');
    const publicJwk = JSON.parse(
      fs.readFileSync(path.join(dir, 'assertion.key.pub.json'), 'utf-8'),
    );
    expect(publicJwk.kid).toBe(BROKER_KEY_ID);
    expect(
      crypto.verify(
        null,
        Buffer.from(`${headerPart}.${claimsPart}`),
        crypto.createPublicKey({ key: publicJwk, format: 'jwk' }),
        Buffer.from(signaturePart, 'base64url'),
      ),
    ).toBe(true);

    // What the agent sent and received carries neither the scoped token, nor the assertion,
    // nor where the downstream or the identity provider live.
    const agentVisible = JSON.stringify(request) + res.text;
    expect(agentVisible).not.toContain(SCOPED_TOKEN);
    expect(agentVisible).not.toContain(assertion);
    expect(agentVisible).not.toContain(api.origin);
    expect(agentVisible).not.toContain(idp.origin);

    // The decision is in the broker's own audit log, beside its startup record, attributed to
    // the verified agent and to the binding that granted it.
    const audit = readAudit(path.join(dir, 'audit.log'));
    expect(audit.some((e) => e.eventType === 'startup')).toBe(true);
    const granted = audit.filter((e) => e.eventType === 'grant');
    expect(granted).toHaveLength(1);
    expect(claims.jti).toMatch(/^[0-9a-f]{32}$/);
    expect(granted[0]).toMatchObject({
      agentId: 'did:opena2a:agent:acme/orders-reader',
      credentialName: 'grant://orders-db',
      policyId: 'grant://orders-db',
      result: 'allowed',
      reason: 'resolved-exchange',
      cgtJti: claims.jti,
    });
    // The HTTPS caller delivers no salt, so the record commits to no operation.
    expect('operationCommitment' in granted[0]).toBe(false);
    expect(JSON.stringify(audit)).not.toContain(SCOPED_TOKEN);
  });

  it('denies a credential signed by a key the grant file does not name', async () => {
    server = await startDaemon(daemonOptions({ grantFile: writeGrantFile() }));

    const res = await brokerRequest(
      path.join(dir, 'broker.sock'), 'POST', '/grant', brokerToken(),
      grantRequest(signedAtx(makeIssuerKey())),
    );

    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(tokenRequests).toHaveLength(0);
    expect(apiCalls).toHaveLength(0);
  });

  it('denies an agent the grant file lists as revoked', async () => {
    const content = grantFileContent();
    (content.trust as Record<string, unknown>).crl = {
      entries: [{ agentId: AGENT_ID, reason: 'key compromise' }],
    };
    server = await startDaemon(daemonOptions({ grantFile: writeGrantFile(content) }));

    const res = await brokerRequest(
      path.join(dir, 'broker.sock'), 'POST', '/grant', brokerToken(),
      grantRequest(signedAtx(issuerKey)),
    );

    expect(res.status).toBe(403);
    expect(apiCalls).toHaveLength(0);
    const denied = readAudit(path.join(dir, 'audit.log')).filter((e) => e.eventType === 'grant');
    expect(denied).toHaveLength(1);
    expect(denied[0].result).toBe('denied');
    expect(denied[0].reason).toBe('atx-revoked');
  });

  it('denies an agent AIM reports as not verified when the broker is started with an AIM URL', async () => {
    const aimLookups: string[] = [];
    const aim = await listen((req, _body, res) => {
      if (req.url === '/health') {
        sendJson(res, 200, { status: 'healthy' });
        return;
      }
      aimLookups.push(req.url ?? '');
      sendJson(res, 200, aimAgentAnswer({ status: 'pending' }));
    });
    extraServers.push(aim.server);
    server = await startDaemon(daemonOptions({ grantFile: writeGrantFile(), aimUrl: aim.origin }));

    const res = await brokerRequest(
      path.join(dir, 'broker.sock'), 'POST', '/grant', brokerToken(),
      grantRequest(signedAtx(issuerKey)),
    );

    expect(res.status).toBe(403);
    expect(aimLookups).toEqual([`/api/v1/agents/${AGENT_ID}`]);
    expect(tokenRequests).toHaveLength(0);
    const denied = readAudit(path.join(dir, 'audit.log')).filter((e) => e.eventType === 'grant');
    expect(denied.map((e) => e.reason)).toEqual(['aim-agent-unverified']);
  });

  /**
   * A stand-in AIM whose /health answers 200 and whose lookups are answered by `answers`, one per
   * lookup in order. The URL of each lookup is pushed to `lookups`.
   */
  async function standInAim(
    answers: Array<(res: http.ServerResponse) => void>,
    lookups: string[] = [],
    headers: Array<string | undefined> = [],
  ): Promise<string> {
    let next = 0;
    const aim = await listen((req, _body, res) => {
      if (req.url === '/health') {
        sendJson(res, 200, { status: 'healthy' });
        return;
      }
      lookups.push(req.url ?? '');
      headers.push(req.headers.authorization);
      const answer = answers[next++];
      if (answer) answer(res);
      else sendJson(res, 500, { error: 'no answer planned' });
    });
    extraServers.push(aim.server);
    return aim.origin;
  }

  const raw = (status: number, text: string) => (res: http.ServerResponse) => {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(text);
  };

  async function grantOnce(): Promise<{ status: number; text: string; json: any }> {
    return brokerRequest(
      path.join(dir, 'broker.sock'), 'POST', '/grant', brokerToken(),
      grantRequest(signedAtx(issuerKey)),
    );
  }

  function grantReasons(): unknown[] {
    return readAudit(path.join(dir, 'audit.log'))
      .filter((e) => e.eventType === 'grant')
      .map((e) => e.reason);
  }

  it('denies every grant while a configured AIM cannot be reached, and makes no exchange', async () => {
    const aimUrl = `http://127.0.0.1:${await closedPort()}`;
    server = await startDaemon(daemonOptions({ grantFile: writeGrantFile(), aimUrl }));

    const res = await grantOnce();

    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(tokenRequests).toHaveLength(0);
    expect(apiCalls).toHaveLength(0);
    expect(grantReasons()).toEqual(['aim-lookup-unavailable']);
  });

  it('denies an agent the configured AIM answers 404 for, and makes no exchange', async () => {
    const lookups: string[] = [];
    const aimUrl = await standInAim([(res) => sendJson(res, 404, { error: 'not found' })], lookups);
    server = await startDaemon(daemonOptions({ grantFile: writeGrantFile(), aimUrl }));

    const res = await grantOnce();

    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(lookups).toEqual([`/api/v1/agents/${AGENT_ID}`]);
    expect(tokenRequests).toHaveLength(0);
    expect(apiCalls).toHaveLength(0);
    expect(grantReasons()).toEqual(['aim-agent-unknown']);
  });

  it('denies a grant when AIM answers 503, a body with a repeated member, or a body that names no agent', async () => {
    const lookups: string[] = [];
    const aimUrl = await standInAim(
      [
        (res) => sendJson(res, 503, { error: 'unavailable' }),
        raw(200, `{"id":"${AGENT_ID}","status":"pending","capabilities":[],"status":"verified"}`),
        (res) => sendJson(res, 200, aimAgentAnswerWithout('id')),
      ],
      lookups,
    );
    server = await startDaemon(daemonOptions({ grantFile: writeGrantFile(), aimUrl }));

    for (let i = 0; i < 3; i++) {
      const res = await grantOnce();
      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
    }

    expect(lookups).toHaveLength(3);
    expect(tokenRequests).toHaveLength(0);
    expect(apiCalls).toHaveLength(0);
    expect(grantReasons()).toEqual([
      'aim-lookup-unavailable',
      'aim-lookup-unavailable',
      'aim-lookup-unavailable',
    ]);
  });

  it('denies a grant when the status AIM answers is not a string, as an agent not verified', async () => {
    const aimUrl = await standInAim([(res) => sendJson(res, 200, aimAgentAnswer({ status: true }))]);
    server = await startDaemon(daemonOptions({ grantFile: writeGrantFile(), aimUrl }));

    const res = await grantOnce();

    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(tokenRequests).toHaveLength(0);
    expect(apiCalls).toHaveLength(0);
    expect(grantReasons()).toEqual(['aim-agent-unverified']);
  });

  it('denies a grant when AIM answers 401, and still records the AIM auth error', async () => {
    const aimUrl = await standInAim([(res) => sendJson(res, 401, { error: 'unauthorized' })]);
    server = await startDaemon(daemonOptions({ grantFile: writeGrantFile(), aimUrl }));

    const res = await grantOnce();

    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    expect(tokenRequests).toHaveLength(0);
    const audit = readAudit(path.join(dir, 'audit.log'));
    expect(audit.filter((e) => e.eventType === 'grant').map((e) => e.reason)).toEqual(['aim-lookup-unavailable']);
    expect(audit.filter((e) => e.eventType === 'aim_auth_error').map((e) => e.reason)).toEqual(['aim-unauthorized']);
  });

  it('serves a grant for an agent AIM answers as verified, as before', async () => {
    const lookups: string[] = [];
    const aimUrl = await standInAim(
      [(res) => sendJson(res, 200, aimAgentAnswer())],
      lookups,
    );
    server = await startDaemon(daemonOptions({ grantFile: writeGrantFile(), aimUrl }));

    const res = await grantOnce();

    expect(res.status).toBe(200);
    expect(res.json.result.status).toBe(200);
    expect(lookups).toEqual([`/api/v1/agents/${AGENT_ID}`]);
    expect(tokenRequests).toHaveLength(1);
    expect(grantReasons()).toEqual(['resolved-exchange']);
  });

  it('serves a grant with no AIM lookup when no AIM URL is configured', async () => {
    const lookups: string[] = [];
    // A stand-in AIM is running, but the broker is not told about it.
    await standInAim([(res) => sendJson(res, 404, {})], lookups);
    server = await startDaemon(daemonOptions({ grantFile: writeGrantFile() }));

    const res = await grantOnce();

    expect(res.status).toBe(200);
    expect(lookups).toEqual([]);
    expect(tokenRequests).toHaveLength(1);
    expect(grantReasons()).toEqual(['resolved-exchange']);
  });

  it('writes the AIM bearer token to no audit line, no answer to the agent, and no output', async () => {
    const aimToken = crypto.randomBytes(24).toString('hex');
    const headers: Array<string | undefined> = [];
    const aimUrl = await standInAim(
      [
        (res) => sendJson(res, 401, { error: 'unauthorized' }),
        (res) => sendJson(res, 404, { error: 'not found' }),
        (res) => sendJson(res, 503, { error: 'unavailable' }),
        (res) => sendJson(res, 200, aimAgentAnswer()),
      ],
      [],
      headers,
    );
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
    const answers: string[] = [];
    try {
      server = await startDaemon(daemonOptions({ grantFile: writeGrantFile(), aimUrl, aimToken }));
      for (let i = 0; i < 4; i++) answers.push((await grantOnce()).text);
    } finally {
      for (const spy of spies) spy.mockRestore();
    }

    // The token was sent to AIM on each lookup, so the checks below are not vacuous.
    expect(headers).toHaveLength(4);
    expect(headers.every((h) => h === `Bearer ${aimToken}`)).toBe(true);
    expect(grantReasons()).toEqual([
      'aim-lookup-unavailable',
      'aim-agent-unknown',
      'aim-lookup-unavailable',
      'resolved-exchange',
    ]);
    const auditText = fs.readFileSync(path.join(dir, 'audit.log'), 'utf-8');
    expect(auditText.includes(aimToken), 'the AIM token reached the audit log').toBe(false);
    expect(answers.join('\n').includes(aimToken), 'the AIM token reached the agent').toBe(false);
    expect(out.join('\n').includes(aimToken), 'the AIM token reached stdout or stderr').toBe(false);
  });

  it('startDaemon prints nothing on a grant start', async () => {
    const grantFile = writeGrantFile();
    const out: string[] = [];
    const collect = (...a: unknown[]) => { out.push(a.join(' ')); };
    const spies = [
      vi.spyOn(console, 'log').mockImplementation(collect),
      vi.spyOn(console, 'info').mockImplementation(collect),
      vi.spyOn(console, 'warn').mockImplementation(collect),
      vi.spyOn(console, 'error').mockImplementation(collect),
      vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
        out.push(String(chunk));
        return true;
      }),
    ];
    try {
      server = await startDaemon(daemonOptions({ grantFile }));
    } finally {
      for (const spy of spies) spy.mockRestore();
    }

    expect(out).toEqual([]);
    // What the lines used to say is on the server the caller holds.
    expect(server.getStatus().routes.grant).toMatchObject({ served: true, source: { file: grantFile } });
  });

  it('reports on /status what the grant route was loaded from, and never the private key path', async () => {
    const grantFile = writeGrantFile();
    server = await startDaemon(daemonOptions({ grantFile }));

    const res = await brokerRequest(path.join(dir, 'broker.sock'), 'GET', '/status', brokerToken());

    expect(res.status).toBe(200);
    expect(res.json.routes).toEqual({
      grant: {
        served: true,
        source: {
          file: grantFile,
          bindingCount: 1,
          providerCount: 1,
          assertionPublicKeyFile: `${path.join(dir, 'assertion.key')}.pub.json`,
          assertionKeyCreated: true,
        },
      },
      resolve: { served: false, reason: 'disabled' },
    });
    expect(res.json).toMatchObject({ grantServed: true, resolveServed: false, policyCount: 0 });
    expect(res.text).not.toContain(`${JSON.stringify(path.join(dir, 'assertion.key'))}`);
    expect(res.text).not.toContain('assertionKeyFile');
  });

  it('refuses to start when the named grant file does not exist, and leaves nothing running', async () => {
    const missing = path.join(dir, 'no-such-grants.json');

    await expect(startDaemon(daemonOptions({ grantFile: missing }))).rejects.toThrow(
      `Grant file ${missing} does not exist`,
    );

    expect(fs.existsSync(path.join(dir, 'broker.pid'))).toBe(false);
    expect(fs.existsSync(path.join(dir, 'broker.sock'))).toBe(false);
    expect(fs.existsSync(path.join(dir, 'broker.token'))).toBe(false);
  });

  it('refuses to start on a grant file it cannot apply as written', async () => {
    // A misspelled section: read as written, the operator's bindings would never load.
    const { bindings, ...rest } = grantFileContent();
    const grantFile = writeGrantFile({ ...rest, binding: bindings });

    await expect(startDaemon(daemonOptions({ grantFile }))).rejects.toThrow(
      /unknown top-level key "binding" \(did you mean "bindings"\?\)/,
    );

    expect(fs.existsSync(path.join(dir, 'broker.pid'))).toBe(false);
    expect(fs.existsSync(path.join(dir, 'broker.sock'))).toBe(false);
    expect(fs.existsSync(path.join(dir, 'broker.token'))).toBe(false);
  });

  describe('client authentication at the token endpoint', () => {
    const CLIENT_ID = 'broker-client-orders';
    // Free text the stand-in puts in its refusal: it must reach no output of the broker.
    const PLANTED = 'planted-description-words-lantern-meadow';
    const PLANTED_URI = 'https://idp.example.test/planted-error-page';

    interface StandIn {
      origin: string;
      endpoint: string;
      /** Every client assertion the stand-in received. */
      assertions: string[];
      /** Every token the stand-in issued. */
      issued: string[];
      /** When set, the stand-in refuses with this code after the client assertion verified. */
      refuseVerifiedWith?: string;
    }

    /**
     * A stand-in token endpoint that requires client authentication: a client assertion signed by
     * the key whose public half the broker wrote to `<keyFile>.pub.json`, with `iss` and `sub`
     * equal to the client id, `aud` equal to this endpoint's URL, and `exp` in the future.
     * Without one it answers 401 `invalid_client`, with a description and an error page.
     */
    async function clientAuthStandIn(): Promise<StandIn> {
      const state: StandIn = { origin: '', endpoint: '', assertions: [], issued: [] };
      const refuse = (res: http.ServerResponse, status: number, error: string) =>
        sendJson(res, status, { error, error_description: PLANTED, error_uri: PLANTED_URI });
      const standIn = await listen((req, body, res) => {
        if (req.method !== 'POST' || req.url !== '/oauth2/v1/token') {
          sendJson(res, 404, { error: 'not_found' });
          return;
        }
        const form = new URLSearchParams(body);
        const assertion = form.get('client_assertion');
        if (assertion !== null) state.assertions.push(assertion);
        if (!clientAssertionVerifies(form, state.endpoint)) {
          refuse(res, 401, 'invalid_client');
          return;
        }
        if (state.refuseVerifiedWith) {
          refuse(res, 400, state.refuseVerifiedWith);
          return;
        }
        const token = crypto.randomBytes(24).toString('hex');
        state.issued.push(token);
        sendJson(res, 200, { access_token: token, token_type: 'Bearer', expires_in: 300 });
      });
      extraServers.push(standIn.server);
      state.origin = standIn.origin;
      state.endpoint = `${standIn.origin}/oauth2/v1/token`;
      return state;
    }

    /** True when the form carries a client assertion the broker's published key verifies. */
    function clientAssertionVerifies(form: URLSearchParams, endpoint: string): boolean {
      const assertion = form.get('client_assertion');
      if (
        assertion === null ||
        form.get('client_assertion_type') !== 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer' ||
        form.get('client_id') !== CLIENT_ID
      ) {
        return false;
      }
      try {
        const [headerPart, claimsPart, signaturePart] = assertion.split('.');
        const jwk = JSON.parse(fs.readFileSync(path.join(dir, 'assertion.key.pub.json'), 'utf-8'));
        const header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf-8'));
        const claims = JSON.parse(Buffer.from(claimsPart, 'base64url').toString('utf-8'));
        const signed = crypto.verify(
          null,
          Buffer.from(`${headerPart}.${claimsPart}`),
          crypto.createPublicKey({ key: jwk, format: 'jwk' }),
          Buffer.from(signaturePart, 'base64url'),
        );
        return (
          signed &&
          header.alg === 'EdDSA' &&
          header.kid === jwk.kid &&
          claims.iss === CLIENT_ID &&
          claims.sub === CLIENT_ID &&
          claims.aud === endpoint &&
          typeof claims.exp === 'number' &&
          claims.exp > Math.floor(Date.now() / 1000)
        );
      } catch {
        return false;
      }
    }

    function withProvider(provider: Record<string, unknown>): Record<string, unknown> {
      return grantFileContent({ providers: { 'orders-idp': { mode: 'exchange', ...provider } } });
    }

    /** Everything the daemon writes to the console, stdout and stderr while `body` runs. */
    async function capturingOutput(body: () => Promise<void>): Promise<string> {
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
      try {
        await body();
      } finally {
        for (const spy of spies) spy.mockRestore();
      }
      return out.join('\n');
    }

    it('(a) sends a client assertion the token endpoint verifies with the broker public key', async () => {
      const standIn = await clientAuthStandIn();
      const grantFile = writeGrantFile(withProvider({ tokenEndpoint: standIn.endpoint, clientId: CLIENT_ID }));
      server = await startDaemon(daemonOptions({ grantFile }));

      const res = await grantOnce();

      expect(res.status).toBe(200);
      expect(res.json.result.status).toBe(200);
      expect(standIn.assertions).toHaveLength(1);
      expect(standIn.issued).toHaveLength(1);
      expect(apiCalls).toEqual([
        { method: 'GET', url: '/orders?customer=c-123', authorization: `Bearer ${standIn.issued[0]}` },
      ]);
      expect(grantReasons()).toEqual(['resolved-exchange']);
    });

    it('(b) records a refusal of the client as provider-refused-client, and keeps none of its text', async () => {
      const standIn = await clientAuthStandIn();
      const grantFile = writeGrantFile(withProvider({ tokenEndpoint: standIn.endpoint }));
      const answers: string[] = [];

      const out = await capturingOutput(async () => {
        server = await startDaemon(daemonOptions({ grantFile }));
        answers.push((await grantOnce()).text);
      });

      expect(answers.map((a) => JSON.parse(a))).toEqual([{ error: 'denied' }]);
      expect(standIn.assertions).toHaveLength(0);
      expect(standIn.issued).toHaveLength(0);
      expect(apiCalls).toHaveLength(0);
      expect(grantReasons()).toEqual(['provider-refused-client']);

      const auditText = fs.readFileSync(path.join(dir, 'audit.log'), 'utf-8');
      for (const words of [PLANTED, PLANTED_URI]) {
        expect(auditText.includes(words), 'the refusal text reached the audit log').toBe(false);
        expect(answers.join('\n').includes(words), 'the refusal text reached the agent').toBe(false);
        expect(out.includes(words), 'the refusal text reached stdout or stderr').toBe(false);
      }

      // The error the transport throws keeps the status and the code, and no text of the answer.
      let thrown: unknown;
      try {
        await new HttpsTokenExchangeTransport().exchange({
          tokenEndpoint: standIn.endpoint,
          params: { grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange' },
        });
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeInstanceOf(TokenExchangeRefusedError);
      const refused = thrown as TokenExchangeRefusedError;
      expect(refused.status).toBe(401);
      expect(refused.errorCode).toBe('invalid_client');
      expect(refused.message).toBe('token exchange failed (status 401)');
      const kept = `${refused.message}\n${refused.stack ?? ''}\n${JSON.stringify(refused)}\n${String(refused)}`;
      for (const words of [PLANTED, PLANTED_URI]) {
        expect(kept.includes(words), 'the refusal text reached the error').toBe(false);
      }
    });

    it('(g) writes the client assertion and the issued token to no audit line, answer, error or output', async () => {
      const standIn = await clientAuthStandIn();
      const grantFile = writeGrantFile(withProvider({ tokenEndpoint: standIn.endpoint, clientId: CLIENT_ID }));
      const answers: string[] = [];

      const out = await capturingOutput(async () => {
        server = await startDaemon(daemonOptions({ grantFile }));
        answers.push((await grantOnce()).text);
        standIn.refuseVerifiedWith = 'invalid_scope';
        answers.push((await grantOnce()).text);
      });

      // Two assertions were sent and one token issued, so the checks below are not vacuous.
      expect(standIn.assertions).toHaveLength(2);
      expect(standIn.issued).toHaveLength(1);
      expect(JSON.parse(answers[0]).result.status).toBe(200);
      expect(JSON.parse(answers[1])).toEqual({ error: 'denied' });
      expect(grantReasons()).toEqual(['resolved-exchange', 'provider-refused-scope']);

      // An error the transport throws for a refused request that carried an assertion.
      let thrown: unknown;
      try {
        await new HttpsTokenExchangeTransport().exchange({
          tokenEndpoint: standIn.endpoint,
          params: { client_id: CLIENT_ID, client_assertion: standIn.assertions[0] },
        });
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeInstanceOf(TokenExchangeRefusedError);
      const refused = thrown as TokenExchangeRefusedError;
      const errorText = `${refused.message}\n${refused.stack ?? ''}\n${JSON.stringify(refused)}`;

      const auditText = fs.readFileSync(path.join(dir, 'audit.log'), 'utf-8');
      const secrets = [...standIn.assertions, ...standIn.issued];
      for (const secret of secrets) {
        expect(auditText.includes(secret), 'a secret reached the audit log').toBe(false);
        expect(answers.join('\n').includes(secret), 'a secret reached the agent').toBe(false);
        expect(errorText.includes(secret), 'a secret reached an error').toBe(false);
        expect(out.includes(secret), 'a secret reached stdout or stderr').toBe(false);
      }
    });

    it('serves a grant through the adapter the grant file names', async () => {
      const grantFile = writeGrantFile(withProvider({ adapter: 'okta', adapterOptions: { orgUrl: idp.origin } }));
      server = await startDaemon(daemonOptions({ grantFile }));

      const res = await grantOnce();

      // The adapter built `<orgUrl>/oauth2/v1/token`, the one path the default stand-in serves.
      expect(res.status).toBe(200);
      expect(tokenRequests).toHaveLength(1);
      // No client id, so no client authentication: the form is the six members of the exchange.
      expect([...tokenRequests[0].keys()]).toEqual([
        'grant_type',
        'subject_token',
        'subject_token_type',
        'scope',
        'audience',
        'requested_token_type',
      ]);
      expect(grantReasons()).toEqual(['resolved-exchange']);
    });
  });
});

/**
 * The default grant file is `~/.secretless-ai/broker-grants.json`, resolved from the home
 * directory when `daemon.ts` loads. Each test points HOME at its own directory and loads a
 * fresh copy of the module, so the default is exercised without reading or writing the home
 * directory the suite was started from.
 */
describe('the default grant file', () => {
  let home: string;
  let savedHome: string | undefined;
  let server: BrokerServer | undefined;

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'grant-home-'));
    savedHome = process.env.HOME;
    process.env.HOME = home;
    vi.resetModules();
    server = undefined;
  });

  afterEach(async () => {
    if (server) await server.stop();
    if (savedHome === undefined) delete process.env.HOME;
    else process.env.HOME = savedHome;
    vi.resetModules();
    fs.rmSync(home, { recursive: true, force: true });
  });

  /** The policy file is left to its default too, which is absent under this HOME. */
  function options(): DaemonOptions {
    return {
      httpPort: 0,
      socketPath: path.join(home, 'broker.sock'),
      auditLog: path.join(home, 'audit.log'),
      pidFile: path.join(home, 'broker.pid'),
      tokenFile: path.join(home, 'broker.token'),
    };
  }

  async function postGrant(): Promise<{ status: number; json: any }> {
    return brokerRequest(
      path.join(home, 'broker.sock'), 'POST', '/grant',
      fs.readFileSync(path.join(home, 'broker.token'), 'utf-8'),
      {
        agentId: AGENT_ID,
        atx: signedAtx(makeIssuerKey()),
        grant: 'grant://orders-db',
        operation: { method: 'GET', path: '/orders' },
      },
    );
  }

  it('leaves /grant not found when no grant file exists', async () => {
    const daemon = await import('./daemon.js');
    server = await daemon.startDaemon(options());

    const res = await postGrant();

    expect(res.status).toBe(404);
    expect(fs.existsSync(path.join(home, '.secretless-ai', 'broker-assertion.key'))).toBe(false);
  });

  it('is loaded when it exists, with the assertion key created beside it', async () => {
    const configDir = path.join(home, '.secretless-ai');
    fs.mkdirSync(configDir, { recursive: true });
    fs.writeFileSync(
      path.join(configDir, 'broker-grants.json'),
      JSON.stringify({
        trust: {
          trustedIssuers: [ISSUER],
          publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: makeIssuerKey().pubHex }],
        },
        assertion: { issuer: BROKER_ISSUER, keyId: BROKER_KEY_ID },
        providers: {},
        bindings: [],
      }),
    );
    const daemon = await import('./daemon.js');
    server = await daemon.startDaemon(options());

    const res = await postGrant();

    // Configured, so the endpoint decides; the credential is from an issuer the file does not
    // trust, so the decision is the uniform denial.
    expect(res.status).toBe(403);
    expect(res.json).toEqual({ error: 'denied' });
    const keyFile = path.join(configDir, 'broker-assertion.key');
    expect(fs.statSync(keyFile).mode & 0o777).toBe(0o600);
    expect(fs.existsSync(`${keyFile}.pub.json`)).toBe(true);
  });
});
