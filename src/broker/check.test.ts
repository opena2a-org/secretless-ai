import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { CHECK_AGENT_DID, runCheck } from './check';
import { closeServer, listen, sendJson, type LocalServer } from './try';
import { EXIT_USAGE } from '../argv';

/**
 * `broker check` against stand-ins on loopback: a token endpoint that answers as each case
 * sets, and an API that counts its requests. The token the endpoint issues, the API's marker
 * and every key are made at run time, and a failing assertion about them prints lengths only.
 */

const PROVIDER = 'stand-in';
const GRANT = 'grant://orders-db';
const TRUST_CLASS = 'orders:read';
const CLIENT_ID = 'broker-client';

/** How the stand-in token endpoint answers: a token, a refusal body, or a status with no body. */
type TokenAnswer =
  | { kind: 'token'; expiresIn?: number }
  | { kind: 'refuse'; status: number; error?: string }
  | { kind: 'empty'; status: number };

interface Planted {
  dir: string;
  grantFile: string;
  tokenEndpoint: LocalServer;
  api: LocalServer;
  /** The token the endpoint issues. Made at run time. */
  issuedToken: string;
  /** A value the API puts in its body. Made at run time; it must appear in no output. */
  marker: string;
  /** What the token endpoint received, one entry per request. */
  exchanges: URLSearchParams[];
  /** The API's requests: method, path and whether they carried the issued token. */
  apiRequests: Array<{ method: string; url: string; bearer: boolean }>;
  setTokenAnswer(answer: TokenAnswer): void;
  setApiStatus(status: number): void;
}

const servers: LocalServer[] = [];
const dirs: string[] = [];

afterEach(async () => {
  for (const s of servers.splice(0)) await closeServer(s.server);
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

/** A port on 127.0.0.1 that nothing listens on. */
function closedPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address() as net.AddressInfo;
      probe.close(() => resolve(port));
    });
  });
}

/** The claims of a compact JWS. */
function claimsOf(jws: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(jws.split('.')[1] ?? '', 'base64url').toString('utf-8'));
}

async function plant(
  options: { bindings?: unknown[]; tokenEndpoint?: string; writeKey?: boolean } = {},
): Promise<Planted> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'broker-check-'));
  dirs.push(dir);
  const issuedToken = crypto.randomBytes(32).toString('base64url');
  const marker = `marker-${crypto.randomBytes(12).toString('hex')}`;
  const exchanges: URLSearchParams[] = [];
  const apiRequests: Planted['apiRequests'] = [];
  let tokenAnswer: TokenAnswer = { kind: 'token', expiresIn: 3600 };
  let apiStatus = 200;

  const tokenEndpoint = await listen((req, body, res) => {
    exchanges.push(new URLSearchParams(body));
    if (tokenAnswer.kind === 'token') {
      sendJson(res, 200, {
        access_token: issuedToken,
        issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        token_type: 'Bearer',
        ...(tokenAnswer.expiresIn === undefined ? {} : { expires_in: tokenAnswer.expiresIn }),
      });
    } else if (tokenAnswer.kind === 'refuse') {
      sendJson(res, tokenAnswer.status, {
        ...(tokenAnswer.error === undefined ? {} : { error: tokenAnswer.error }),
        error_description: `described ${marker}`,
      });
    } else {
      res.writeHead(tokenAnswer.status);
      res.end();
    }
  });
  servers.push(tokenEndpoint);
  const api = await listen((req, _body, res) => {
    apiRequests.push({
      method: req.method ?? '',
      url: req.url ?? '',
      bearer: req.headers.authorization === `Bearer ${issuedToken}`,
    });
    sendJson(res, apiStatus, { rows: [marker], echoed: req.headers.authorization ?? '' });
  });
  servers.push(api);

  const keyFile = path.join(dir, 'assertion.key');
  if (options.writeKey !== false) {
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    fs.writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  }
  const issuerKey = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as { x: string };
  const grantFile = path.join(dir, 'grants.json');
  const binding = (grant: string, providerId = PROVIDER) => ({
    grant,
    match: { trustClass: TRUST_CLASS, minTrustLevel: 3, oasbLevel: '>=L2' },
    resolve: { mode: 'exchange', providerId, scope: 'orders.read', audience: api.origin, ttlSeconds: 300 },
  });
  fs.writeFileSync(grantFile, JSON.stringify({
    version: 1,
    trust: {
      trustedIssuers: ['did:opena2a:authority:stand-in-issuer'],
      publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: Buffer.from(issuerKey.x, 'base64url').toString('hex') }],
    },
    assertion: { issuer: 'https://broker.example', keyId: 'broker-check-key', keyFile },
    providers: {
      [PROVIDER]: {
        mode: 'exchange',
        tokenEndpoint: options.tokenEndpoint ?? `${tokenEndpoint.origin}/token`,
        clientId: CLIENT_ID,
      },
      other: { mode: 'exchange', tokenEndpoint: `${tokenEndpoint.origin}/other` },
    },
    bindings: options.bindings ?? [binding(GRANT), binding('grant://other-db', 'other')],
  }, null, 2), { mode: 0o600 });

  return {
    dir, grantFile, tokenEndpoint, api, issuedToken, marker, exchanges, apiRequests,
    setTokenAnswer: (a) => { tokenAnswer = a; },
    setApiStatus: (s) => { apiStatus = s; },
  };
}

interface Ran {
  code: number;
  out: string[];
  err: string[];
}

async function check(p: Planted, extra: { grant?: string; path?: string } = {}): Promise<Ran> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runCheck(PROVIDER, {
    grantFile: p.grantFile,
    ...extra,
    out: (l) => out.push(l),
    err: (l) => err.push(l),
  });
  return { code, out, err };
}

/** Each file under `dir`, with its size and modification time, to show nothing was written. */
function snapshot(dir: string): string[] {
  return fs.readdirSync(dir).sort().map((name) => {
    const st = fs.statSync(path.join(dir, name));
    return `${name} ${st.size} ${st.mtimeMs}`;
  });
}

/**
 * Fail, naming the value by its name and length only, when `secret` appears in any line. Every
 * value the exchange carried counts: the broker assertion and the client assertion each request
 * sent, and the token the endpoint issued.
 */
function expectNoSecret(p: Planted, ran: Ran): void {
  const lines = [...ran.out, ...ran.err];
  const secrets: Array<[string, string]> = [['issued token', p.issuedToken], ['API body marker', p.marker]];
  for (const params of p.exchanges) {
    secrets.push(['broker assertion', params.get('subject_token') ?? '']);
    secrets.push(['client assertion', params.get('client_assertion') ?? '']);
  }
  for (const [name, value] of secrets) {
    if (value === '') continue;
    const hits = lines.filter((l) => l.includes(value)).length;
    if (hits !== 0) {
      throw new Error(`the ${name} (${value.length} characters) appears in ${hits} output line(s)`);
    }
  }
}

describe('broker check: ok only from both real answers', () => {
  it('prints the ok: line and returns 0 after a token and a 2xx, with the check sub and the binding\'s trust class', async () => {
    const p = await plant();
    const before = snapshot(p.dir);

    const ran = await check(p);

    expect(ran.err).toEqual([]);
    expect(ran.code).toBe(0);
    expect(ran.out).toEqual([
      `  ok: ${PROVIDER} exchanged the broker assertion for a token (expires in 300 s), and ` +
        `${p.api.origin} answered 200. The provider's log shows this check as ${CHECK_AGENT_DID}.`,
    ]);

    expect(p.exchanges).toHaveLength(1);
    const claims = claimsOf(p.exchanges[0].get('subject_token') ?? '');
    expect(claims.sub).toBe(CHECK_AGENT_DID);
    expect(claims.trust_class).toBe(TRUST_CLASS);
    expect(claims.trust_level).toBe(3);
    expect(claims.issuer_chain).toEqual([]);
    expect(claims.aud).toBe(p.api.origin);
    expect(claims.scope).toBe('orders.read');
    expect(p.exchanges[0].get('client_id')).toBe(CLIENT_ID);

    expect(p.apiRequests).toEqual([{ method: 'GET', url: '/', bearer: true }]);
    expectNoSecret(p, ran);
    // It writes no file: the key file is there, and no public key file was written beside it.
    expect(snapshot(p.dir)).toEqual(before);
  });

  it('makes the GET on --path, and holds the life the endpoint states to the binding\'s TTL', async () => {
    const p = await plant();
    p.setTokenAnswer({ kind: 'token', expiresIn: 120 });

    const ran = await check(p, { path: '/orders?customer=c-1' });

    expect(ran.code).toBe(0);
    expect(ran.out[0]).toContain('(expires in 120 s)');
    expect(p.apiRequests).toEqual([{ method: 'GET', url: '/orders?customer=c-1', bearer: true }]);
    expectNoSecret(p, ran);
  });

  it('a trust level of 0 when the binding has no minimum', async () => {
    const p = await plant({
      bindings: [{
        grant: GRANT,
        match: { trustClass: TRUST_CLASS },
        resolve: { mode: 'exchange', providerId: PROVIDER, scope: 'orders.read', audience: 'http://127.0.0.1:1', ttlSeconds: 60 },
      }],
    });
    p.setTokenAnswer({ kind: 'refuse', status: 400, error: 'invalid_grant' });

    await check(p);

    expect(claimsOf(p.exchanges[0].get('subject_token') ?? '').trust_level).toBe(0);
  });
});

describe('broker check: one failed: line for each failure', () => {
  const refusals: Array<[string, TokenAnswer, RegExp]> = [
    ['invalid_client', { kind: 'refuse', status: 401, error: 'invalid_client' },
      /^ {2}failed: stand-in refused the client \(invalid_client\)\. Check the provider's clientId in the grant file and the key registered with the provider for that client\.$/],
    ['invalid_grant', { kind: 'refuse', status: 400, error: 'invalid_grant' },
      /^ {2}failed: stand-in refused the broker assertion \(invalid_grant\)\. Check that the provider trusts the issuer https:\/\/broker\.example, accepts the audience http:\/\/127\.0\.0\.1:\d+, and that this machine's clock is right\.$/],
    ['invalid_scope', { kind: 'refuse', status: 400, error: 'invalid_scope' },
      /^ {2}failed: stand-in refused the scope \(invalid_scope\)\. Check that the binding's scope "orders\.read" is one the provider grants this client\.$/],
    ['500 with no body', { kind: 'empty', status: 500 },
      /^ {2}failed: stand-in refused the exchange \(status 500\)\. Look in the provider's log for the request of did:opena2a:agent:example\/broker-check\.$/],
  ];

  it.each(refusals)('%s: prints its line, returns 1, and makes no API call', async (_name, answer, line) => {
    const p = await plant();
    p.setTokenAnswer(answer);

    const ran = await check(p);

    expect(ran.code).toBe(1);
    expect(ran.out).toEqual([]);
    expect(ran.err).toHaveLength(1);
    expect(ran.err[0]).toMatch(line);
    expect(p.exchanges).toHaveLength(1);
    expect(p.apiRequests).toHaveLength(0);
    expectNoSecret(p, ran);
  });

  it('a token endpoint on a closed loopback port: could not be reached (connection refused)', async () => {
    const port = await closedPort();
    const endpoint = `http://127.0.0.1:${port}/token`;
    const p = await plant({ tokenEndpoint: endpoint });

    const ran = await check(p);

    expect(ran.code).toBe(1);
    expect(ran.err).toEqual([
      `  failed: ${PROVIDER} could not be reached at ${endpoint} (connection refused). Check the ` +
        'token endpoint in the grant file and that this machine can reach it.',
    ]);
    expect(p.apiRequests).toHaveLength(0);
    expectNoSecret(p, ran);
  });

  it('the API answers 401 to the issued token', async () => {
    const p = await plant();
    p.setApiStatus(401);

    const ran = await check(p);

    expect(ran.code).toBe(1);
    expect(ran.out).toEqual([]);
    expect(ran.err).toEqual([
      `  failed: ${p.api.origin} answered 401 to the issued token. Check that the audience ` +
        `${p.api.origin} and the scope "orders.read" are the ones this API accepts.`,
    ]);
    expect(p.apiRequests).toHaveLength(1);
    expectNoSecret(p, ran);
  });

  it('ok is never printed from one answer: a token, then the API answers 500', async () => {
    const p = await plant();
    p.setApiStatus(500);

    const ran = await check(p);

    expect(ran.code).toBe(1);
    expect(ran.out).toEqual([]);
    expect([...ran.out, ...ran.err].some((l) => l.includes('ok:'))).toBe(false);
    expect(ran.err[0]).toMatch(/^ {2}failed: http:\/\/127\.0\.0\.1:\d+ answered 500 to the issued token\./);
    expectNoSecret(p, ran);
  });
});

describe('broker check: the origin stays pinned', () => {
  it.each(['//other.example/x', 'https://other.example/x', '@other.example/x'])(
    '--path %s: one line, EXIT_USAGE, and neither stand-in is asked anything',
    async (given) => {
      const p = await plant();

      const ran = await check(p, { path: given });

      expect(ran.code).toBe(EXIT_USAGE);
      expect(ran.out).toEqual([]);
      expect(ran.err).toEqual([
        `  --path ${given} is not a path on ${p.api.origin}. Give a path that starts with one /, ` +
          'such as --path /orders',
      ]);
      expect(p.exchanges).toHaveLength(0);
      expect(p.apiRequests).toHaveLength(0);
    },
  );
});

describe('broker check: the arguments name one binding, or nothing is asked', () => {
  let p: Planted;

  beforeEach(async () => {
    p = await plant({
      bindings: ['grant://orders-db', 'grant://orders-archive'].map((grant) => ({
        grant,
        match: { trustClass: TRUST_CLASS },
        resolve: { mode: 'exchange', providerId: PROVIDER, scope: 'orders.read', audience: 'http://127.0.0.1:1', ttlSeconds: 60 },
      })),
    });
  });

  it('a provider with several bindings and no --grant: lists the grants, EXIT_USAGE', async () => {
    const ran = await check(p);

    expect(ran.code).toBe(EXIT_USAGE);
    expect(ran.err).toEqual([
      `  ${PROVIDER} resolves 2 grants: grant://orders-db, grant://orders-archive. Give the one ` +
        'to check: --grant <grant://name>',
    ]);
    expect(p.exchanges).toHaveLength(0);
  });

  it('--grant picks one of them', async () => {
    p.setTokenAnswer({ kind: 'refuse', status: 400, error: 'invalid_scope' });

    const ran = await check(p, { grant: 'grant://orders-archive' });

    expect(ran.code).toBe(1);
    expect(p.exchanges).toHaveLength(1);
  });

  it('a --grant the provider does not resolve: EXIT_USAGE, its grants named', async () => {
    const ran = await check(p, { grant: 'grant://nope' });

    expect(ran.code).toBe(EXIT_USAGE);
    expect(ran.err[0]).toContain('grant://orders-db, grant://orders-archive');
    expect(p.exchanges).toHaveLength(0);
  });

  it('a provider id the grant file does not hold: EXIT_USAGE', async () => {
    const err: string[] = [];
    const code = await runCheck('nobody', { grantFile: p.grantFile, out: () => {}, err: (l) => err.push(l) });

    expect(code).toBe(EXIT_USAGE);
    expect(err).toHaveLength(1);
    expect(err[0]).toContain('has no provider "nobody" under providers');
    expect(p.exchanges).toHaveLength(0);
  });
});

describe('broker check: it writes no file', () => {
  it('refuses a grant file whose assertion key does not exist, and creates none', async () => {
    const p = await plant({ writeKey: false });
    const before = snapshot(p.dir);

    const ran = await check(p);

    expect(ran.code).toBe(1);
    expect(ran.err).toHaveLength(1);
    expect(ran.err[0]).toContain('does not exist, and this command creates no file');
    expect(snapshot(p.dir)).toEqual(before);
    expect(p.exchanges).toHaveLength(0);
  });
});
