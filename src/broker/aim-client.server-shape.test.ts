// src/fixtures/aim-agent-answer.json was written from opena2a-org/agent-identity-management at 98168fe.
/**
 * The broker reads the answer an AIM server gives for GET /api/v1/agents/:id, and a grant is
 * decided on that reading.
 *
 * The stand-in AIM here answers from the fixture, which has the server's shape: `id` and
 * `status`, and neither `agentId` nor `verified`. The client is the real `AimClient` over HTTP,
 * and the grant resolver is the real one, so a grant here is decided by what the client read.
 */

import * as crypto from 'crypto';
import * as http from 'http';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type {
  Atx,
  AtxVerifier,
  ResolutionContext,
} from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import { AIM_STATUS_VERIFIED, AimClient } from './aim-client';
import { aimAgentAnswer, aimAgentAnswerWithout } from './aim-answer.test-support';
import type { AuditLogger } from './audit';
import { MapProviderRegistry } from './cpi/registry';
import type { CredentialProvider } from './cpi/types';
import { GrantPolicy } from './grant-policy';
import { GrantResolver } from './grant-resolver';
import { startListening } from './start-listening.test-support';
import type { AuditEntry } from './types';
import { EphemeralWorker } from './worker';

const ANSWER = aimAgentAnswer();
const AGENT = String(ANSWER.id);

/** The stand-in's answer to the next lookup: a status and the body text. */
let planned: { status: number; body: string };
let lookups: string[];
let server: http.Server;
let baseUrl: string;

function answerWith(body: unknown, status = 200): void {
  planned = { status, body: typeof body === 'string' ? body : JSON.stringify(body) };
}

beforeEach(async () => {
  lookups = [];
  answerWith(aimAgentAnswer());
  server = http.createServer((req, res) => {
    lookups.push(req.url ?? '');
    res.writeHead(planned.status, { 'Content-Type': 'application/json' });
    res.end(planned.body);
  });
  await startListening(server);
  baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
});

afterEach(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe('the fixture', () => {
  it('has the members the server sends and none of the two it never sends', () => {
    expect(typeof ANSWER.id).toBe('string');
    expect(ANSWER.status).toBe(AIM_STATUS_VERIFIED);
    expect(typeof ANSWER.trustScore).toBe('number');
    expect(Array.isArray(ANSWER.capabilities)).toBe(true);
    expect(Object.keys(ANSWER)).not.toContain('agentId');
    expect(Object.keys(ANSWER)).not.toContain('verified');
  });
});

describe('AimClient reads the answer of an AIM server', () => {
  it('finds the agent by `id`, verified by `status`, with its trust score and capabilities', async () => {
    const client = new AimClient(baseUrl);

    expect(await client.lookupAgent(AGENT)).toEqual({
      outcome: 'found',
      identity: {
        agentId: AGENT,
        trustScore: ANSWER.trustScore,
        capabilities: ANSWER.capabilities,
        verified: true,
      },
    });
    expect(lookups).toEqual([`/api/v1/agents/${AGENT}`]);
  });

  it.each(['pending', 'suspended', 'revoked', 'Verified', 'VERIFIED', ' verified', 'active', ''])(
    'finds the agent, not verified, when `status` is %j',
    async (status) => {
      answerWith(aimAgentAnswer({ status }));
      const lookup = await new AimClient(baseUrl).lookupAgent(AGENT);
      expect(lookup).toMatchObject({ outcome: 'found', identity: { agentId: AGENT, verified: false } });
    },
  );

  it.each([
    ['true', true],
    ['a number', 1],
    ['null', null],
    ['a list holding the word', [AIM_STATUS_VERIFIED]],
    ['an object', { value: AIM_STATUS_VERIFIED }],
  ])('finds the agent, not verified, when `status` is %s', async (_label, status) => {
    answerWith(aimAgentAnswer({ status }));
    const lookup = await new AimClient(baseUrl).lookupAgent(AGENT);
    expect(lookup).toMatchObject({ outcome: 'found', identity: { verified: false } });
  });

  it('finds the agent, not verified, when the answer has no `status` and no `verified`', async () => {
    answerWith(aimAgentAnswerWithout('status'));
    const lookup = await new AimClient(baseUrl).lookupAgent(AGENT);
    expect(lookup).toMatchObject({ outcome: 'found', identity: { verified: false } });
  });

  it('lets a `status` that is present decide alone, whatever a boolean `verified` says', async () => {
    const client = new AimClient(baseUrl, { cacheTtlMs: 0 });
    for (const status of ['pending', 'revoked', 7, null]) {
      answerWith(aimAgentAnswer({ status, verified: true }));
      expect(await client.lookupAgent(AGENT)).toMatchObject({ outcome: 'found', identity: { verified: false } });
    }
    answerWith(aimAgentAnswer({ verified: false }));
    expect(await client.lookupAgent(AGENT)).toMatchObject({ outcome: 'found', identity: { verified: true } });
  });

  it('reads a boolean `verified` when the answer has no `status`', async () => {
    const client = new AimClient(baseUrl, { cacheTtlMs: 0 });
    for (const [verified, read] of [[true, true], [false, false], ['true', false], [1, false]] as const) {
      answerWith({ ...aimAgentAnswerWithout('status'), verified });
      expect(await client.lookupAgent(AGENT)).toMatchObject({ outcome: 'found', identity: { verified: read } });
    }
  });

  it('reads `agentId` only when the answer has no `id`', async () => {
    const client = new AimClient(baseUrl, { cacheTtlMs: 0 });

    answerWith({ ...aimAgentAnswerWithout('id'), agentId: 'named-by-agent-id' });
    expect(await client.lookupAgent(AGENT)).toMatchObject({
      outcome: 'found',
      identity: { agentId: 'named-by-agent-id', verified: true },
    });

    answerWith(aimAgentAnswer({ agentId: 'named-by-agent-id' }));
    expect(await client.lookupAgent(AGENT)).toMatchObject({ outcome: 'found', identity: { agentId: AGENT } });
  });

  it.each([
    ['neither `id` nor `agentId`', () => aimAgentAnswerWithout('id')],
    ['an `id` that is a number', () => aimAgentAnswer({ id: 42 })],
    ['an `id` that is null', () => aimAgentAnswer({ id: null })],
    ['an empty `id`', () => aimAgentAnswer({ id: '' })],
    ['an `id` that is a number beside a string `agentId`', () => aimAgentAnswer({ id: 42, agentId: 'named-by-agent-id' })],
    ['an `agentId` that is a number and no `id`', () => ({ ...aimAgentAnswerWithout('id'), agentId: 42 })],
  ])('does not find an agent in an answer with %s, and caches nothing', async (_label, body) => {
    answerWith(body());
    const client = new AimClient(baseUrl);
    expect(await client.lookupAgent(AGENT)).toEqual({ outcome: 'unavailable' });
    expect(await client.getAgentIdentity(AGENT)).toBeUndefined();
    expect(client.cacheSize).toBe(0);
  });

  it('reads no capability when the server left `capabilities` out, and 0 for a trust score that is no number', async () => {
    answerWith({ ...aimAgentAnswerWithout('capabilities'), trustScore: '0.87' });
    expect(await new AimClient(baseUrl).lookupAgent(AGENT)).toEqual({
      outcome: 'found',
      identity: { agentId: AGENT, trustScore: 0, capabilities: [], verified: true },
    });
  });

  it('does not find an agent in an answer that repeats `status`', async () => {
    // Raw text: JSON.stringify cannot produce a repeated member. JSON.parse alone would keep
    // the last copy, the verified one.
    answerWith(`{"id":"${AGENT}","status":"pending","capabilities":[],"status":"${AIM_STATUS_VERIFIED}"}`);
    expect(await new AimClient(baseUrl).lookupAgent(AGENT)).toEqual({ outcome: 'unavailable' });
  });
});

describe('a grant decided on the answer of an AIM server', () => {
  const CTX: ResolutionContext = {
    agentId: AGENT,
    agentDid: 'did:opena2a:agent:acme/orders-reader',
    issuerDid: 'did:opena2a:authority:issuer.test',
    issuerChain: ['did:opena2a:authority:issuer.test'],
    trustLevel: 4,
    trustScore: 0.95,
    capabilities: ['orders:read'],
    oasbLevel: 'L2',
    signedCapabilities: true,
  };

  const POLICY = [
    {
      grant: 'grant://orders',
      match: { trustClass: 'orders:read', minTrustLevel: 3, oasbLevel: '>=L2' },
      resolve: {
        mode: 'exchange',
        providerId: 'orders-idp',
        scope: 'orders.read',
        audience: 'https://orders.example',
        ttlSeconds: 300,
      },
    },
  ];

  /** Run one grant against the stand-in AIM. Answers the grant's audit records and the downstream calls made. */
  async function grant(): Promise<{ ok: boolean; entries: AuditEntry[]; calls: number }> {
    const entries: AuditEntry[] = [];
    let calls = 0;
    const provider: CredentialProvider = {
      modes: ['exchange'],
      resolve: async () => ({
        token: crypto.randomBytes(16).toString('hex'),
        tokenType: 'Bearer',
        expiresInSeconds: 300,
      }),
    };
    const providers = new MapProviderRegistry();
    providers.register('orders-idp', provider);
    const verifier: AtxVerifier = { verify: () => ({ valid: true, context: CTX }) };
    const resolver = new GrantResolver({
      verifier,
      policy: new GrantPolicy(POLICY),
      providers,
      worker: new EphemeralWorker({
        deliversSalt: true,
        call: async () => {
          calls += 1;
          return { status: 200, body: { orders: [] } };
        },
      }),
      audit: { log: (entry: AuditEntry) => void entries.push(entry) } as unknown as AuditLogger,
      aimClient: new AimClient(baseUrl),
    });
    const outcome = await resolver.resolve({
      agentId: 'did:example:orders-reader',
      atx: {} as Atx,
      grant: 'grant://orders',
      operation: { method: 'GET', path: '/orders' },
    });
    return { ok: outcome.ok, entries, calls };
  }

  it('is granted for a verified agent', async () => {
    const { ok, entries, calls } = await grant();

    expect(lookups).toEqual([`/api/v1/agents/${AGENT}`]);
    expect(entries.map((e) => [e.result, e.reason])).toEqual([['allowed', 'resolved-exchange']]);
    expect(ok).toBe(true);
    expect(calls).toBe(1);
  });

  it.each([
    ['a pending agent', () => aimAgentAnswer({ status: 'pending' }), 'aim-agent-unverified'],
    ['a suspended agent', () => aimAgentAnswer({ status: 'suspended' }), 'aim-agent-unverified'],
    ['a revoked agent', () => aimAgentAnswer({ status: 'revoked' }), 'aim-agent-unverified'],
    ['a `status` of the wrong type', () => aimAgentAnswer({ status: true }), 'aim-agent-unverified'],
    ['an answer with no `status`', () => aimAgentAnswerWithout('status'), 'aim-agent-unverified'],
    ['an answer with neither `id` nor `agentId`', () => aimAgentAnswerWithout('id'), 'aim-lookup-unavailable'],
  ])('is denied for %s, and nothing is called downstream', async (_label, body, reason) => {
    answerWith(body());

    const { ok, entries, calls } = await grant();

    expect(lookups).toHaveLength(1);
    expect(entries.map((e) => [e.result, e.reason])).toEqual([['denied', reason]]);
    expect(ok).toBe(false);
    expect(calls).toBe(0);
  });

  it('is denied for an agent the server answers 404 for', async () => {
    answerWith({ error: 'Agent not found' }, 404);

    const { ok, entries, calls } = await grant();

    expect(entries.map((e) => [e.result, e.reason])).toEqual([['denied', 'aim-agent-unknown']]);
    expect(ok).toBe(false);
    expect(calls).toBe(0);
  });
});
