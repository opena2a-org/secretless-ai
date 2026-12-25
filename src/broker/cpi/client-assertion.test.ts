/**
 * The client assertion: the broker authenticating itself to a token endpoint as an OAuth client
 * (RFC 7523 §2.2), signed with the broker key. Sent only when the provider has a client id.
 */

import { describe, it, expect } from 'vitest';
import * as crypto from 'crypto';
import type { ResolutionContext } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import {
  ExchangeProvider,
  CLIENT_ASSERTION_TYPE_JWT_BEARER,
  type TokenExchangeRequest,
  type TokenExchangeResponse,
  type TokenExchangeTransport,
} from './exchange';
import {
  generateBrokerSigningKey,
  mintClientAssertion,
  CLIENT_ASSERTION_TTL_SECONDS,
} from './assertion';
import type { ResourceBinding } from './types';

const CTX: ResolutionContext = {
  agentId: 'aim_orders_reader',
  agentDid: 'did:opena2a:agent:acme/orders-reader',
  issuerDid: 'did:opena2a:authority:opena2a.org',
  issuerChain: ['did:opena2a:authority:opena2a.org'],
  trustLevel: 4,
  trustScore: 0.95,
  capabilities: ['orders:read'],
  oasbLevel: 'L2',
  signedCapabilities: true,
};

const BINDING: ResourceBinding = {
  mode: 'exchange',
  providerId: 'orders-idp',
  scope: 'orders.read',
  audience: 'https://api.orders.internal',
  ttlSeconds: 300,
  trustClass: 'orders:read',
};

const ENDPOINT = 'https://idp.acme.example/token';

class FakeTransport implements TokenExchangeTransport {
  last?: TokenExchangeRequest;
  async exchange(req: TokenExchangeRequest): Promise<TokenExchangeResponse> {
    this.last = req;
    return { access_token: crypto.randomBytes(16).toString('hex'), token_type: 'Bearer', expires_in: 300 };
  }
}

function decode(part: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf-8')) as Record<string, unknown>;
}

describe('client assertion', () => {
  it('is added to the form, signed by the broker key, when a clientId is configured', async () => {
    const key = generateBrokerSigningKey('https://broker.acme.example', 'broker-key-1');
    const transport = new FakeTransport();
    const provider = new ExchangeProvider(
      { tokenEndpoint: ENDPOINT, clientId: 'broker-client' },
      key,
      transport,
    );
    const before = Math.floor(Date.now() / 1000);

    await provider.resolve(CTX, BINDING);

    const params = transport.last?.params ?? {};
    expect(Object.keys(params)).toEqual([
      'grant_type',
      'subject_token',
      'subject_token_type',
      'scope',
      'audience',
      'requested_token_type',
      'client_id',
      'client_assertion_type',
      'client_assertion',
    ]);
    expect(params.client_id).toBe('broker-client');
    expect(params.client_assertion_type).toBe(CLIENT_ASSERTION_TYPE_JWT_BEARER);
    expect(CLIENT_ASSERTION_TYPE_JWT_BEARER).toBe('urn:ietf:params:oauth:client-assertion-type:jwt-bearer');

    const [h, p, s] = params.client_assertion.split('.');
    const claims = decode(p);
    expect(decode(h)).toEqual({ alg: 'EdDSA', typ: 'JWT', kid: 'broker-key-1' });
    expect(Object.keys(claims)).toEqual(['iss', 'sub', 'aud', 'iat', 'exp', 'jti']);
    expect(claims).toMatchObject({ iss: 'broker-client', sub: 'broker-client', aud: ENDPOINT });
    expect(claims.iat as number).toBeGreaterThanOrEqual(before);
    expect(claims.exp).toBe((claims.iat as number) + CLIENT_ASSERTION_TTL_SECONDS);
    expect(claims.jti).toMatch(/^[0-9a-f]{32}$/);
    const pub = crypto.createPublicKey(key.privateKey);
    expect(crypto.verify(null, Buffer.from(`${h}.${p}`), pub, Buffer.from(s, 'base64url'))).toBe(true);

    // The subject token is the broker assertion, as without a client id.
    const subject = decode(params.subject_token.split('.')[1]);
    expect(subject.iss).toBe('https://broker.acme.example');
    expect(subject.aud).toBe(BINDING.audience);
  });

  it('lives 60 seconds and carries the time and jti it is given', () => {
    const key = generateBrokerSigningKey('https://broker.acme.example', 'broker-key-1');
    const jti = crypto.randomBytes(16).toString('hex');
    const jwt = mintClientAssertion(key, 'broker-client', ENDPOINT, 1_000_000, jti);
    expect(CLIENT_ASSERTION_TTL_SECONDS).toBe(60);
    expect(decode(jwt.split('.')[1])).toEqual({
      iss: 'broker-client',
      sub: 'broker-client',
      aud: ENDPOINT,
      iat: 1_000_000,
      exp: 1_000_060,
      jti,
    });
  });

  it('refuses an empty client id, an empty audience and a clock in milliseconds', () => {
    const key = generateBrokerSigningKey('https://broker.acme.example', 'broker-key-1');
    expect(() => mintClientAssertion(key, '', ENDPOINT)).toThrow(/clientId/);
    expect(() => mintClientAssertion(key, 'broker-client', '')).toThrow(/audience/);
    expect(() => mintClientAssertion(key, 'broker-client', ENDPOINT, Date.now())).toThrow(/nowSeconds/);
  });
});
