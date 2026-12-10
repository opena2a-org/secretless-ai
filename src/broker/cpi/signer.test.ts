/**
 * The client assertion signer: the seam through which the exchange obtains its client assertion
 * (RFC 7523 §2.2). The local key is its one form, and it gives the same bytes the exchange sent
 * before the seam existed.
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
  type BrokerSigningKey,
} from './assertion';
import { localKeySigner, type ClientAssertionSigner } from './signer';
import { publishedEdKey } from './conformance-vectors.test-support';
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

const CLIENT_ID = 'broker-client';
const ENDPOINT = 'https://idp.acme.example/token';
const FIXED_NOW = 1_000_000;
const FIXED_JTI = '00112233445566778899aabbccddeeff';

/**
 * The sha256, in hex, of the client assertion `mintClientAssertion` gave for the fixed inputs
 * above before the seam was added. The digest is pinned, not the assertion, so no token is kept
 * in the tree.
 */
const PINNED_SHA256 = [
  'a5183806ef7e6af8',
  '98e2b061f16850e4',
  '4fcc03b09abfdb01',
  '08f6a2e060b82e43',
].join('');

const NO_ASSERTION = /client assertion signer returned no assertion/;

class FakeTransport implements TokenExchangeTransport {
  requests: TokenExchangeRequest[] = [];
  get last(): TokenExchangeRequest | undefined {
    return this.requests[this.requests.length - 1];
  }
  async exchange(req: TokenExchangeRequest): Promise<TokenExchangeResponse> {
    this.requests.push(req);
    return { access_token: crypto.randomBytes(16).toString('hex'), token_type: 'Bearer', expires_in: 300 };
  }
}

/** A signer that records each call and answers with what it is given. */
class StubSigner implements ClientAssertionSigner {
  calls: Array<[string, string]> = [];
  constructor(private readonly answer: () => Promise<unknown>) {}
  clientAssertion(clientId: string, audience: string): Promise<string> {
    this.calls.push([clientId, audience]);
    return this.answer() as Promise<string>;
  }
}

function sha256(text: string): string {
  return crypto.createHash('sha256').update(text).digest('hex');
}

function decode(part: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf-8')) as Record<string, unknown>;
}

function verifies(jwt: string, key: BrokerSigningKey): boolean {
  const [h, p, s] = jwt.split('.');
  const pub = crypto.createPublicKey(key.privateKey);
  return crypto.verify(null, Buffer.from(`${h}.${p}`), pub, Buffer.from(s, 'base64url'));
}

const NINE_MEMBERS = [
  'grant_type',
  'subject_token',
  'subject_token_type',
  'scope',
  'audience',
  'requested_token_type',
  'client_id',
  'client_assertion_type',
  'client_assertion',
];

describe('ClientAssertionSigner', () => {
  it('the local signer gives the bytes the exchange sent before', async () => {
    const key = publishedEdKey();

    const minted = mintClientAssertion(key, CLIENT_ID, ENDPOINT, FIXED_NOW, FIXED_JTI);
    expect(sha256(minted)).toBe(PINNED_SHA256);

    const signer = localKeySigner(key, () => FIXED_NOW, () => FIXED_JTI);
    expect(sha256(await signer.clientAssertion(CLIENT_ID, ENDPOINT))).toBe(PINNED_SHA256);

    const transport = new FakeTransport();
    const provider = new ExchangeProvider(
      { tokenEndpoint: ENDPOINT, clientId: CLIENT_ID },
      key,
      transport,
      signer,
    );
    await provider.resolve(CTX, BINDING);
    expect(sha256(transport.last?.params.client_assertion ?? '')).toBe(PINNED_SHA256);
  });

  it('with no fourth argument the exchange signs with the key it was given', async () => {
    const key = generateBrokerSigningKey('https://broker.acme.example', 'broker-key-1');
    const transport = new FakeTransport();
    const provider = new ExchangeProvider({ tokenEndpoint: ENDPOINT, clientId: CLIENT_ID }, key, transport);

    await provider.resolve(CTX, BINDING);

    const params = transport.last?.params ?? {};
    expect(Object.keys(params)).toEqual(NINE_MEMBERS);
    expect(params.client_id).toBe(CLIENT_ID);
    expect(params.client_assertion_type).toBe(CLIENT_ASSERTION_TYPE_JWT_BEARER);

    const [h, p] = params.client_assertion.split('.');
    expect(decode(h)).toEqual({ alg: 'EdDSA', typ: 'JWT', kid: 'broker-key-1' });
    const claims = decode(p);
    expect(Object.keys(claims)).toEqual(['iss', 'sub', 'aud', 'iat', 'exp', 'jti']);
    expect(claims).toMatchObject({ iss: CLIENT_ID, sub: CLIENT_ID, aud: ENDPOINT });
    expect(claims.exp).toBe((claims.iat as number) + CLIENT_ASSERTION_TTL_SECONDS);
    expect(CLIENT_ASSERTION_TTL_SECONDS).toBe(60);
    expect(verifies(params.client_assertion, key)).toBe(true);
  });

  it('the exchange asks the signer it is given, once, and sends its answer', async () => {
    const key = generateBrokerSigningKey('https://broker.acme.example', 'broker-key-1');
    const marker = ['stub', 'client', 'assertion'].join('-');
    const stub = new StubSigner(async () => marker);
    const transport = new FakeTransport();
    const provider = new ExchangeProvider(
      { tokenEndpoint: ENDPOINT, clientId: CLIENT_ID },
      key,
      transport,
      stub,
    );

    await provider.resolve(CTX, BINDING);

    const params = transport.last?.params ?? {};
    expect(Object.keys(params)).toEqual(NINE_MEMBERS);
    expect(params.client_assertion).toBe(marker);
    expect(stub.calls).toEqual([[CLIENT_ID, ENDPOINT]]);

    // The subject token is still the broker assertion, signed by the provider's key.
    expect(params.subject_token.split('.')).toHaveLength(3);
    expect(decode(params.subject_token.split('.')[0])).toMatchObject({ kid: 'broker-key-1' });
    expect(decode(params.subject_token.split('.')[1]).iss).toBe('https://broker.acme.example');
    expect(verifies(params.subject_token, key)).toBe(true);
  });

  it('with no client id the signer is never asked', async () => {
    const key = generateBrokerSigningKey('https://broker.acme.example', 'broker-key-1');
    const stub = new StubSigner(async () => 'unused');
    const transport = new FakeTransport();
    const provider = new ExchangeProvider({ tokenEndpoint: ENDPOINT }, key, transport, stub);

    await provider.resolve(CTX, BINDING);

    expect(Object.keys(transport.last?.params ?? {})).toEqual(NINE_MEMBERS.slice(0, 6));
    expect(stub.calls).toEqual([]);
  });

  it('a signer that refuses stops the exchange before any request', async () => {
    const key = generateBrokerSigningKey('https://broker.acme.example', 'broker-key-1');
    const config = { tokenEndpoint: ENDPOINT, clientId: CLIENT_ID };

    const refusal = new Error('signer refused');
    const refusing = new FakeTransport();
    await expect(
      new ExchangeProvider(config, key, refusing, new StubSigner(async () => Promise.reject(refusal))).resolve(
        CTX,
        BINDING,
      ),
    ).rejects.toBe(refusal);
    expect(refusing.requests).toEqual([]);

    for (const answer of ['', undefined, null, 42, { assertion: 'x' }]) {
      const transport = new FakeTransport();
      const provider = new ExchangeProvider(config, key, transport, new StubSigner(async () => answer));
      await expect(provider.resolve(CTX, BINDING)).rejects.toThrow(NO_ASSERTION);
      expect(transport.requests).toEqual([]);
    }
  });

  it('the local signer refuses what the mint refuses', async () => {
    const key = generateBrokerSigningKey('https://broker.acme.example', 'broker-key-1');
    await expect(localKeySigner(key).clientAssertion('', ENDPOINT)).rejects.toThrow(/clientId/);
    await expect(localKeySigner(key).clientAssertion(CLIENT_ID, '')).rejects.toThrow(/audience/);
    await expect(
      localKeySigner(key, () => Date.now()).clientAssertion(CLIENT_ID, ENDPOINT),
    ).rejects.toThrow(/nowSeconds/);
  });
});
