import { describe, it, expect } from 'vitest';
import type { ResolutionContext } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import { createOktaExchangeProvider, oktaExchangeAdapter } from './okta';
import { EXCHANGE_ADAPTERS } from './index';
import { generateBrokerSigningKey } from '../assertion';
import type { TokenExchangeRequest, TokenExchangeResponse, TokenExchangeTransport } from '../exchange';
import type { ResourceBinding } from '../types';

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

/** The token endpoint `createOktaExchangeProvider` sends its exchange to, for `options`. */
async function factoryEndpoint(options: { orgUrl: string; authorizationServerId?: string }): Promise<string> {
  let seen: TokenExchangeRequest | undefined;
  const transport: TokenExchangeTransport = {
    async exchange(req): Promise<TokenExchangeResponse> {
      seen = req;
      return { access_token: 'placeholder', token_type: 'Bearer', expires_in: 300 };
    },
  };
  const signingKey = generateBrokerSigningKey('https://broker.acme.example', 'broker-key-1');
  await createOktaExchangeProvider({ ...options, signingKey, transport }).resolve(CTX, BINDING);
  if (!seen) throw new Error('the provider sent no exchange');
  return seen.tokenEndpoint;
}

describe('the okta entry of EXCHANGE_ADAPTERS', () => {
  it('is the table entry for the name "okta"', () => {
    expect(EXCHANGE_ADAPTERS.get('okta')).toBe(oktaExchangeAdapter);
  });

  it.each([
    [{ orgUrl: 'https://acme.okta.com' }],
    [{ orgUrl: 'https://acme.okta.com/' }],
    [{ orgUrl: 'https://acme.okta.com', authorizationServerId: 'aus123' }],
    [{ orgUrl: 'https://acme.okta.com', authorizationServerId: 'default' }],
  ])('builds the endpoint createOktaExchangeProvider builds, for %o', async (options) => {
    expect(oktaExchangeAdapter.tokenEndpoint(options)).toBe(await factoryEndpoint(options));
  });

  it('builds the org and the custom authorization server endpoints', () => {
    expect(oktaExchangeAdapter.tokenEndpoint({ orgUrl: 'https://acme.okta.com' })).toBe(
      'https://acme.okta.com/oauth2/v1/token',
    );
    expect(
      oktaExchangeAdapter.tokenEndpoint({ orgUrl: 'https://acme.okta.com', authorizationServerId: 'aus123' }),
    ).toBe('https://acme.okta.com/oauth2/aus123/v1/token');
  });

  it('refuses an option it does not know, naming the option and not the vendor', () => {
    let message = '';
    try {
      oktaExchangeAdapter.tokenEndpoint({ orgUrl: 'https://acme.okta.com', domain: 'acme' });
    } catch (err) {
      message = (err as Error).message;
    }
    expect(message).toContain('unknown option "domain"');
    expect(message.toLowerCase()).not.toContain('okta');
  });

  it('refuses a missing or empty orgUrl and an authorization server id that is not one segment', () => {
    expect(() => oktaExchangeAdapter.tokenEndpoint({})).toThrow(/orgUrl/);
    expect(() => oktaExchangeAdapter.tokenEndpoint({ orgUrl: '' })).toThrow(/orgUrl/);
    expect(() => oktaExchangeAdapter.tokenEndpoint({ orgUrl: 42 })).toThrow(/orgUrl/);
    for (const authorizationServerId of ['', '../v1', 'aus/1', 'aus?x=1', 7]) {
      expect(() =>
        oktaExchangeAdapter.tokenEndpoint({ orgUrl: 'https://acme.okta.com', authorizationServerId }),
      ).toThrow(/authorizationServerId/);
    }
  });
});
