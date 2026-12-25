/**
 * Exchange mode — AAP §5.3. A profile of OAuth 2.0 Token Exchange (RFC 8693).
 *
 * The broker mints a broker assertion from the verified ATX (§11), then performs a
 * token exchange against the downstream authorization server to obtain a SCOPED bearer
 * token for the requested resource. The broker holds no standing secret to the backend —
 * only its one rotating signing key.
 *
 * This module is the reusable CORE. It is vendor-free: the token endpoint and the wire
 * transport are injected by configuration or by a thin provider adapter (see adapters/). A
 * vendor name appearing in this file would be a bug against AAP Principle 4.
 */

import * as crypto from 'crypto';
import type { ResolutionContext } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import {
  capCredentialLife,
  type CredentialProvider,
  type CpiMode,
  type ResourceBinding,
  type ScopedCredential,
} from './types';
import { mintBrokerAssertion, type BrokerSigningKey } from './assertion';
import { localKeySigner, type ClientAssertionSigner } from './signer';

export const TOKEN_EXCHANGE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';
export const SUBJECT_TOKEN_TYPE_JWT = 'urn:ietf:params:oauth:token-type:jwt';
export const REQUESTED_TOKEN_TYPE_ACCESS = 'urn:ietf:params:oauth:token-type:access_token';
/** The client assertion type of a JWT that authenticates the client (RFC 7523 §2.2). */
export const CLIENT_ASSERTION_TYPE_JWT_BEARER =
  'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

/** A single RFC 8693 token-exchange call. */
export interface TokenExchangeRequest {
  tokenEndpoint: string;
  /** Form-encoded parameters per RFC 8693 §2.1. */
  params: Record<string, string>;
}

/** The downstream authorization server's response (RFC 8693 §2.2.1). */
export interface TokenExchangeResponse {
  access_token: string;
  token_type?: string;
  expires_in?: number;
  issued_token_type?: string;
  scope?: string;
}

/** Pluggable transport so the core never depends on a concrete HTTP client or vendor. */
export interface TokenExchangeTransport {
  exchange(req: TokenExchangeRequest): Promise<TokenExchangeResponse>;
}

export interface ExchangeProviderConfig {
  /** Token endpoint of the downstream authorization server (from the adapter; config only). */
  tokenEndpoint: string;
  /** Subject token type for the minted broker assertion. */
  subjectTokenType?: string;
  /** Requested downstream token type. */
  requestedTokenType?: string;
  /**
   * The client id the token endpoint registered for the broker. With it, each exchange
   * authenticates the broker as that client with a client assertion signed by the broker key
   * (RFC 7523 §2.2). Without it, the exchange carries no client authentication.
   */
  clientId?: string;
}

export class ExchangeProvider implements CredentialProvider {
  readonly modes: ReadonlyArray<CpiMode> = ['exchange'];

  constructor(
    private readonly config: ExchangeProviderConfig,
    private readonly signingKey: BrokerSigningKey,
    private readonly transport: TokenExchangeTransport,
    /** Signs the client assertion. By default, the signing key above. */
    private readonly clientSigner: ClientAssertionSigner = localKeySigner(signingKey),
  ) {}

  async resolve(ctx: ResolutionContext, binding: ResourceBinding): Promise<ScopedCredential> {
    // Each member is read once, into a copy this call owns, and the copy is what is minted, sent
    // and reported. The caller's object can change while the token exchange is in flight, and
    // the TTL that caps the reported life in step 3 has to be the one the mint checked in step 1,
    // not whatever the object holds afterwards.
    const bound: ResourceBinding = {
      mode: binding.mode,
      providerId: binding.providerId,
      scope: binding.scope,
      audience: binding.audience,
      ttlSeconds: binding.ttlSeconds,
      trustClass: binding.trustClass,
    };
    if (bound.mode !== 'exchange') {
      throw new Error(`ExchangeProvider received non-exchange binding (${bound.mode})`);
    }

    // 1. Mint the broker assertion from verified ATX claims (never from agent input). Its `jti`
    //    (16 random bytes, lowercase hex: AAP §8.1) is drawn here so the credential can report it.
    const cgtJti = crypto.randomBytes(16).toString('hex');
    const assertion = mintBrokerAssertion(ctx, bound, this.signingKey, undefined, cgtJti);

    // 2. RFC 8693 token exchange for a scoped downstream token.
    const params: Record<string, string> = {
      grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
      subject_token: assertion,
      subject_token_type: this.config.subjectTokenType ?? SUBJECT_TOKEN_TYPE_JWT,
      scope: bound.scope,
      audience: bound.audience,
      requested_token_type: this.config.requestedTokenType ?? REQUESTED_TOKEN_TYPE_ACCESS,
    };
    // Client authentication, only when the provider is configured with a client id: without
    // one the form stays the six members above. The assertion's audience is the endpoint it
    // is sent to.
    const clientId = this.config.clientId;
    if (clientId !== undefined) {
      const clientAssertion: unknown = await this.clientSigner.clientAssertion(
        clientId,
        this.config.tokenEndpoint,
      );
      if (typeof clientAssertion !== 'string' || clientAssertion.length === 0) {
        throw new Error('token exchange: the client assertion signer returned no assertion');
      }
      params.client_id = clientId;
      params.client_assertion_type = CLIENT_ASSERTION_TYPE_JWT_BEARER;
      params.client_assertion = clientAssertion;
    }

    const res = await this.transport.exchange({ tokenEndpoint: this.config.tokenEndpoint, params });
    if (!res || typeof res.access_token !== 'string' || res.access_token.length === 0) {
      throw new Error('token exchange returned no access_token');
    }

    // 3. Return a SCOPED credential. It is confined to the broker (§6.5) — the caller
    //    uses it in an ephemeral worker and returns only the operation result.
    //
    //    The binding's TTL is the operator's ceiling on the credential's life, and the
    //    server's `expires_in` (RFC 6749 §5.1) can only shorten it: a longer stated life, or a
    //    NaN, does not raise the ceiling, and a negative one reads as already expired.
    //    `bound.ttlSeconds` is the value the mint accepted, a whole number inside its range.
    return {
      token: res.access_token,
      tokenType: res.token_type ?? 'Bearer',
      expiresInSeconds: capCredentialLife(res.expires_in, bound.ttlSeconds),
      cgtJti,
    };
  }
}
