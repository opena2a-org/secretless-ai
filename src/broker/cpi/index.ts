/**
 * Credential Provider Interface (CPI) — AAP §5 barrel.
 *
 * v1 implements Exchange; Retrieve and Assume are declared seams.
 */

export type {
  CpiMode,
  ResourceBinding,
  ScopedCredential,
  CredentialProvider,
  ProviderRegistry,
} from './types';

export {
  ExchangeProvider,
  TOKEN_EXCHANGE_GRANT_TYPE,
  SUBJECT_TOKEN_TYPE_JWT,
  REQUESTED_TOKEN_TYPE_ACCESS,
  CLIENT_ASSERTION_TYPE_JWT_BEARER,
  type ExchangeProviderConfig,
  type TokenExchangeRequest,
  type TokenExchangeResponse,
  type TokenExchangeTransport,
} from './exchange';

export { localKeySigner, type ClientAssertionSigner } from './signer';
export { HttpsTokenExchangeTransport, TokenExchangeRefusedError } from './http-transport';
export { EXCHANGE_ADAPTERS, type ExchangeAdapter } from './adapters';
export { MapProviderRegistry } from './registry';
export {
  mintBrokerAssertion,
  mintClientAssertion,
  CLIENT_ASSERTION_TTL_SECONDS,
  generateBrokerSigningKey,
  brokerPublicJwk,
  mintBrokerAssertionMlDsa65,
  mintHybridBrokerAssertion,
  generateBrokerPqcSigningKey,
  brokerPublicAkpJwk,
  type BrokerSigningKey,
  type BrokerPqcSigningKey,
  type PqcMintOptions,
  type JwsGeneralJson,
} from './assertion';

// Declared-but-not-implemented seams (v1).
export { RetrieveProvider } from './retrieve';
export { AssumeProvider } from './assume';
