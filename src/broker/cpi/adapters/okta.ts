/**
 * Okta provider adapter — the FIRST conformance test for Exchange mode (AAP §13/§14).
 *
 * This directory is the ONLY place in the broker permitted to name a vendor. AAP Principle 4
 * says no vendor or product name appears in any protocol structure or in the broker core;
 * vendors are configuration. This adapter confines everything Okta-specific (its
 * token-endpoint convention) to one thin file. If "Okta" leaks outside `cpi/adapters/`, it is
 * a bug (src/broker/vendor-names.test.ts looks for it).
 *
 * Build to the standard, not to Okta: the adapter only knows how to construct an Okta token
 * endpoint URL. The actual RFC 8693 flow lives in the vendor-free ExchangeProvider, so the
 * Assume path against a cloud STS becomes a second adapter consuming the same broker assertion.
 *
 * Two ways in: the grant file names this adapter (`"adapter": "okta"`) and the loader asks
 * `oktaExchangeAdapter` for the token endpoint, and code calls `createOktaExchangeProvider`.
 */

import { ExchangeProvider, type ExchangeProviderConfig, type TokenExchangeTransport } from '../exchange';
import { HttpsTokenExchangeTransport } from '../http-transport';
import type { BrokerSigningKey } from '../assertion';
import type { ExchangeAdapter } from './types';

export interface OktaAdapterOptions {
  /** Okta org base URL, e.g. "https://example.okta.com". */
  orgUrl: string;
  /** Custom authorization server id; omit for the org authorization server. */
  authorizationServerId?: string;
  /** The broker's IdP signing key (Okta is configured once to trust its public half). */
  signingKey: BrokerSigningKey;
  /** Override the wire transport (tests inject a fake). */
  transport?: TokenExchangeTransport;
}

/** Okta token-endpoint convention. The only Okta-specific knowledge in the codebase. */
function oktaTokenEndpoint(orgUrl: string, authorizationServerId?: string): string {
  const base = orgUrl.replace(/\/+$/, '');
  return authorizationServerId
    ? `${base}/oauth2/${authorizationServerId}/v1/token`
    : `${base}/oauth2/v1/token`;
}

/** Construct an Exchange provider backed by Okta. Returned as a generic CredentialProvider. */
export function createOktaExchangeProvider(opts: OktaAdapterOptions): ExchangeProvider {
  const config: ExchangeProviderConfig = {
    tokenEndpoint: oktaTokenEndpoint(opts.orgUrl, opts.authorizationServerId),
  };
  return new ExchangeProvider(
    config,
    opts.signingKey,
    opts.transport ?? new HttpsTokenExchangeTransport(),
  );
}

/** The options a grant file may give this adapter, under `adapterOptions`. */
const OPTION_NAMES = ['orgUrl', 'authorizationServerId'];

/**
 * An authorization server id, as it goes into the endpoint's path: one path segment of
 * letters, digits, `_` and `-`, so the value cannot add a segment, a query or a fragment.
 */
const AUTHORIZATION_SERVER_ID = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * The grant file's entry for this adapter. The error texts name the option and not the
 * vendor: the loader puts them into its own error, which is the core's text.
 */
export const oktaExchangeAdapter: ExchangeAdapter = {
  tokenEndpoint(options: Readonly<Record<string, unknown>>): string {
    for (const name of Object.keys(options)) {
      if (!OPTION_NAMES.includes(name)) {
        throw new Error(
          `unknown option "${name}". This adapter reads: ${OPTION_NAMES.join(', ')}.`,
        );
      }
    }
    const orgUrl = options.orgUrl;
    if (typeof orgUrl !== 'string' || orgUrl === '') {
      throw new Error('orgUrl must be the base URL of the organisation, as a non-empty string.');
    }
    const serverId = options.authorizationServerId;
    if (serverId !== undefined) {
      if (typeof serverId !== 'string' || !AUTHORIZATION_SERVER_ID.test(serverId)) {
        throw new Error(
          'authorizationServerId must be the id of a custom authorization server: letters, ' +
            'digits, "_" and "-". Omit it for the organisation authorization server.',
        );
      }
    }
    return oktaTokenEndpoint(orgUrl, serverId);
  },
};
