/**
 * `broker check <id>`: does a provider of the grant file work, by the real answers.
 *
 * The check takes the steps the grant path takes once a grant is allowed (grant-resolver.ts):
 * the provider from the registry, the test that it supports the binding's mode, the exchange
 * through `provider.resolve`, and the credential's life held to the binding's TTL. Then it makes
 * one `GET` on a path of the binding's audience through the ephemeral worker, the way a grant
 * runs an operation. It prints `ok:` only when the exchange returned a token and the API
 * answered 2xx; any other outcome is one `failed:` line that says what to look at next.
 *
 * What a check is not:
 *   - It verifies no agent credential and evaluates no policy. Its context is a fixed stand-in
 *     for the least trusted agent the binding admits (see `checkContext`), so the provider sees
 *     what such a grant would send.
 *   - It changes nothing. Its one API call is a `GET`; it loads the grant file without writing
 *     (a missing assertion key is refused, not created), and it writes nothing to the broker's
 *     audit log, whose one writer is the daemon. The trace of a check is the provider's own log,
 *     which shows `CHECK_AGENT_DID` as the assertion's `sub`.
 *   - It needs no running broker, and the broker never runs it.
 *
 * Nothing of a token, an assertion or the API's answer other than its status is printed.
 */

import * as fs from 'fs';
import type { ResolutionContext } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import { loadGrantConfig, type GrantConfig } from './grant-config';
import type { GrantBinding } from './grant-policy';
import { capCredentialLife, type ScopedCredential } from './cpi/types';
import { TokenExchangeRefusedError } from './cpi/http-transport';
import { EphemeralWorker, HttpsDownstreamCaller, resolveDownstreamUrl } from './worker';
import { DEFAULT_GRANT_FILE } from './daemon';
import { escapeForDisplay } from '../display-safe';
import { EXIT_USAGE } from '../argv';

/**
 * The `sub` of every broker assertion a check sends: a made-up identifier that reads as a check
 * and is no agent's. A provider's log shows a check under it.
 */
export const CHECK_AGENT_DID = 'did:opena2a:agent:example/broker-check';

/** The path the check's `GET` is made on when no `--path` is given. */
export const DEFAULT_CHECK_PATH = '/';

export interface CheckOptions {
  /** The grant to check, when the provider resolves more than one. */
  grant?: string;
  /** The path of the binding's audience the `GET` is made on. Default: `/`. */
  path?: string;
  /** The grant file. Default: ~/.secretless-ai/broker-grants.json. */
  grantFile?: string;
  /** Where the `ok:` line goes. Default: console.log. */
  out?: (line: string) => void;
  /** Where a `failed:` line or a usage line goes. Default: console.error. */
  err?: (line: string) => void;
}

/**
 * The context a check resolves under, in place of a verified agent credential.
 *
 * The exchange reads three members of it (cpi/assertion.ts): `agentDid` as `sub`, `trustLevel`
 * and `issuerChain`. `agentDid` is `CHECK_AGENT_DID`; `trustLevel` is the lowest the binding
 * admits, its `match.minTrustLevel` or 0; `issuerChain` is empty, as no issuer vouched for the
 * check. The members the exchange does not read are set to claim nothing: no issuer, no
 * capability, a trust score of 0, capabilities not signed.
 */
export function checkContext(binding: GrantBinding): ResolutionContext {
  return {
    agentId: CHECK_AGENT_DID,
    agentDid: CHECK_AGENT_DID,
    issuerDid: '',
    issuerChain: [],
    trustLevel: binding.match.minTrustLevel ?? 0,
    trustScore: 0,
    capabilities: [],
    signedCapabilities: false,
  };
}

/** Why a system could not be reached, from a Node network error, in a few fixed words. */
function unreachableReason(err: unknown): string | undefined {
  if (!(err instanceof Error)) return undefined;
  if (/timed out/.test(err.message)) return 'timeout';
  const code = (err as NodeJS.ErrnoException).code;
  switch (code) {
    case 'ECONNREFUSED': return 'connection refused';
    case 'ECONNRESET': return 'connection reset';
    case 'ETIMEDOUT': return 'timeout';
    case 'ENOTFOUND':
    case 'EAI_AGAIN': return 'host not found';
    case 'EHOSTUNREACH':
    case 'ENETUNREACH': return 'no route to host';
    default:
      // A TLS failure is named by its code, such as CERT_HAS_EXPIRED: a closed token.
      return typeof code === 'string' && /^[A-Z0-9_]{1,64}$/.test(code) ? code : undefined;
  }
}

/** The text of an error of this build's own code, for a line. */
function messageOf(err: unknown): string {
  return escapeForDisplay(err instanceof Error ? err.message : String(err));
}

/**
 * Check one provider of the grant file against the real token endpoint and API. Returns 0 when
 * both answered well, 1 when either did not, and EXIT_USAGE when the arguments name no single
 * binding or a path off the audience's origin; then no request is made.
 */
export async function runCheck(providerId: string, options: CheckOptions = {}): Promise<number> {
  const out = options.out ?? ((line: string) => console.log(line));
  const err = options.err ?? ((line: string) => console.error(line));
  const grantFile = options.grantFile ?? DEFAULT_GRANT_FILE;
  const checkPath = options.path ?? DEFAULT_CHECK_PATH;
  const id = escapeForDisplay(providerId);

  if (!fs.existsSync(grantFile)) {
    err(
      `  Grant file ${escapeForDisplay(grantFile)} does not exist. Name the grant file that ` +
      'holds the provider: --grant-file <path>',
    );
    return EXIT_USAGE;
  }

  let config: GrantConfig;
  try {
    config = await loadGrantConfig(grantFile, { readOnly: true });
  } catch (e) {
    err(`  ${messageOf(e)}`);
    return 1;
  }

  // 1. The binding: the one the provider resolves, or the one --grant names.
  const provider = config.providers.get(providerId);
  if (provider === undefined) {
    err(
      `  ${escapeForDisplay(grantFile)} has no provider "${id}" under providers. Give the id ` +
      'of a provider the grant file holds: broker check <id>',
    );
    return EXIT_USAGE;
  }
  const bindings = config.policy.bindingsFor(providerId);
  const names = bindings.map((b) => escapeForDisplay(b.grant)).join(', ');
  let binding: GrantBinding | undefined;
  if (options.grant !== undefined) {
    binding = bindings.find((b) => b.grant === options.grant);
    if (binding === undefined) {
      err(
        `  No binding of ${id} is ${escapeForDisplay(options.grant)}. ` +
        (bindings.length === 0
          ? `No binding resolves through ${id}; add one to the grant file to check it.`
          : `Give one of its grants: --grant ${names}`),
      );
      return EXIT_USAGE;
    }
  } else if (bindings.length === 0) {
    err(
      `  No binding resolves through ${id}. A check takes its scope and audience from one: ` +
      'add a binding with this providerId to the grant file.',
    );
    return EXIT_USAGE;
  } else if (bindings.length > 1) {
    err(`  ${id} resolves ${bindings.length} grants: ${names}. Give the one to check: --grant <grant://name>`);
    return EXIT_USAGE;
  } else {
    binding = bindings[0];
  }

  // 2. The path, pinned to the audience's origin before any request, so no token is asked for
  //    a request that will not be made.
  const audience = escapeForDisplay(binding.resolve.audience);
  try {
    new URL(binding.resolve.audience);
  } catch {
    err(`  failed: the audience of ${escapeForDisplay(binding.grant)}, ${audience}, is not a URL. Write it as the API's origin, such as https://api.example.com.`);
    return 1;
  }
  try {
    resolveDownstreamUrl(binding.resolve.audience, checkPath);
  } catch {
    err(
      `  --path ${escapeForDisplay(checkPath)} is not a path on ${audience}. Give a path that ` +
      'starts with one /, such as --path /orders',
    );
    return EXIT_USAGE;
  }

  // 3. The steps of the grant path after a grant is allowed.
  if (!provider.modes.includes(binding.resolve.mode)) {
    err(
      `  failed: ${id} does not support the mode "${binding.resolve.mode}" of ` +
      `${escapeForDisplay(binding.grant)}. Set the binding's resolve.mode to one the provider has.`,
    );
    return 1;
  }
  const endpoint = escapeForDisplay(config.tokenEndpoints.get(providerId) ?? 'its token endpoint');
  let confined: ScopedCredential;
  try {
    const cred = await provider.resolve(checkContext(binding), {
      ...binding.resolve,
      trustClass: binding.match.trustClass,
    });
    if (!cred || typeof cred !== 'object' || typeof cred.token !== 'string' || cred.token === '') {
      err(`  failed: ${id} answered the exchange with no token. Look in the provider's log for the request of ${CHECK_AGENT_DID}.`);
      return 1;
    }
    const { token, tokenType, expiresInSeconds: stated, ...added } = cred;
    confined = {
      ...added,
      token,
      tokenType,
      expiresInSeconds: capCredentialLife(stated, binding.resolve.ttlSeconds),
    };
  } catch (e) {
    err(`  failed: ${exchangeFailure(e, id, endpoint, binding, config.assertionIssuer)}`);
    return 1;
  }

  // 4. One GET through the worker, which pins the request to the audience's origin again.
  let status: number;
  try {
    const worker = new EphemeralWorker(new HttpsDownstreamCaller());
    ({ status } = await worker.run(binding.resolve, confined, { method: 'GET', path: checkPath }));
  } catch (e) {
    const why = unreachableReason(e) ?? messageOf(e);
    err(
      `  failed: ${id} issued a token, and ${audience} could not be reached (${why}). Check ` +
      'that the audience is the API\'s origin and that this machine can reach it.',
    );
    return 1;
  }
  if (status < 200 || status > 299) {
    err(
      `  failed: ${audience} answered ${status} to the issued token. Check that the audience ` +
      `${audience} and the scope "${escapeForDisplay(binding.resolve.scope)}" are the ones this API accepts.`,
    );
    return 1;
  }

  out(
    `  ok: ${id} exchanged the broker assertion for a token (expires in ` +
    `${confined.expiresInSeconds} s), and ${audience} answered ${status}. The provider's log ` +
    `shows this check as ${CHECK_AGENT_DID}.`,
  );
  return 0;
}

/** The `failed:` line, without its prefix, for an exchange that returned no credential. */
function exchangeFailure(
  e: unknown,
  id: string,
  endpoint: string,
  binding: GrantBinding,
  issuer: string,
): string {
  if (e instanceof TokenExchangeRefusedError) {
    switch (e.errorCode) {
      case 'invalid_client':
        return `${id} refused the client (invalid_client). Check the provider's clientId in the ` +
          'grant file and the key registered with the provider for that client.';
      case 'invalid_grant':
        return `${id} refused the broker assertion (invalid_grant). Check that the provider ` +
          `trusts the issuer ${escapeForDisplay(issuer)}, accepts the audience ` +
          `${escapeForDisplay(binding.resolve.audience)}, and that this machine's clock is right.`;
      case 'invalid_scope':
        return `${id} refused the scope (invalid_scope). Check that the binding's scope ` +
          `"${escapeForDisplay(binding.resolve.scope)}" is one the provider grants this client.`;
      default: {
        const code = e.errorCode === undefined ? '' : `, ${e.errorCode}`;
        return `${id} refused the exchange (status ${e.status}${code}). Look in the provider's ` +
          `log for the request of ${CHECK_AGENT_DID}.`;
      }
    }
  }
  const unreachable = unreachableReason(e);
  if (unreachable !== undefined) {
    return `${id} could not be reached at ${endpoint} (${unreachable}). Check the token ` +
      'endpoint in the grant file and that this machine can reach it.';
  }
  return `${id} gave no token at ${endpoint} (${messageOf(e)}). Look in the provider's log ` +
    `for the request of ${CHECK_AGENT_DID}.`;
}
