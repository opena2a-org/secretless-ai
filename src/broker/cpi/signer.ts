/**
 * The client assertion signer: where the exchange obtains the client assertion (RFC 7523 §2.2)
 * that authenticates the broker to a token endpoint.
 *
 * Code that needs a signature asks for the signed assertion and does not hold the key. The
 * holder of the key builds the header and the claims it is willing to sign, so a signer is never
 * handed bytes to sign blind: it takes a client id and an audience and returns a compact
 * assertion for them.
 *
 * The local key is the one form today. It signs with `mintClientAssertion`, so the bytes are
 * those the exchange sent before this seam existed. The method returns a promise so that a holder
 * of the key on another machine can answer later.
 */

import { mintClientAssertion, type BrokerSigningKey } from './assertion';

export interface ClientAssertionSigner {
  /**
   * A compact client assertion for `clientId` (its `iss` and `sub`), with `audience` (the token
   * endpoint URL) as its `aud`. A refusal is a rejected promise.
   */
  clientAssertion(clientId: string, audience: string): Promise<string>;
}

/**
 * The signer of a key the broker holds in memory. `nowSeconds` and `jti` exist only so a test
 * can fix the bytes; without them the defaults of `mintClientAssertion` apply. A refusal of
 * `mintClientAssertion` is the rejection of the promise, with the same text.
 */
export function localKeySigner(
  key: BrokerSigningKey,
  nowSeconds?: () => number,
  jti?: () => string,
): ClientAssertionSigner {
  return {
    async clientAssertion(clientId: string, audience: string): Promise<string> {
      return mintClientAssertion(key, clientId, audience, nowSeconds?.(), jti?.());
    },
  };
}
