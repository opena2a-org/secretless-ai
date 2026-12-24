/**
 * HTTPS token-exchange transport — the concrete wire for ExchangeProvider.
 *
 * Generic and vendor-free: POSTs `application/x-www-form-urlencoded` to any RFC 8693
 * token endpoint and parses the JSON response. Used by the grant file loader and by provider
 * adapters (see adapters/).
 */

import * as https from 'https';
import * as http from 'http';
import type { TokenExchangeRequest, TokenExchangeResponse, TokenExchangeTransport } from './exchange';

const REQUEST_TIMEOUT_MS = 5_000;
const MAX_RESPONSE_SIZE = 256 * 1024;

/** An `error` code as RFC 6749 §5.2 writes them; any other value is not kept. */
const ERROR_CODE = /^[a-z_]{1,64}$/;

/**
 * The token endpoint answered with a status outside 2xx.
 *
 * It keeps the status and the answer's `error` code, a closed token the operator can act on,
 * and nothing else of the answer: `error_description`, `error_uri` and the raw body are free
 * text from the endpoint, and are not stored, so no log or audit record can carry them.
 */
export class TokenExchangeRefusedError extends Error {
  readonly status: number;
  /** The answer's `error` member when it matches `^[a-z_]{1,64}$`, else undefined. */
  readonly errorCode: string | undefined;

  constructor(status: number, errorCode: string | undefined) {
    super(`token exchange failed (status ${status})`);
    this.name = 'TokenExchangeRefusedError';
    this.status = status;
    this.errorCode = errorCode;
  }
}

/** The `error` member of a refusal's body, when it is a code. Nothing else is read. */
function refusalCode(text: string): string | undefined {
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return undefined;
  const code: unknown = (body as Record<string, unknown>).error;
  return typeof code === 'string' && ERROR_CODE.test(code) ? code : undefined;
}

export class HttpsTokenExchangeTransport implements TokenExchangeTransport {
  exchange(req: TokenExchangeRequest): Promise<TokenExchangeResponse> {
    return new Promise((resolve, reject) => {
      const url = new URL(req.tokenEndpoint);
      const transport = url.protocol === 'http:' ? http : https;
      const body = new URLSearchParams(req.params).toString();

      const request = transport.request(
        {
          hostname: url.hostname,
          port: url.port || (url.protocol === 'http:' ? 80 : 443),
          path: url.pathname + url.search,
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Content-Length': Buffer.byteLength(body),
            Accept: 'application/json',
          },
          timeout: REQUEST_TIMEOUT_MS,
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_RESPONSE_SIZE) {
              res.destroy();
              reject(new Error('token endpoint response too large'));
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            const status = res.statusCode ?? 0;
            const text = Buffer.concat(chunks).toString('utf-8');
            if (status < 200 || status >= 300) {
              // Opaque to the caller chain: the code goes to the broker audit log, not the agent.
              reject(new TokenExchangeRefusedError(status, refusalCode(text)));
              return;
            }
            try {
              resolve(JSON.parse(text) as TokenExchangeResponse);
            } catch {
              reject(new Error('token endpoint returned non-JSON response'));
            }
          });
        },
      );

      request.on('error', (err) => reject(err));
      request.on('timeout', () => {
        request.destroy();
        reject(new Error('token exchange timed out'));
      });
      request.write(body);
      request.end();
    });
  }
}
