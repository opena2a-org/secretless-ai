/**
 * AIM integration client — verifies agent identity via AIM REST API.
 *
 * Checks agent capabilities, trust scores, and verification status against
 * the AIM server. Results are cached for 60 seconds to reduce API calls.
 *
 * The answer read is the one the AIM server gives for GET /api/v1/agents/:id: a flat object
 * with `id`, `status`, `trustScore` and `capabilities` among its members (`agentResponse` in
 * apps/backend/internal/interfaces/http/handlers/agent_handler.go of
 * opena2a-org/agent-identity-management, read at 98168fe). `parseAgentResponse` says which
 * members are read and how.
 *
 * Two ways to ask:
 * - `getAgentIdentity` answers an identity or undefined, never an error. `/resolve` uses it.
 * - `lookupAgent` tells "AIM knows the agent" from "AIM does not know it" (404) from "AIM gave no
 *   usable answer" (anything else). The grant path uses it and denies unless the agent was found.
 */

import * as http from 'http';
import * as https from 'https';
import type { AgentIdentity } from './types';
import { parseJsonRefusingDuplicates } from './strict-json';

/** Cache entry with TTL tracking. */
interface CacheEntry {
  identity: AgentIdentity;
  expiresAt: number;
}

/** Default cache TTL in milliseconds (60 seconds). */
const DEFAULT_CACHE_TTL_MS = 60_000;

/** Request timeout in milliseconds. */
const REQUEST_TIMEOUT_MS = 5_000;

/** Maximum response body size (1 MB). */
const MAX_RESPONSE_SIZE = 1024 * 1024;

/**
 * The outcome of an agent lookup.
 * - `found`: a 2xx answer whose body names the agent.
 * - `unknown`: AIM answered 404 for the agent.
 * - `unavailable`: no usable answer — no connection, a timeout, a 5xx, any other 4xx, a body over
 *   the size limit, a body that repeats a member, or a body that names no agent (no `id`, and
 *   no `agentId` in its place).
 */
export type AgentLookup =
  | { outcome: 'found'; identity: AgentIdentity }
  | { outcome: 'unknown' }
  | { outcome: 'unavailable' };

/** What one HTTP GET came back with. */
type HttpAnswer =
  | { kind: 'body'; value: Record<string, unknown> }
  | { kind: 'status'; status: number }
  | { kind: 'none' };

/** Callback invoked when AIM returns a 4xx response. */
export type AimErrorHandler = (info: { url: string; status: number }) => void;

export interface AimClientOptions {
  cacheTtlMs?: number;
  /** Bearer token sent as `Authorization: Bearer <token>` on every request. */
  authToken?: string;
  /** Called when AIM returns a 4xx response (e.g. 401, 403). For audit logging. */
  onAuthError?: AimErrorHandler;
}

export class AimClient {
  private readonly baseUrl: string;
  private readonly cache: Map<string, CacheEntry> = new Map();
  private readonly cacheTtlMs: number;
  private readonly authToken: string | undefined;
  private readonly onAuthError: AimErrorHandler | undefined;

  constructor(baseUrl: string, options?: AimClientOptions) {
    // Remove trailing slash
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.cacheTtlMs = options?.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
    this.authToken = options?.authToken;
    this.onAuthError = options?.onAuthError;
  }

  /**
   * Fetch agent identity from AIM.
   * Returns cached result if available and not expired.
   * Returns undefined if AIM is unreachable or the agent is not found.
   */
  async getAgentIdentity(agentId: string): Promise<AgentIdentity | undefined> {
    try {
      const lookup = await this.lookupAgent(agentId);
      return lookup.outcome === 'found' ? lookup.identity : undefined;
    } catch {
      // AIM unavailable — fail gracefully
      return undefined;
    }
  }

  /**
   * Look an agent up in AIM, telling a known agent from an unknown one from no usable answer.
   * Uses the same URL, headers, timeout, size limit and cache as `getAgentIdentity`; only a
   * `found` answer is cached. Never throws.
   */
  async lookupAgent(agentId: string): Promise<AgentLookup> {
    // Check cache first
    const cached = this.cache.get(agentId);
    if (cached && cached.expiresAt > Date.now()) {
      return { outcome: 'found', identity: cached.identity };
    }

    // Evict expired entry
    if (cached) {
      this.cache.delete(agentId);
    }

    let answer: HttpAnswer;
    try {
      const url = `${this.baseUrl}/api/v1/agents/${encodeURIComponent(agentId)}`;
      answer = await this.httpRequest(url);
    } catch {
      return { outcome: 'unavailable' };
    }

    if (answer.kind === 'status') {
      return answer.status === 404 ? { outcome: 'unknown' } : { outcome: 'unavailable' };
    }
    if (answer.kind !== 'body') return { outcome: 'unavailable' };

    // A 2xx body that is not a JSON object (null, an array, a scalar) names no agent.
    const identity = isRecord(answer.value) ? parseAgentResponse(answer.value) : undefined;
    if (!identity) return { outcome: 'unavailable' };

    // Cache the result
    this.cache.set(agentId, {
      identity,
      expiresAt: Date.now() + this.cacheTtlMs,
    });

    return { outcome: 'found', identity };
  }

  /**
   * Check if the AIM server is reachable.
   */
  async isAvailable(): Promise<boolean> {
    try {
      const url = `${this.baseUrl}/health`;
      const response = await this.httpRequest(url);
      return response.kind === 'body';
    } catch {
      return false;
    }
  }

  /**
   * Clear the identity cache.
   */
  clearCache(): void {
    this.cache.clear();
  }

  /**
   * Evict a specific agent from the cache.
   */
  evict(agentId: string): void {
    this.cache.delete(agentId);
  }

  /** Get the number of cached entries (for testing/status). */
  get cacheSize(): number {
    return this.cache.size;
  }

  /**
   * HTTP GET answering the parsed JSON body of a 2xx, the status of any other answer, or none
   * when there was no usable answer (no connection, a timeout, a body too large or refused).
   *
   * Sends `Authorization: Bearer <token>` when `authToken` is configured.
   * 4xx responses invoke `onAuthError` so the broker can audit auth failures
   * rather than silently dropping them.
   */
  private httpRequest(url: string): Promise<HttpAnswer> {
    return new Promise((resolve) => {
      const parsedUrl = new URL(url);
      const transport = parsedUrl.protocol === 'https:' ? https : http;

      const headers: Record<string, string> = {};
      if (this.authToken) {
        headers['Authorization'] = `Bearer ${this.authToken}`;
      }

      const req = transport.request(
        {
          hostname: parsedUrl.hostname,
          port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
          path: parsedUrl.pathname + parsedUrl.search,
          method: 'GET',
          headers,
          timeout: REQUEST_TIMEOUT_MS,
        },
        (res) => {
          const status = res.statusCode ?? 0;

          if (status >= 400 && status < 500) {
            res.resume();
            try { this.onAuthError?.({ url, status }); } catch { /* swallow */ }
            resolve({ kind: 'status', status });
            return;
          }

          if (status < 200 || status >= 300) {
            res.resume();
            resolve({ kind: 'status', status });
            return;
          }

          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_RESPONSE_SIZE) {
              res.destroy();
              resolve({ kind: 'none' });
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            // Scanned for a repeated member before JSON.parse can keep the
            // last copy: this body becomes the identity that trust-score and
            // capability constraints are judged against. A refused body is
            // read as no identity, which those constraints deny.
            const body = Buffer.concat(chunks).toString('utf-8');
            parseJsonRefusingDuplicates(body).then(
              (parsed) =>
                resolve(
                  parsed.ok
                    ? { kind: 'body', value: parsed.value as Record<string, unknown> }
                    : { kind: 'none' },
                ),
              () => resolve({ kind: 'none' }),
            );
          });
        },
      );

      req.on('error', () => resolve({ kind: 'none' }));
      req.on('timeout', () => {
        req.destroy();
        resolve({ kind: 'none' });
      });
      req.end();
    });
  }
}

/**
 * The `status` an AIM server gives a verified agent: `AgentStatusVerified` in the server's
 * domain package (apps/backend/internal/domain/agent.go:56 at 98168fe). Its other statuses are
 * `pending`, `suspended` and `revoked`.
 */
export const AIM_STATUS_VERIFIED = 'verified';

/**
 * Parse an AIM API agent response into an AgentIdentity.
 *
 * - The agent's id is `id`. `agentId` is read only when the body has no `id` member; an `id`
 *   that is not a non-empty string names no agent, whatever `agentId` holds.
 * - `verified` is true when `status` is `AIM_STATUS_VERIFIED`. When the body has no `status`
 *   member, it is true when `verified` is the boolean true. A `status` that is present decides
 *   alone: any other word, or a value that is not a string, is not verified, whatever
 *   `verified` holds.
 * - `trustScore` is a number, or 0. `capabilities` is the strings of a list, or none: the
 *   server leaves the member out when it did not read the agent's grants.
 */
function parseAgentResponse(data: Record<string, unknown>): AgentIdentity | undefined {
  const named = has(data, 'id') ? data.id : data.agentId;
  const agentId = typeof named === 'string' ? named : undefined;
  if (!agentId) return undefined;

  const trustScore = typeof data.trustScore === 'number' ? data.trustScore : 0;
  const capabilities = Array.isArray(data.capabilities)
    ? data.capabilities.filter((c): c is string => typeof c === 'string')
    : [];
  const verified = has(data, 'status') ? data.status === AIM_STATUS_VERIFIED : data.verified === true;

  return { agentId, trustScore, capabilities, verified };
}

/** Whether the object has the member itself, not one it inherits. */
function has(data: Record<string, unknown>, member: string): boolean {
  return Object.prototype.hasOwnProperty.call(data, member);
}

/** A JSON object (not null, not an array). */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
