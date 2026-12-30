import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as http from 'http';
import { AimClient } from './aim-client';
import { aimAgentAnswer, aimAgentAnswerWithout } from './aim-answer.test-support';

describe('AimClient', () => {
  let server: http.Server;
  let baseUrl: string;
  let client: AimClient;

  // Test data: the AIM server's answer for a verified agent.
  const mockAgent = aimAgentAnswer({
    id: 'scanner-01',
    trustScore: 0.92,
    capabilities: ['scan', 'read-secrets'],
  });

  beforeEach(async () => {
    // Start a local HTTP server to mock AIM
    server = http.createServer((req, res) => {
      if (req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'healthy' }));
        return;
      }

      if (req.url === '/api/v1/agents/scanner-01') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(mockAgent));
        return;
      }

      if (req.url === '/api/v1/agents/unknown-agent') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Not found' }));
        return;
      }

      if (req.url === '/api/v1/agents/malformed-agent') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(aimAgentAnswerWithout('id')));
        return;
      }

      // Raw text: JSON.stringify cannot produce a repeated member.
      if (req.url === '/api/v1/agents/duplicate-agent') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          '{"id":"duplicate-agent","trustScore":0.1,"status":"pending",' +
          '"capabilities":[],"trustScore":0.99,"status":"verified"}',
        );
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });

    const addr = server.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}`;
    client = new AimClient(baseUrl, { cacheTtlMs: 1000 });
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  });

  describe('getAgentIdentity', () => {
    it('fetches agent identity from AIM', async () => {
      const identity = await client.getAgentIdentity('scanner-01');
      expect(identity).toBeDefined();
      expect(identity!.agentId).toBe('scanner-01');
      expect(identity!.trustScore).toBe(0.92);
      expect(identity!.capabilities).toContain('scan');
      expect(identity!.capabilities).toContain('read-secrets');
      expect(identity!.verified).toBe(true);
    });

    it('returns undefined for unknown agent', async () => {
      const identity = await client.getAgentIdentity('unknown-agent');
      expect(identity).toBeUndefined();
    });

    it('returns undefined for malformed response', async () => {
      const identity = await client.getAgentIdentity('malformed-agent');
      expect(identity).toBeUndefined();
    });

    it('returns no identity for a response that repeats a member name', async () => {
      // JSON.parse alone would keep the last copies: trustScore 0.99, status verified.
      const identity = await client.getAgentIdentity('duplicate-agent');
      expect(identity).toBeUndefined();
      expect(client.cacheSize).toBe(0);
    });

    it('returns undefined when server is unreachable', async () => {
      const offlineClient = new AimClient('http://127.0.0.1:1');
      const identity = await offlineClient.getAgentIdentity('any-agent');
      expect(identity).toBeUndefined();
    });
  });

  describe('caching', () => {
    it('caches agent identity', async () => {
      await client.getAgentIdentity('scanner-01');
      expect(client.cacheSize).toBe(1);

      // Second call should use cache (no network request)
      const identity = await client.getAgentIdentity('scanner-01');
      expect(identity).toBeDefined();
      expect(identity!.agentId).toBe('scanner-01');
    });

    it('evicts expired cache entries', async () => {
      const now = Date.now();
      vi.spyOn(Date, 'now').mockReturnValue(now);

      await client.getAgentIdentity('scanner-01');
      expect(client.cacheSize).toBe(1);

      // Advance time past TTL
      vi.spyOn(Date, 'now').mockReturnValue(now + 2000);

      // Should fetch again (cache expired)
      const identity = await client.getAgentIdentity('scanner-01');
      expect(identity).toBeDefined();
    });

    it('clears cache', async () => {
      await client.getAgentIdentity('scanner-01');
      expect(client.cacheSize).toBe(1);

      client.clearCache();
      expect(client.cacheSize).toBe(0);
    });

    it('evicts specific agent', async () => {
      await client.getAgentIdentity('scanner-01');
      expect(client.cacheSize).toBe(1);

      client.evict('scanner-01');
      expect(client.cacheSize).toBe(0);
    });

    it('does not cache failed lookups', async () => {
      await client.getAgentIdentity('unknown-agent');
      expect(client.cacheSize).toBe(0);
    });
  });

  describe('isAvailable', () => {
    it('returns true when server is reachable', async () => {
      const available = await client.isAvailable();
      expect(available).toBe(true);
    });

    it('returns false when server is unreachable', async () => {
      const offlineClient = new AimClient('http://127.0.0.1:1');
      const available = await offlineClient.isAvailable();
      expect(available).toBe(false);
    });
  });

  describe('trust score and capabilities', () => {
    it('returns numeric trust score', async () => {
      const identity = await client.getAgentIdentity('scanner-01');
      expect(typeof identity!.trustScore).toBe('number');
      expect(identity!.trustScore).toBeGreaterThanOrEqual(0);
      expect(identity!.trustScore).toBeLessThanOrEqual(1);
    });

    it('returns capabilities array', async () => {
      const identity = await client.getAgentIdentity('scanner-01');
      expect(Array.isArray(identity!.capabilities)).toBe(true);
      expect(identity!.capabilities.length).toBeGreaterThan(0);
    });
  });

  describe('URL handling', () => {
    it('strips trailing slashes from base URL', () => {
      const c = new AimClient('http://localhost:8080///');
      // Just verify construction does not throw
      expect(c).toBeDefined();
    });
  });
});

describe('AimClient auth', () => {
  let server: http.Server;
  let baseUrl: string;
  let observedAuthHeader: string | undefined;

  beforeEach(async () => {
    observedAuthHeader = undefined;
    server = http.createServer((req, res) => {
      observedAuthHeader = req.headers['authorization'] as string | undefined;

      if (req.url === '/api/v1/agents/authed-agent') {
        if (observedAuthHeader === 'Bearer good-token') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(aimAgentAnswer({ id: 'authed-agent', trustScore: 0.8, capabilities: [] })));
          return;
        }
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'No authentication token provided' }));
        return;
      }

      if (req.url === '/api/v1/agents/forbidden-agent') {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  });

  it('sends Authorization: Bearer when authToken is configured', async () => {
    const c = new AimClient(baseUrl, { authToken: 'good-token' });
    const identity = await c.getAgentIdentity('authed-agent');
    expect(identity).toBeDefined();
    expect(identity!.agentId).toBe('authed-agent');
    expect(observedAuthHeader).toBe('Bearer good-token');
  });

  it('omits Authorization header when authToken is not configured', async () => {
    const c = new AimClient(baseUrl);
    const identity = await c.getAgentIdentity('authed-agent');
    expect(identity).toBeUndefined(); // 401 because no auth
    expect(observedAuthHeader).toBeUndefined();
  });

  it('invokes onAuthError for 401 responses', async () => {
    const calls: Array<{ url: string; status: number }> = [];
    const c = new AimClient(baseUrl, {
      onAuthError: (info) => calls.push(info),
    });
    await c.getAgentIdentity('authed-agent');
    expect(calls).toHaveLength(1);
    expect(calls[0].status).toBe(401);
    expect(calls[0].url).toContain('/api/v1/agents/authed-agent');
  });

  it('invokes onAuthError for 403 responses', async () => {
    const calls: Array<{ url: string; status: number }> = [];
    const c = new AimClient(baseUrl, {
      authToken: 'bad-token',
      onAuthError: (info) => calls.push(info),
    });
    await c.getAgentIdentity('forbidden-agent');
    expect(calls).toHaveLength(1);
    expect(calls[0].status).toBe(403);
  });

  it('does not invoke onAuthError for network errors', async () => {
    const calls: Array<{ url: string; status: number }> = [];
    const offlineClient = new AimClient('http://127.0.0.1:1', {
      onAuthError: (info) => calls.push(info),
    });
    await offlineClient.getAgentIdentity('any-agent');
    expect(calls).toHaveLength(0);
  });
});

describe('AimClient lookupAgent', () => {
  let server: http.Server;
  let baseUrl: string;
  let requests: string[];
  /** Responses left open by the agent that never answers, ended after each test. */
  let held: http.ServerResponse[];

  /** What the stand-in sends for the known agent, and the identity the client reads from it. */
  const knownAnswer = aimAgentAnswer({ id: 'known-agent', trustScore: 0.7, capabilities: ['read'] });
  const known = { agentId: 'known-agent', trustScore: 0.7, capabilities: ['read'], verified: true };

  beforeEach(async () => {
    requests = [];
    held = [];
    server = http.createServer((req, res) => {
      requests.push(req.url ?? '');
      const send = (status: number, body: string) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(body);
      };
      switch (req.url) {
        case '/api/v1/agents/known-agent':
          return send(200, JSON.stringify(knownAnswer));
        // The old shape, kept because the client still reads `agentId` and `verified` from an answer without `id` and `status`.
        case '/api/v1/agents/old-shape-agent':
          return send(200, JSON.stringify(known));
        case '/api/v1/agents/unknown-agent':
          return send(404, JSON.stringify({ error: 'Not found' }));
        case '/api/v1/agents/down-agent':
          return send(503, JSON.stringify({ error: 'unavailable' }));
        case '/api/v1/agents/server-error-agent':
          return send(500, '');
        case '/api/v1/agents/unauthorized-agent':
          return send(401, JSON.stringify({ error: 'unauthorized' }));
        case '/api/v1/agents/forbidden-agent':
          return send(403, JSON.stringify({ error: 'forbidden' }));
        case '/api/v1/agents/limited-agent':
          return send(429, JSON.stringify({ error: 'slow down' }));
        case '/api/v1/agents/no-id-agent':
          return send(200, JSON.stringify(aimAgentAnswerWithout('id')));
        case '/api/v1/agents/null-agent':
          return send(200, 'null');
        case '/api/v1/agents/not-json-agent':
          return send(200, 'not json');
        // Raw text: JSON.stringify cannot produce a repeated member.
        case '/api/v1/agents/duplicate-agent':
          return send(200, '{"id":"duplicate-agent","status":"pending","status":"verified"}');
        case '/api/v1/agents/large-agent':
          return send(200, JSON.stringify(aimAgentAnswer({ id: 'large-agent', description: 'x'.repeat(1024 * 1024 + 1) })));
        case '/api/v1/agents/silent-agent':
          held.push(res);
          return;
        default:
          return send(404, '');
      }
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });

  afterEach(async () => {
    for (const res of held) res.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('answers found with the identity for a 2xx body that names the agent, and caches it', async () => {
    const client = new AimClient(baseUrl);
    expect(await client.lookupAgent('known-agent')).toEqual({ outcome: 'found', identity: known });
    expect(client.cacheSize).toBe(1);
    expect(await client.lookupAgent('known-agent')).toEqual({ outcome: 'found', identity: known });
    expect(requests).toEqual(['/api/v1/agents/known-agent']);
    // getAgentIdentity reads the same cache.
    expect(await client.getAgentIdentity('known-agent')).toEqual(known);
    expect(requests).toHaveLength(1);
  });

  it('answers found for an answer in the old shape, which names the agent by agentId and has no status', async () => {
    const client = new AimClient(baseUrl);
    expect(await client.lookupAgent('old-shape-agent')).toEqual({ outcome: 'found', identity: known });
  });

  it('answers unknown for a 404, and does not cache it', async () => {
    const client = new AimClient(baseUrl);
    expect(await client.lookupAgent('unknown-agent')).toEqual({ outcome: 'unknown' });
    expect(client.cacheSize).toBe(0);
    expect(await client.lookupAgent('unknown-agent')).toEqual({ outcome: 'unknown' });
    expect(requests).toHaveLength(2);
  });

  it.each([
    ['a 503', 'down-agent'],
    ['a 500', 'server-error-agent'],
    ['a 401', 'unauthorized-agent'],
    ['a 403', 'forbidden-agent'],
    ['a 429', 'limited-agent'],
    ['a 2xx body with no id and no agentId', 'no-id-agent'],
    ['a 2xx body that is not an object', 'null-agent'],
    ['a 2xx body that is not JSON', 'not-json-agent'],
    ['a 2xx body that repeats a member', 'duplicate-agent'],
    ['a 2xx body over the size limit', 'large-agent'],
  ])('answers unavailable for %s, and does not cache it', async (_label, agent) => {
    const client = new AimClient(baseUrl);
    expect(await client.lookupAgent(agent)).toEqual({ outcome: 'unavailable' });
    expect(client.cacheSize).toBe(0);
    expect(await client.lookupAgent(agent)).toEqual({ outcome: 'unavailable' });
    expect(requests).toEqual([`/api/v1/agents/${agent}`, `/api/v1/agents/${agent}`]);
    // getAgentIdentity answers as it always has: no identity.
    expect(await client.getAgentIdentity(agent)).toBeUndefined();
  });

  it('answers unavailable when nothing listens', async () => {
    const offline = new AimClient('http://127.0.0.1:1');
    expect(await offline.lookupAgent('any-agent')).toEqual({ outcome: 'unavailable' });
    expect(offline.cacheSize).toBe(0);
  });

  it('answers unavailable when AIM never answers', async () => {
    const client = new AimClient(baseUrl);
    expect(await client.lookupAgent('silent-agent')).toEqual({ outcome: 'unavailable' });
    expect(client.cacheSize).toBe(0);
  }, 15_000);

  it('still calls onAuthError for each 4xx, and for no other answer', async () => {
    const statuses: number[] = [];
    const client = new AimClient(baseUrl, { onAuthError: ({ status }) => statuses.push(status) });
    for (const agent of ['unauthorized-agent', 'forbidden-agent', 'unknown-agent', 'limited-agent', 'down-agent', 'known-agent']) {
      await client.lookupAgent(agent);
    }
    expect(statuses).toEqual([401, 403, 404, 429]);
  });

  it('sends the bearer token on a lookup', async () => {
    let seen: string | undefined;
    server.removeAllListeners('request');
    server.on('request', (req: http.IncomingMessage, res: http.ServerResponse) => {
      seen = req.headers.authorization;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(knownAnswer));
    });
    const token = `test-${Math.random().toString(36).slice(2)}`;
    const client = new AimClient(baseUrl, { authToken: token });
    expect((await client.lookupAgent('known-agent')).outcome).toBe('found');
    expect(seen === `Bearer ${token}`).toBe(true);
  });
});
