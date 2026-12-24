/**
 * The `scopeCheck` constraint: a resolve is allowed only while the credential
 * holds no permission its stored baseline lacks.
 *
 * It was removed in 0.22.1 because it could not deny. So each denial here has
 * its control beside it: the same rule, credential and broker, allowed when the
 * one thing under test is right.
 */

import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';

const home = vi.hoisted(() => ({ dir: '' }));

// Baselines are stored under os.homedir(), resolved when the module loads, so
// the temporary home is created inside the mock factory, before that happens.
vi.mock('os', async () => {
  const actual = await vi.importActual<typeof import('os')>('os');
  const realFs = await vi.importActual<typeof import('fs')>('fs');
  const realPath = await vi.importActual<typeof import('path')>('path');
  home.dir = realFs.mkdtempSync(realPath.join(actual.tmpdir(), 'scope-check-'));
  return { ...actual, homedir: () => home.dir };
});

import { PolicyEngine } from './policy';
import { BrokerServer } from './server';
import type { CredentialResolver } from './resolver';
import type { AuditEntry, PolicyConstraints, PolicyRule } from './types';
import { SCOPE_LOOKUP_TIMEOUT_MS, resetBaseline, saveBaseline } from '../scope';
import type { ScopeLookup } from '../scope';

const NAME = 'VAULT_CRED';
const BASELINES_FILE = path.join(home.dir, '.secretless-ai', 'scope-baselines.json');

function rule(constraints: PolicyConstraints): PolicyRule {
  return { id: 'scoped', agentSelector: 'agent-*', credentialSelector: '*', constraints, effect: 'allow' };
}

function baseline(permissions: string[], provider = 'vault', credentialName = NAME): void {
  saveBaseline({ credentialName, provider, permissions, checkedAt: '2026-12-01T00:00:00Z' });
}

afterEach(() => {
  fs.rmSync(path.join(home.dir, '.secretless-ai'), { recursive: true, force: true });
});

afterAll(() => {
  fs.rmSync(home.dir, { recursive: true, force: true });
});

describe('PolicyEngine — scopeCheck', () => {
  function engine(constraints: PolicyConstraints = { scopeCheck: true }): PolicyEngine {
    const e = new PolicyEngine({ policyFile: '/nonexistent-by-design' });
    e.loadRules([rule(constraints)]);
    return e;
  }

  const found = (...permissions: string[]): ScopeLookup => ({ ok: true, provider: 'vault', permissions });

  function decide(lookup: ScopeLookup, name = NAME) {
    const e = engine();
    return e.applyScopeLookup(e.evaluate('agent-1', name), name, lookup);
  }

  it('evaluate() denies on this constraint alone, and says a lookup is awaited', () => {
    expect(engine({}).evaluate('agent-1', NAME).allowed).toBe(true);
    expect(engine().evaluate('agent-1', NAME)).toMatchObject({
      allowed: false, matchedRuleId: 'scoped', awaitsScopeLookup: true,
    });
  });

  it('allows a credential that holds what its baseline holds', () => {
    baseline(['a:read', 'b:read']);
    expect(decide(found('a:read', 'b:read'))).toEqual({
      allowed: true, matchedRuleId: 'scoped', reason: 'Allowed by rule "scoped"', code: 'rule-allow',
    });
  });

  it('allows a credential that has lost a permission', () => {
    baseline(['a:read', 'b:read']);
    expect(decide(found('a:read')).allowed).toBe(true);
  });

  it('denies a credential that gained a permission, and does not name it to the agent', () => {
    baseline(['a:read']);
    const result = decide(found('a:read', 'b:write'));
    expect(result).toMatchObject({ allowed: false, matchedRuleId: 'scoped', code: 'rule-scope-expanded' });
    expect(result.reason).not.toContain('b:write');
  });

  it('denies a gain that came with a loss of as many permissions', () => {
    baseline(['a:read']);
    expect(decide(found('b:write')).code).toBe('rule-scope-expanded');
  });

  it.each([
    ['failed', 'rule-scope-lookup-failed'],
    ['timed-out', 'rule-scope-lookup-timed-out'],
  ] as const)('denies when the lookup %s', (cause, code) => {
    baseline(['a:read']);
    expect(decide({ ok: false, cause })).toMatchObject({ allowed: false, code });
  });

  // An empty list has nothing to add to a missing baseline, so comparing the
  // two finds no expansion. The credential must be denied all the same.
  it.each([
    ['none is stored', () => {}],
    ['it is of another provider', () => baseline(['a:read'], 'aws')],
    ['the file cannot be parsed', () => {
      baseline(['a:read']);
      fs.writeFileSync(BASELINES_FILE, '{');
    }],
    ['it holds no permission list', () => {
      baseline(['a:read']);
      fs.writeFileSync(BASELINES_FILE, JSON.stringify({ baselines: { [NAME]: { provider: 'vault' } } }));
    }],
  ])('denies when there is no baseline to compare with: %s', (_label, arrange) => {
    arrange();
    expect(decide(found())).toMatchObject({ allowed: false, code: 'rule-scope-no-baseline' });
  });

  it('CONTROL: an empty list with an empty baseline is allowed', () => {
    baseline([]);
    expect(decide(found()).allowed).toBe(true);
  });

  it('does not take a member every object has for a baseline', () => {
    expect(decide(found(), 'constructor').code).toBe('rule-scope-no-baseline');
  });

  it('a lookup cannot turn another denial into an allow', () => {
    baseline(['a:read']);
    const e = engine({ scopeCheck: true, minTrustScore: 0.5 });
    const denied = e.evaluate('agent-1', NAME);
    expect(denied.awaitsScopeLookup).toBeUndefined();
    expect(e.applyScopeLookup(denied, NAME, found('a:read'))).toBe(denied);
  });

  it('a request past the rate limit awaits no lookup', () => {
    const e = engine({ scopeCheck: true, rateLimit: { maxPerMinute: 1 } });
    expect(e.evaluate('agent-1', NAME).awaitsScopeLookup).toBe(true);
    const second = e.evaluate('agent-1', NAME);
    expect(second.code).toBe('rule-rate-limit-exceeded');
    expect(second.awaitsScopeLookup).toBeUndefined();
  });

  it('loads scopeCheck: true from a policy file, and returns it from getRules()', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scope-check-policy-'));
    try {
      const policyFile = path.join(dir, 'p.json');
      fs.writeFileSync(policyFile, JSON.stringify({ rules: [rule({ scopeCheck: true })] }));
      const e = new PolicyEngine({ policyFile });
      expect(await e.loadPolicies()).toBe(1);
      expect(e.getRules()[0].constraints).toEqual({ scopeCheck: true });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('POST /resolve under a rule with scopeCheck', () => {
  // Shaped like a Vault token so the provider is detected; made here, so no
  // file holds one.
  const VALUE = ['hvs', 'x'.repeat(12)].join('.');
  const VAULT = 'http://vault.invalid:8200';

  let dir: string;
  let server: BrokerServer;
  let token: string;
  let constraints: PolicyConstraints;
  const vault = vi.fn();
  const resolveValue = vi.fn();

  /** Vault's answer for a token with these capabilities on the first probed path, and none elsewhere. */
  function vaultAnswers(capabilities: string[]): void {
    vault.mockImplementation(async (_url: string, init: { body: string }) => {
      const { paths } = JSON.parse(init.body) as { paths: string[] };
      const data = Object.fromEntries(paths.map((p, i) => [p, i === 0 ? capabilities : ['deny']]));
      return { ok: true, status: 200, json: async () => ({ data }) };
    });
  }

  async function start(): Promise<void> {
    const policyFile = path.join(dir, 'p.json');
    const tokenFile = path.join(dir, 't');
    fs.writeFileSync(policyFile, JSON.stringify({ rules: [rule(constraints)] }));
    server = new BrokerServer(
      { socketPath: path.join(dir, 'b.sock'), httpPort: 0, auditLog: path.join(dir, 'a.log'), tokenFile, policyFile },
      { resolver: { resolve: resolveValue } as unknown as CredentialResolver },
    );
    await server.start();
    token = fs.readFileSync(tokenFile, 'utf-8');
  }

  function resolve(): Promise<{ status: number; text: string }> {
    return new Promise((done, reject) => {
      const req = http.request(
        {
          socketPath: path.join(dir, 'b.sock'), path: '/resolve', method: 'POST',
          headers: { Authorization: `Bearer ${token}` },
        },
        (res) => {
          let text = '';
          res.on('data', (chunk) => { text += chunk; });
          res.on('end', () => done({ status: res.statusCode ?? 0, text }));
        },
      );
      req.on('error', reject);
      req.end(JSON.stringify({ agentId: 'agent-1', credentialName: NAME }));
    });
  }

  function lastRecord(): AuditEntry {
    const lines = fs.readFileSync(path.join(dir, 'a.log'), 'utf-8').trim().split('\n');
    return JSON.parse(lines[lines.length - 1]);
  }

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sck-'));
    constraints = { scopeCheck: true };
    vault.mockReset();
    resolveValue.mockReset().mockResolvedValue(VALUE);
    vi.stubGlobal('fetch', vault);
    vi.stubEnv('VAULT_ADDR', VAULT);
    baseline(['secret/data/*:read']);
  });

  afterEach(async () => {
    vi.useRealTimers();
    await server.stop();
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('serves the value while the credential holds what its baseline holds', async () => {
    vaultAnswers(['read']);
    await start();

    const answer = await resolve();
    expect(answer.status).toBe(200);
    expect(JSON.parse(answer.text)).toEqual({ value: VALUE });
    expect(lastRecord()).toMatchObject({ result: 'allowed', reason: 'rule-allow', policyId: 'scoped' });

    // Looked up with the value that was served, once.
    expect(vault).toHaveBeenCalledTimes(1);
    expect(vault.mock.calls[0][0]).toBe(`${VAULT}/v1/sys/capabilities-self`);
    expect(vault.mock.calls[0][1].headers['X-Vault-Token']).toBe(VALUE);
    expect(resolveValue).toHaveBeenCalledTimes(1);
  });

  it('looks up again on every resolve, so an expansion between two is denied', async () => {
    vaultAnswers(['read']);
    await start();
    expect((await resolve()).status).toBe(200);

    vaultAnswers(['read', 'delete']);
    const answer = await resolve();
    expect(answer.status).toBe(403);
    expect(answer.text).not.toContain(VALUE);
    expect(lastRecord()).toMatchObject({
      result: 'denied', reason: 'rule-scope-expanded', policyId: 'scoped', credentialName: NAME,
    });
  });

  it.each([
    ['the provider refuses', async () => ({ ok: false, status: 403, text: async () => '' })],
    ['the provider cannot be reached', async () => { throw new TypeError('fetch failed'); }],
    ['the provider answers in part', async () => ({
      ok: true, status: 200, json: async () => ({ data: { 'secret/data/*': ['read'] } }),
    })],
  ])('denies when %s', async (_label, answerWith) => {
    vault.mockImplementation(answerWith);
    await start();

    const answer = await resolve();
    expect(answer.status).toBe(403);
    expect(answer.text).not.toContain(VALUE);
    expect(vault).toHaveBeenCalledTimes(1);
    expect(lastRecord()).toMatchObject({ result: 'denied', reason: 'rule-scope-lookup-failed' });
  });

  it('denies when the provider does not answer within the time limit', async () => {
    // A request that never settles and ignores its abort signal.
    vault.mockImplementation(() => new Promise(() => {}));
    await start();

    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const pending = resolve();
    // Not vi.waitFor: with timers faked it advances them itself.
    while (vault.mock.calls.length === 0) await new Promise((next) => setImmediate(next));
    vi.advanceTimersByTime(SCOPE_LOOKUP_TIMEOUT_MS);

    const answer = await pending;
    expect(answer.status).toBe(403);
    expect(answer.text).not.toContain(VALUE);
    expect(lastRecord()).toMatchObject({ result: 'denied', reason: 'rule-scope-lookup-timed-out' });
  });

  it('denies a value whose provider cannot be told, and sends it nowhere', async () => {
    resolveValue.mockResolvedValue('plain text');
    await start();

    expect((await resolve()).status).toBe(403);
    expect(vault).not.toHaveBeenCalled();
    expect(lastRecord().reason).toBe('rule-scope-lookup-failed');
  });

  it('denies when no baseline is stored', async () => {
    resetBaseline(NAME);
    vaultAnswers([]);
    await start();

    expect((await resolve()).status).toBe(403);
    expect(lastRecord().reason).toBe('rule-scope-no-baseline');
  });

  it('answers 404 for a name the store does not hold, with no lookup', async () => {
    resolveValue.mockResolvedValue(undefined);
    await start();

    expect((await resolve()).status).toBe(404);
    expect(vault).not.toHaveBeenCalled();
    expect(lastRecord().reason).toBe('credential-not-found');
  });

  it('bounds the lookups of a denied credential by the rate limit', async () => {
    constraints = { scopeCheck: true, rateLimit: { maxPerMinute: 2 } };
    vaultAnswers(['read', 'delete']);
    await start();

    for (let i = 0; i < 4; i++) expect((await resolve()).status).toBe(403);
    expect(vault).toHaveBeenCalledTimes(2);
    expect(lastRecord().reason).toBe('rule-rate-limit-exceeded');
  });

  it('CONTROL: a rule without scopeCheck makes no lookup', async () => {
    constraints = {};
    await start();

    expect((await resolve()).status).toBe(200);
    expect(vault).not.toHaveBeenCalled();
  });
});
