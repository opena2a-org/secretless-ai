import { describe, it, expect, beforeEach, vi, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { PolicyEngine, matchGlob, isWithinTimeWindow, KNOWN_RULE_KEYS, KNOWN_CONSTRAINT_KEYS, KNOWN_ENVELOPE_KEYS } from './policy';
import type { PolicyRule, AgentIdentity } from './types';

/**
 * A window that is closed at the hours the suite holds the clock at, and at the
 * first minutes of the day too. The window 00:00 to 00:01 was "closed" only
 * while the machine's clock was elsewhere: both ends count as inside, so it
 * was open for the first two minutes of every day.
 */
const CLOSED_TIMES = { start: '12:00', end: '12:01' };

/**
 * A test that needs a window closed sets the time. Only Date is faked, so
 * timers and file calls run as usual. The real clock returns after each test.
 */
function holdClockOutsideClosedWindow(): void {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(2026, 5, 1, 6, 0, 0));
  });
  afterEach(() => {
    vi.useRealTimers();
  });
}

describe('PolicyEngine', () => {
  let engine: PolicyEngine;

  beforeEach(() => {
    engine = new PolicyEngine();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('default deny', () => {
    it('denies all requests when no rules are loaded', () => {
      const result = engine.evaluate('any-agent', 'ANY_CREDENTIAL');
      expect(result.allowed).toBe(false);
      expect(result.matchedRuleId).toBe('');
      expect(result.reason).toContain('default deny');
    });
  });

  describe('allow rules', () => {
    it('allows matching agent and credential', () => {
      engine.loadRules([{
        id: 'allow-scanner',
        agentSelector: 'scanner-*',
        credentialSelector: 'GITHUB_TOKEN',
        constraints: {},
        effect: 'allow',
      }]);

      const result = engine.evaluate('scanner-01', 'GITHUB_TOKEN');
      expect(result.allowed).toBe(true);
      expect(result.matchedRuleId).toBe('allow-scanner');
    });

    it('denies non-matching agent', () => {
      engine.loadRules([{
        id: 'allow-scanner',
        agentSelector: 'scanner-*',
        credentialSelector: 'GITHUB_TOKEN',
        constraints: {},
        effect: 'allow',
      }]);

      const result = engine.evaluate('deploy-agent', 'GITHUB_TOKEN');
      expect(result.allowed).toBe(false);
    });

    it('denies non-matching credential', () => {
      engine.loadRules([{
        id: 'allow-scanner',
        agentSelector: 'scanner-*',
        credentialSelector: 'GITHUB_TOKEN',
        constraints: {},
        effect: 'allow',
      }]);

      const result = engine.evaluate('scanner-01', 'AWS_SECRET');
      expect(result.allowed).toBe(false);
    });

    it('uses wildcard * to match any value', () => {
      engine.loadRules([{
        id: 'allow-all',
        agentSelector: '*',
        credentialSelector: '*',
        constraints: {},
        effect: 'allow',
      }]);

      const result = engine.evaluate('any-agent', 'ANY_CRED');
      expect(result.allowed).toBe(true);
    });
  });

  describe('deny rules', () => {
    it('deny rules are evaluated before allow rules', () => {
      engine.loadRules([
        {
          id: 'allow-all',
          agentSelector: '*',
          credentialSelector: '*',
          constraints: {},
          effect: 'allow',
        },
        {
          id: 'deny-prod',
          agentSelector: '*',
          credentialSelector: 'PROD_*',
          constraints: {},
          effect: 'deny',
        },
      ]);

      const result = engine.evaluate('any-agent', 'PROD_DB_PASSWORD');
      expect(result.allowed).toBe(false);
      expect(result.matchedRuleId).toBe('deny-prod');
    });

    it('deny rules block even when listed after allow rules', () => {
      engine.loadRules([
        {
          id: 'allow-scanner',
          agentSelector: 'scanner-*',
          credentialSelector: '*',
          constraints: {},
          effect: 'allow',
        },
        {
          id: 'deny-aws',
          agentSelector: '*',
          credentialSelector: 'AWS_*',
          constraints: {},
          effect: 'deny',
        },
      ]);

      const result = engine.evaluate('scanner-01', 'AWS_SECRET_KEY');
      expect(result.allowed).toBe(false);
      expect(result.matchedRuleId).toBe('deny-aws');
    });
  });

  describe('constraints', () => {
    it('enforces rate limit', () => {
      engine.loadRules([{
        id: 'limited',
        agentSelector: '*',
        credentialSelector: '*',
        constraints: { rateLimit: { maxPerMinute: 2 } },
        effect: 'allow',
      }]);

      expect(engine.evaluate('agent', 'CRED').allowed).toBe(true);
      expect(engine.evaluate('agent', 'CRED').allowed).toBe(true);
      expect(engine.evaluate('agent', 'CRED').allowed).toBe(false);
    });

    it('enforces minimum trust score', () => {
      engine.loadRules([{
        id: 'trusted-only',
        agentSelector: '*',
        credentialSelector: '*',
        constraints: { minTrustScore: 0.8 },
        effect: 'allow',
      }]);

      const highTrust: AgentIdentity = {
        agentId: 'agent-1',
        trustScore: 0.95,
        capabilities: [],
        verified: true,
      };

      const lowTrust: AgentIdentity = {
        agentId: 'agent-2',
        trustScore: 0.5,
        capabilities: [],
        verified: true,
      };

      expect(engine.evaluate('agent-1', 'CRED', highTrust).allowed).toBe(true);
      expect(engine.evaluate('agent-2', 'CRED', lowTrust).allowed).toBe(false);
    });

    it('denies when trust score required but no identity', () => {
      engine.loadRules([{
        id: 'trusted-only',
        agentSelector: '*',
        credentialSelector: '*',
        constraints: { minTrustScore: 0.5 },
        effect: 'allow',
      }]);

      const result = engine.evaluate('agent-1', 'CRED');
      expect(result.allowed).toBe(false);
      expect(result.reason).toContain('no agent identity');
    });

    it('enforces required capability', () => {
      engine.loadRules([{
        id: 'cap-required',
        agentSelector: '*',
        credentialSelector: '*',
        constraints: { requireCapability: 'read-secrets' },
        effect: 'allow',
      }]);

      const withCap: AgentIdentity = {
        agentId: 'agent-1',
        trustScore: 0.9,
        capabilities: ['read-secrets', 'scan'],
        verified: true,
      };

      const withoutCap: AgentIdentity = {
        agentId: 'agent-2',
        trustScore: 0.9,
        capabilities: ['scan'],
        verified: true,
      };

      expect(engine.evaluate('agent-1', 'CRED', withCap).allowed).toBe(true);
      expect(engine.evaluate('agent-2', 'CRED', withoutCap).allowed).toBe(false);
    });

    it('denies when capability required but no identity', () => {
      engine.loadRules([{
        id: 'cap-required',
        agentSelector: '*',
        credentialSelector: '*',
        constraints: { requireCapability: 'deploy' },
        effect: 'allow',
      }]);

      const result = engine.evaluate('agent', 'CRED');
      expect(result.allowed).toBe(false);
      expect(result.reason).toContain('no agent identity');
    });

    it('enforces time window during business hours', () => {
      const now = new Date();
      // Set time to 12:00 (always within 09:00-17:00)
      vi.spyOn(Date.prototype, 'getHours').mockReturnValue(12);
      vi.spyOn(Date.prototype, 'getMinutes').mockReturnValue(0);

      engine.loadRules([{
        id: 'business-hours',
        agentSelector: '*',
        credentialSelector: '*',
        constraints: { timeWindow: { start: '09:00', end: '17:00' } },
        effect: 'allow',
      }]);

      expect(engine.evaluate('agent', 'CRED').allowed).toBe(true);
    });

    it('denies outside time window', () => {
      // Set time to 03:00 (outside 09:00-17:00)
      vi.spyOn(Date.prototype, 'getHours').mockReturnValue(3);
      vi.spyOn(Date.prototype, 'getMinutes').mockReturnValue(0);

      engine.loadRules([{
        id: 'business-hours',
        agentSelector: '*',
        credentialSelector: '*',
        constraints: { timeWindow: { start: '09:00', end: '17:00' } },
        effect: 'allow',
      }]);

      const result = engine.evaluate('agent', 'CRED');
      expect(result.allowed).toBe(false);
      expect(result.reason).toContain('Outside allowed time window');
    });
  });

  describe('loading from file', () => {
    let tmpDir: string;
    let policyFile: string;

    beforeEach(() => {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'broker-policy-test-'));
      policyFile = path.join(tmpDir, 'policies.json');
    });

    afterEach(() => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it('loads policies from a JSON file', async () => {
      const policies = {
        rules: [{
          id: 'test-rule',
          agentSelector: '*',
          credentialSelector: '*',
          constraints: {},
          effect: 'allow',
        }],
      };
      fs.writeFileSync(policyFile, JSON.stringify(policies));

      const fileEngine = new PolicyEngine({ policyFile });
      const count = await fileEngine.loadPolicies();
      expect(count).toBe(1);
      expect(fileEngine.evaluate('agent', 'CRED').allowed).toBe(true);
    });

    it('returns zero when policy file does not exist', async () => {
      const fileEngine = new PolicyEngine({ policyFile: path.join(tmpDir, 'nonexistent.json') });
      const count = await fileEngine.loadPolicies();
      expect(count).toBe(0);
    });

    it('throws on invalid policy file', async () => {
      fs.writeFileSync(policyFile, 'not json');
      const fileEngine = new PolicyEngine({ policyFile });
      await expect(fileEngine.loadPolicies()).rejects.toThrow('Failed to load policies');
    });

    it('loads policies from a bare JSON array', async () => {
      const policies = [{
        id: 'bare-rule',
        agentSelector: 'scanner-*',
        credentialSelector: 'GITHUB_TOKEN',
        constraints: {},
        effect: 'allow',
      }];
      fs.writeFileSync(policyFile, JSON.stringify(policies));

      const fileEngine = new PolicyEngine({ policyFile });
      const count = await fileEngine.loadPolicies();
      expect(count).toBe(1);
      expect(fileEngine.evaluate('scanner-01', 'GITHUB_TOKEN').allowed).toBe(true);
      expect(fileEngine.evaluate('deploy-agent', 'GITHUB_TOKEN').allowed).toBe(false);
    });

    it('throws on missing rules array', async () => {
      fs.writeFileSync(policyFile, JSON.stringify({ notRules: [] }));
      const fileEngine = new PolicyEngine({ policyFile });
      await expect(fileEngine.loadPolicies()).rejects.toThrow('must contain a "rules" array');
    });

    it('validates rule structure', async () => {
      fs.writeFileSync(policyFile, JSON.stringify({ rules: [{ invalid: true }] }));
      const fileEngine = new PolicyEngine({ policyFile });
      await expect(fileEngine.loadPolicies()).rejects.toThrow('non-empty "id"');
    });
  });

  describe('ruleCount and getRules', () => {
    it('reports zero rules when empty', () => {
      expect(engine.ruleCount).toBe(0);
    });

    it('reports correct rule count after loading', () => {
      engine.loadRules([
        { id: 'a', agentSelector: '*', credentialSelector: '*', constraints: {}, effect: 'allow' },
        { id: 'b', agentSelector: '*', credentialSelector: '*', constraints: {}, effect: 'deny' },
      ]);
      expect(engine.ruleCount).toBe(2);
    });

    it('returns a copy of rules', () => {
      const rules: PolicyRule[] = [
        { id: 'a', agentSelector: '*', credentialSelector: '*', constraints: {}, effect: 'allow' },
      ];
      engine.loadRules(rules);
      const returned = engine.getRules();
      expect(returned).toEqual(rules);
      // Verify it is a copy
      returned[0].id = 'modified';
      expect(engine.getRules()[0].id).toBe('a');
    });

    // The copy used to be shallow, so `constraints` was the object evaluate()
    // reads: deleting the trust floor from the returned rule allowed the agent.
    it('does not let a caller change a decision through the returned constraints', () => {
      engine.loadRules([
        { id: 'r1', agentSelector: '*', credentialSelector: '*', effect: 'allow', constraints: { minTrustScore: 999 } },
      ]);
      const agent: AgentIdentity = { agentId: 'a1', trustScore: 10, capabilities: [], verified: true };
      expect(engine.evaluate('a1', 'K', agent).allowed).toBe(false);

      const handed = engine.getRules();
      delete handed[0].constraints.minTrustScore;

      expect(engine.evaluate('a1', 'K', agent)).toMatchObject({
        allowed: false,
        reason: 'Trust score 10 below minimum 999',
      });
      expect(engine.getRules()[0].constraints).toEqual({ minTrustScore: 999 });
    });

    it('does not share nested constraint objects with the engine', () => {
      engine.loadRules([
        {
          id: 'r1', agentSelector: '*', credentialSelector: '*', effect: 'allow',
          constraints: { timeWindow: CLOSED_TIMES, rateLimit: { maxPerMinute: 1 } },
        },
      ]);
      const handed = engine.getRules();
      handed[0].constraints.timeWindow!.end = '23:59';
      handed[0].constraints.rateLimit!.maxPerMinute = 1000;

      expect(engine.getRules()[0].constraints).toEqual({
        timeWindow: CLOSED_TIMES,
        rateLimit: { maxPerMinute: 1 },
      });
    });
  });
});

describe('PolicyEngine.loadedFrom', () => {
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'policy-loaded-from-'));
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const RULE: PolicyRule = {
    id: 'allow-one',
    agentSelector: 'agent-*',
    credentialSelector: 'KEY_*',
    constraints: {},
    effect: 'allow',
  };

  it('is the file of the last load that read one, and null after an absent file or rules set in memory', async () => {
    const file = path.join(dir, 'policies.json');
    fs.writeFileSync(file, JSON.stringify({ version: 1, rules: [RULE] }));
    const engine = new PolicyEngine({ policyFile: file });
    expect(engine.loadedFrom).toBeNull();

    expect(await engine.loadPolicies()).toBe(1);
    expect(engine.loadedFrom).toBe(file);

    engine.loadRules([RULE]);
    expect(engine.loadedFrom).toBeNull();

    expect(await engine.loadPolicies()).toBe(1);
    fs.rmSync(file);
    expect(await engine.loadPolicies()).toBe(0);
    expect(engine.loadedFrom).toBeNull();
  });

  it('keeps the last good file when a reload is refused, as it keeps the last good rules', async () => {
    const file = path.join(dir, 'policies.json');
    fs.writeFileSync(file, JSON.stringify({ version: 1, rules: [RULE] }));
    const engine = new PolicyEngine({ policyFile: file });
    await engine.loadPolicies();

    fs.writeFileSync(file, '{');
    await expect(engine.loadPolicies()).rejects.toThrow('Failed to load policies from');

    expect(engine.ruleCount).toBe(1);
    expect(engine.loadedFrom).toBe(file);
  });
});

describe('matchGlob', () => {
  it('matches exact strings', () => {
    expect(matchGlob('scanner-01', 'scanner-01')).toBe(true);
    expect(matchGlob('scanner-01', 'scanner-02')).toBe(false);
  });

  it('matches * wildcard', () => {
    expect(matchGlob('scanner-*', 'scanner-01')).toBe(true);
    expect(matchGlob('scanner-*', 'scanner-abc')).toBe(true);
    expect(matchGlob('scanner-*', 'deploy-01')).toBe(false);
  });

  it('matches * as full wildcard', () => {
    expect(matchGlob('*', 'anything')).toBe(true);
    expect(matchGlob('*', '')).toBe(true);
  });

  it('matches ? single-char wildcard', () => {
    expect(matchGlob('agent-?', 'agent-1')).toBe(true);
    expect(matchGlob('agent-?', 'agent-12')).toBe(false);
  });

  it('handles multiple wildcards', () => {
    expect(matchGlob('*-*', 'scan-agent')).toBe(true);
    expect(matchGlob('*-*', 'standalone')).toBe(false);
  });

  it('escapes regex special characters', () => {
    expect(matchGlob('agent.v1', 'agent.v1')).toBe(true);
    expect(matchGlob('agent.v1', 'agentXv1')).toBe(false);
  });
});

describe('isWithinTimeWindow', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('returns true within normal window', () => {
    vi.spyOn(Date.prototype, 'getHours').mockReturnValue(12);
    vi.spyOn(Date.prototype, 'getMinutes').mockReturnValue(0);
    expect(isWithinTimeWindow('09:00', '17:00')).toBe(true);
  });

  it('returns false outside normal window', () => {
    vi.spyOn(Date.prototype, 'getHours').mockReturnValue(20);
    vi.spyOn(Date.prototype, 'getMinutes').mockReturnValue(0);
    expect(isWithinTimeWindow('09:00', '17:00')).toBe(false);
  });

  it('handles overnight window (before midnight)', () => {
    vi.spyOn(Date.prototype, 'getHours').mockReturnValue(23);
    vi.spyOn(Date.prototype, 'getMinutes').mockReturnValue(0);
    expect(isWithinTimeWindow('22:00', '06:00')).toBe(true);
  });

  it('handles overnight window (after midnight)', () => {
    vi.spyOn(Date.prototype, 'getHours').mockReturnValue(3);
    vi.spyOn(Date.prototype, 'getMinutes').mockReturnValue(0);
    expect(isWithinTimeWindow('22:00', '06:00')).toBe(true);
  });

  it('handles overnight window (outside)', () => {
    vi.spyOn(Date.prototype, 'getHours').mockReturnValue(12);
    vi.spyOn(Date.prototype, 'getMinutes').mockReturnValue(0);
    expect(isWithinTimeWindow('22:00', '06:00')).toBe(false);
  });

  it('includes boundary values', () => {
    vi.spyOn(Date.prototype, 'getHours').mockReturnValue(9);
    vi.spyOn(Date.prototype, 'getMinutes').mockReturnValue(0);
    expect(isWithinTimeWindow('09:00', '17:00')).toBe(true);

    vi.spyOn(Date.prototype, 'getHours').mockReturnValue(17);
    vi.spyOn(Date.prototype, 'getMinutes').mockReturnValue(0);
    expect(isWithinTimeWindow('09:00', '17:00')).toBe(true);
  });
});

/**
 * A constraint the engine cannot apply must REFUSE the rule, never widen it.
 *
 * Measured on 0.22.0 before this landed: each malformed shape below loaded as a
 * rule with `constraints: {}` and `evaluate()` returned
 * `{allowed: true, reason: 'Allowed by rule "r1"'}` — the restrictive half of
 * the operator's rule dropped, the permissive half kept, and `loadPolicies()`
 * reporting 1 so every status surface showed the policy as loaded.
 */
describe('PolicyEngine — an unappliable constraint refuses the rule', () => {
  holdClockOutsideClosedWindow();
  const tmpFiles: string[] = [];

  function policyFile(constraints: unknown): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'policy-'));
    const file = path.join(dir, 'p.json');
    fs.writeFileSync(
      file,
      JSON.stringify({
        rules: [
          {
            id: 'r1',
            agentSelector: '*',
            credentialSelector: '*',
            effect: 'allow',
            constraints,
          },
        ],
      }),
    );
    tmpFiles.push(file);
    return file;
  }

  afterEach(() => {
    for (const f of tmpFiles.splice(0)) {
      try {
        fs.rmSync(path.dirname(f), { recursive: true, force: true });
      } catch {
        /* best effort */
      }
    }
  });

  // Each row is a shape a YAML-to-JSON conversion, a templating layer or an
  // env-var substitution actually produces.
  const MALFORMED: Array<[string, unknown]> = [
    ['timeWindow as numbers', { timeWindow: { start: 0, end: 1 } }],
    ['timeWindow not "HH:MM"', { timeWindow: { start: '0:00', end: 'noon' } }],
    ['rateLimit as a numeric string', { rateLimit: { maxPerMinute: '1' } }],
    ['rateLimit zero', { rateLimit: { maxPerMinute: 0 } }],
    ['minTrustScore as a string', { minTrustScore: '80' }],
    ['requireCapability as a number', { requireCapability: 7 }],
    ['scopeCheck as a string', { scopeCheck: 'true' }],
    ['an unknown constraint key', { maxUses: 5 }],
    ['constraints as an array', ['timeWindow']],
  ];

  for (const [label, constraints] of MALFORMED) {
    it(`refuses to load: ${label}`, async () => {
      const e = new PolicyEngine({ policyFile: policyFile(constraints) });
      await expect(e.loadPolicies()).rejects.toThrow();
    });

    /**
     * The security property, asserted separately from the throw.
     *
     * A rule that cannot be applied must never end up granting. Checking the
     * throw alone would still pass if some later change caught the error and
     * carried on with a widened rule, which is exactly the shape being fixed.
     */
    it(`never grants after: ${label}`, async () => {
      const e = new PolicyEngine({ policyFile: policyFile(constraints) });
      try {
        await e.loadPolicies();
      } catch {
        /* refusing to load is the fix; the assertion below is the invariant */
      }
      expect(e.evaluate('agent-x', 'STRIPE_SECRET_KEY').allowed).toBe(false);
    });
  }

  it('still loads and still ENFORCES a well-formed constraint', async () => {
    // The negative direction: refusing malformed input must not have been
    // bought by refusing everything.
    const e = new PolicyEngine({ policyFile: policyFile({ timeWindow: CLOSED_TIMES }) });
    expect(await e.loadPolicies()).toBe(1);
    expect(e.getRules()[0].constraints).toEqual({ timeWindow: CLOSED_TIMES });
  });

  it('accepts a rule with no constraints at all', async () => {
    const e = new PolicyEngine({ policyFile: policyFile(undefined) });
    expect(await e.loadPolicies()).toBe(1);
  });
});

/**
 * A rule field we do not read is refused, not ignored.
 *
 * The sibling block above closes the same fail-open one level down: a
 * constraint whose VALUE we cannot type-match. This closes the container.
 * Misspelling `constraints` left `r.constraints` undefined, so the whole
 * constraint block never ran and the rule loaded as an unconstrained ALLOW,
 * while `loadPolicies()`, `getRules()` and `/health` all reported it loaded —
 * verbatim the failure mode the constraint-key fix was written for, still
 * reachable in the build that fixed it.
 */
describe('PolicyEngine — a rule field we do not read refuses the rule', () => {
  holdClockOutsideClosedWindow();
  const tmpDirs: string[] = [];

  function policyFileFor(rule: Record<string, unknown>): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'policy-toplevel-'));
    tmpDirs.push(dir);
    const file = path.join(dir, 'p.json');
    fs.writeFileSync(file, JSON.stringify({ rules: [rule] }));
    return file;
  }

  const BASE = { id: 'r1', agentSelector: '*', credentialSelector: '*', effect: 'allow' };
  // A window that has already closed, so an HONOURED constraint must deny.
  // Using a constraint that DENIES is what makes the controls discriminate:
  // a rule that loads with its constraints intact returns allowed=false, and a
  // rule that silently lost them returns allowed=true.
  const CLOSED_WINDOW = { timeWindow: CLOSED_TIMES };

  afterEach(() => {
    for (const d of tmpDirs.splice(0)) {
      try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  });

  // POSITIVE CONTROLS. Both pass before and after the fix. Without them a
  // validator that refused every rule would satisfy the arms below.
  it('CONTROL: the correctly spelled container still loads and still denies', async () => {
    const engine = new PolicyEngine({ policyFile: policyFileFor({ ...BASE, constraints: CLOSED_WINDOW }) });
    expect(await engine.loadPolicies()).toBe(1);
    expect(engine.getRules()[0].constraints.timeWindow).toEqual(CLOSED_WINDOW.timeWindow);
    expect(engine.evaluate('agent-1', 'DEPLOY_TOKEN').allowed).toBe(false);
  });

  it('CONTROL: a rule with no constraints at all is still legitimate', async () => {
    // "constraints absent" cannot itself be an error — an unconstrained allow
    // rule is a real thing an operator writes.
    const engine = new PolicyEngine({ policyFile: policyFileFor({ ...BASE }) });
    expect(await engine.loadPolicies()).toBe(1);
    expect(engine.evaluate('agent-1', 'DEPLOY_TOKEN').allowed).toBe(true);
  });

  const UNKNOWN_FIELDS: Array<[string, Record<string, unknown>]> = [
    ['contraints — the measured typo', { ...BASE, contraints: CLOSED_WINDOW }],
    ['constraint — singular', { ...BASE, constraint: CLOSED_WINDOW }],
    ['a documentation annotation', { ...BASE, constraints: CLOSED_WINDOW, description: 'allow deploys' }],
    ['an invented field', { ...BASE, constraints: CLOSED_WINDOW, priority: 10 }],
    ['effect misspelled, so the real effect is absent', { ...BASE, efect: 'deny' }],
  ];

  it.each(UNKNOWN_FIELDS)('refuses a rule carrying %s', async (_label, rule) => {
    const engine = new PolicyEngine({ policyFile: policyFileFor(rule) });
    await expect(engine.loadPolicies()).rejects.toThrow();
  });

  it('the refusal names the offending field and the legal set', async () => {
    const engine = new PolicyEngine({ policyFile: policyFileFor({ ...BASE, contraints: CLOSED_WINDOW }) });
    let message = '';
    try { await engine.loadPolicies(); } catch (err) { message = (err as Error).message; }
    expect(message).toContain('contraints');
    expect(message).toContain('did you mean "constraints"');
    for (const key of ['id', 'agentSelector', 'credentialSelector', 'constraints', 'effect']) {
      expect(message).toContain(key);
    }
  });

  // The property, stated once: no rule that carries an unreadable field may
  // ever load. Asserting the rule SET rather than an error string, because a
  // refusal that loaded the rule anyway would still throw somewhere.
  it('nothing is loaded when a rule is refused', async () => {
    const engine = new PolicyEngine({ policyFile: policyFileFor({ ...BASE, contraints: CLOSED_WINDOW }) });
    try { await engine.loadPolicies(); } catch { /* expected */ }
    expect(engine.getRules()).toEqual([]);
    expect(engine.evaluate('agent-1', 'DEPLOY_TOKEN').allowed).toBe(false);
  });
});

/**
 * A rule may carry notes under `x-` keys, and an `x-` key cannot impersonate a
 * policy field (#143).
 *
 * The block above refuses `comment` and `description`, and operators write
 * them, so notes need a supported home. `x-` is a shared prefix, though: a bare
 * `startsWith('x-')` allowlist would accept `x-constraints` as a sanctioned,
 * ignored key that reads exactly like it carries the operator's restriction —
 * the 0.22.1 fail-open again, behind a prefix.
 */
describe('PolicyEngine — x- annotations on a rule', () => {
  holdClockOutsideClosedWindow();
  const tmpDirs: string[] = [];

  function engineFor(policy: unknown): PolicyEngine {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'policy-annotation-'));
    tmpDirs.push(dir);
    const file = path.join(dir, 'p.json');
    fs.writeFileSync(file, JSON.stringify(policy));
    return new PolicyEngine({ policyFile: file });
  }

  async function refusal(policy: unknown): Promise<string> {
    const engine = engineFor(policy);
    try { await engine.loadPolicies(); } catch (err) { return (err as Error).message; }
    return '';
  }

  const BASE = { id: 'r1', agentSelector: '*', credentialSelector: '*', effect: 'allow' };
  // Closed window: a rule that keeps its constraints denies, one that lost them allows.
  const CLOSED_WINDOW = { timeWindow: CLOSED_TIMES };

  afterEach(() => {
    for (const d of tmpDirs.splice(0)) {
      try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  });

  it('loads a rule carrying x- notes, and the rule is enforced exactly as written', async () => {
    const engine = engineFor({ version: 1, rules: [{
      ...BASE,
      'x-comment': 'deploy bot, owned by the platform team',
      'x-description': 'allow deploys inside the release window',
      'x-note': '',
      constraints: CLOSED_WINDOW,
    }] });
    expect(await engine.loadPolicies()).toBe(1);
    expect(engine.getRules()[0].constraints.timeWindow).toEqual(CLOSED_WINDOW.timeWindow);
    expect(engine.evaluate('agent-1', 'DEPLOY_TOKEN').allowed).toBe(false);
  });

  it('drops the notes at load: getRules() returns the five rule fields only', async () => {
    const engine = engineFor({ rules: [{ ...BASE, 'x-comment': 'a note' }] });
    await engine.loadPolicies();
    expect(Object.keys(engine.getRules()[0]).sort()).toEqual([...KNOWN_RULE_KEYS].sort());
  });

  it('loadRules() accepts the same notes as the file loader', () => {
    const engine = new PolicyEngine({ policyFile: path.join(os.tmpdir(), 'policy-annotation-unused.json') });
    engine.loadRules([{ ...BASE, 'x-comment': 'a note', constraints: CLOSED_WINDOW } as never]);
    expect(engine.ruleCount).toBe(1);
    expect(engine.evaluate('agent-1', 'DEPLOY_TOKEN').allowed).toBe(false);
  });

  // Every rule field and every constraint name, read from the sets the loader
  // uses, so a field added later is covered without editing this list.
  const RESERVED = [...KNOWN_RULE_KEYS, ...KNOWN_CONSTRAINT_KEYS, 'scopeCheck'];

  it.each(RESERVED)('refuses x-%s, which reads like the policy field it names', async (name) => {
    const message = await refusal({ rules: [{ ...BASE, [`x-${name}`]: 'note' }] });
    expect(message).toContain(`"x-${name}"`);
    expect(message).toContain(`"${name}"`);
  });

  it.each([
    ['a case variant', 'x-Constraints', 'constraints'],
    ['a misspelling', 'x-contraints', 'constraints'],
    ['a separator inside the name', 'x-agent-selector', 'agentSelector'],
    ['a misplaced constraint', 'x-time_window', 'timeWindow'],
    ['a prefix echo', 'x-x-effect', 'effect'],
  ])('refuses %s of a policy field (%s)', async (_label, key, field) => {
    const message = await refusal({ rules: [{ ...BASE, [key]: 'note', constraints: CLOSED_WINDOW }] });
    expect(message).toContain(`"${key}"`);
    expect(message).toContain(`"${field}"`);
  });

  it('refuses a bare x- with no name after the prefix', async () => {
    expect(await refusal({ rules: [{ ...BASE, 'x-': 'note' }] })).toContain('"x-"');
  });

  it.each([
    ['an object', { constraints: CLOSED_WINDOW }],
    ['a number', 10],
    ['a boolean', true],
    ['null', null],
    ['an array', ['note']],
  ])('refuses a note whose value is %s', async (_label, value) => {
    const message = await refusal({ rules: [{ ...BASE, 'x-comment': value }] });
    expect(message).toContain('"x-comment" must be a string');
  });

  it('refuses a note inside constraints, and says it belongs on the rule', async () => {
    const message = await refusal({ rules: [{ ...BASE, constraints: { ...CLOSED_WINDOW, 'x-comment': 'note' } }] });
    expect(message).toContain('"x-comment"');
    expect(message).toContain('on the rule itself');
  });

  it('refuses a note inside a structured constraint', async () => {
    const message = await refusal({ rules: [{ ...BASE, constraints: { timeWindow: { start: '00:00', end: '00:01', 'x-comment': 'note' } } }] });
    expect(message).toContain('unknown field "x-comment"');
  });

  it('refuses a note on the policy file envelope', async () => {
    const message = await refusal({ 'x-comment': 'note', rules: [{ ...BASE }] });
    expect(message).toContain('unknown top-level key "x-comment"');
  });

  it('nothing is loaded when a note is refused', async () => {
    const engine = engineFor({ rules: [{ ...BASE, 'x-constraints': 'note' }] });
    try { await engine.loadPolicies(); } catch { /* expected */ }
    expect(engine.getRules()).toEqual([]);
    expect(engine.evaluate('agent-1', 'DEPLOY_TOKEN').allowed).toBe(false);
  });

  it('the refusal of a bare note names the x- spelling that would load', async () => {
    const message = await refusal({ rules: [{ ...BASE, comment: 'a note' }] });
    expect(message).toContain('unknown field "comment"');
    expect(message).toContain('"x-comment"');
    // And the spelling it names does load.
    const engine = engineFor({ rules: [{ ...BASE, 'x-comment': 'a note' }] });
    expect(await engine.loadPolicies()).toBe(1);
  });

  it('refuses an upper-case X- prefix and names the lower-case spelling', async () => {
    const message = await refusal({ rules: [{ ...BASE, 'X-comment': 'a note' }] });
    expect(message).toContain('unknown field "X-comment"');
    expect(message).toContain('"x-comment"');
  });

  it.each([
    ['a misspelled field', 'contraints'],
    ['a constraint written at rule level', 'timeWindow'],
  ])('does not offer an x- spelling for %s, because that spelling would be refused', async (_label, key) => {
    const message = await refusal({ rules: [{ ...BASE, [key]: CLOSED_WINDOW }] });
    expect(message).toContain(`unknown field "${key}"`);
    expect(message).not.toContain(`"x-${key}"`);
  });
});

/**
 * A constraint we parse but do not enforce is refused, not accepted.
 *
 * `scopeCheck` sat in the known-constraint set and was documented as "deny if
 * credential permissions expanded since last baseline". It could not deny:
 * `checkConstraints` called `compareToBaseline(credentialName, '', [])`, and
 * expansion is computed from that empty current-permission list, so it was
 * false for every baseline. Measured before removal — the same comparison
 * returns hasExpanded: true when handed real permissions, so the call site was
 * what disabled it, not the comparison.
 */
describe('PolicyEngine — an unenforced constraint refuses the rule', () => {
  const tmpDirs: string[] = [];

  function engineFor(constraints: unknown): PolicyEngine {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'policy-unenforced-'));
    tmpDirs.push(dir);
    const file = path.join(dir, 'p.json');
    fs.writeFileSync(file, JSON.stringify({
      rules: [{ id: 'r1', agentSelector: '*', credentialSelector: '*', effect: 'allow', constraints }],
    }));
    return new PolicyEngine({ policyFile: file });
  }

  afterEach(() => {
    for (const d of tmpDirs.splice(0)) {
      try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  });

  it.each([
    ['true', true],
    ['false', false],
    ['a string', 'true'],
  ])('refuses scopeCheck: %s rather than reporting a gate that is not there', async (_label, value) => {
    const engine = engineFor({ scopeCheck: value });
    await expect(engine.loadPolicies()).rejects.toThrow(/does not enforce scopeCheck/);
  });

  it('says it is unenforced, not that it is unknown', async () => {
    // The distinction is the whole point: "unknown constraint" would tell an
    // operator they typed it wrong. They did not — we removed it.
    const engine = engineFor({ scopeCheck: true });
    let message = '';
    try { await engine.loadPolicies(); } catch (err) { message = (err as Error).message; }
    expect(message).toContain('does not enforce');
    expect(message).not.toContain('unknown constraint');
  });

  it('CONTROL: the constraints that ARE enforced still load', async () => {
    const engine = engineFor({ timeWindow: { start: '00:00', end: '23:59' }, minTrustScore: 80 });
    expect(await engine.loadPolicies()).toBe(1);
    expect(engine.getRules()[0].constraints.minTrustScore).toBe(80);
  });
});

/**
 * Gate integrity: no suite may read the developer's real policy file.
 *
 * `PolicyEngine` defaults to ~/.secretless-ai/broker-policies.json, so a
 * `BrokerServer` built without an explicit `policyFile` takes its authorization
 * rules from whatever is on the machine running the tests. The AAP conformance
 * suite did exactly that and was green because that file happened to validate —
 * it started failing the moment policy validation got stricter, which means it
 * had never been measuring what it claimed. Fixing the one instance leaves the
 * class open, so this asserts the class.
 */
describe('no test constructs BrokerServer against the machine policy file', () => {
  const SRC = path.resolve(__dirname, '..');

  function testFiles(dir: string): string[] {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) { out.push(...testFiles(full)); continue; }
      if (entry.name.endsWith('.test.ts')) out.push(full);
    }
    return out;
  }

  it('every `new BrokerServer(` in a test passes an explicit policyFile, or resolver: null', () => {
    const offenders: string[] = [];
    let constructions = 0;

    for (const file of testFiles(SRC)) {
      const text = fs.readFileSync(file, 'utf-8');
      let idx = text.indexOf('new BrokerServer(');
      while (idx !== -1) {
        // Skip the literal inside this guard's own source. A real construction
        // is preceded by whitespace or `=`, never by a quote.
        if (idx > 0 && `'"\``.includes(text[idx - 1])) {
          idx = text.indexOf('new BrokerServer(', idx + 1);
          continue;
        }
        constructions++;
        // The config object is the first argument; scan to the end of the call.
        const window = text.slice(idx, idx + 600);
        // A broker built with resolver: null builds no policy engine and consults no policy
        // path, named or default, so it cannot read the machine's policy file.
        if (!window.includes('policyFile') && !window.includes('resolver: null')) {
          const line = text.slice(0, idx).split('\n').length;
          offenders.push(`${path.relative(SRC, file)}:${line}`);
        }
        idx = text.indexOf('new BrokerServer(', idx + 1);
      }
    }

    // A guard that found no constructions would pass whether or not the class
    // exists. Pin it on there being something to check.
    expect(constructions).toBeGreaterThan(0);
    expect(offenders).toEqual([]);
  });
});

/**
 * The same predicate at every nesting level of operator-authored input.
 *
 * This defect has now been found four times, each a level further out or in:
 * a constraint VALUE we could not type-match; the constraints CONTAINER
 * misspelled; a sibling of `rules` in the ENVELOPE; and a SUB-KEY inside a
 * structured constraint. Each fix matched the last instance rather than the
 * class, which is why there was always another one. The question these assert
 * is level-independent: is there an input that makes the rule WIDER than the
 * operator wrote, while every surface reports it loaded?
 */
describe('PolicyEngine — no level of policy input silently drops what it cannot read', () => {
  holdClockOutsideClosedWindow();
  const tmpDirs: string[] = [];

  function engineFor(doc: unknown): PolicyEngine {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'policy-levels-'));
    tmpDirs.push(dir);
    const file = path.join(dir, 'p.json');
    fs.writeFileSync(file, JSON.stringify(doc));
    return new PolicyEngine({ policyFile: file });
  }

  afterEach(() => {
    for (const d of tmpDirs.splice(0)) {
      try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  });

  const ALLOW_ALL = { id: 'a1', agentSelector: '*', credentialSelector: '*', effect: 'allow' };
  const DENY_ALL = { id: 'deny-all', agentSelector: '*', credentialSelector: '*', effect: 'deny' };

  describe('the envelope', () => {
    it('CONTROL: a deny rule under the real key denies', async () => {
      const engine = engineFor({ version: 1, rules: [DENY_ALL] });
      expect(await engine.loadPolicies()).toBe(1);
      expect(engine.evaluate('agent-1', 'AWS_KEY').allowed).toBe(false);
    });

    it('refuses a sibling of `rules` rather than loading only half the policy', async () => {
      // Measured pre-fix: loaded=1, allowed=true, matched the allow rule. The
      // operator's deny rules were never in the engine and nothing said so.
      const engine = engineFor({ rules: [ALLOW_ALL], denyRules: [DENY_ALL] });
      await expect(engine.loadPolicies()).rejects.toThrow(/denyRules/);
    });

    it('a bare array is still accepted', async () => {
      const engine = engineFor([DENY_ALL]);
      expect(await engine.loadPolicies()).toBe(1);
    });
  });

  describe('a constraint sub-key', () => {
    const base = { id: 'r1', agentSelector: '*', credentialSelector: '*', effect: 'allow' };

    it('CONTROL: the sub-keys we do read still load and still enforce', async () => {
      const engine = engineFor({ rules: [{ ...base, constraints: { timeWindow: CLOSED_TIMES } }] });
      expect(await engine.loadPolicies()).toBe(1);
      expect(engine.evaluate('agent-1', 'AWS_KEY').allowed).toBe(false);
    });

    it.each([
      ['rateLimit.maxPerHour — a cap we would silently drop', { rateLimit: { maxPerMinute: 60, maxPerHour: 1 } }],
      ['timeWindow.End — a near-miss of end', { timeWindow: { start: '00:00', end: '23:59', End: '00:01' } }],
      ['timeWindow.days — a restriction we do not implement', { timeWindow: { start: '00:00', end: '23:59', days: ['sun'] } }],
      ['timeWindow.timezone — the window is server-local', { timeWindow: { start: '00:00', end: '23:59', timezone: 'UTC' } }],
    ])('refuses %s', async (_label, constraints) => {
      const engine = engineFor({ rules: [{ ...base, constraints }] });
      await expect(engine.loadPolicies()).rejects.toThrow();
    });
  });

  describe('an empty value that deletes the restriction', () => {
    const base = { id: 'r1', agentSelector: '*', credentialSelector: '*', effect: 'allow' };

    it('CONTROL: a named capability with no identity denies', async () => {
      const engine = engineFor({ rules: [{ ...base, constraints: { requireCapability: 'deploy' } }] });
      expect(await engine.loadPolicies()).toBe(1);
      expect(engine.evaluate('agent-1', 'AWS_KEY').allowed).toBe(false);
    });

    it('refuses requireCapability: "" rather than skipping the gate', async () => {
      // Pre-fix the enforcement branch guarded on truthiness, so "" skipped the
      // whole block INCLUDING its fail-closed no-identity arm: allowed=true.
      const engine = engineFor({ rules: [{ ...base, constraints: { requireCapability: '' } }] });
      await expect(engine.loadPolicies()).rejects.toThrow(/must not be empty/);
    });

    it('refuses an empty selector, which matches nothing and so never denies', async () => {
      const engine = engineFor({ rules: [{ ...DENY_ALL, agentSelector: '' }] });
      await expect(engine.loadPolicies()).rejects.toThrow(/non-empty/);
    });
  });
});

/**
 * The pin CISO found claimed but absent.
 *
 * `KNOWN_CONSTRAINT_KEYS` carried a comment stating it was "pinned by a test
 * against PolicyConstraints". No such test existed — the symbol appeared in one
 * file and no test file. A source comment asserting a test we do not have is
 * the same class as a scanner reporting clean without looking, and it was
 * shipped inside the commit fixing an authorization fail-open.
 *
 * The oracle is the TYPE DECLARATION, read from source. Deriving it from the
 * runtime Set would let the two agree by construction and pin nothing.
 */
describe('the key allowlists are pinned to the type declarations', () => {
  const TYPES = fs.readFileSync(path.resolve(__dirname, 'types.ts'), 'utf-8');

  function fieldsOf(interfaceName: string): string[] {
    const start = TYPES.indexOf(`export interface ${interfaceName} {`);
    expect(start, `${interfaceName} not found in types.ts`).toBeGreaterThan(-1);
    const body = TYPES.slice(start, TYPES.indexOf('\n}', start));
    return [...body.matchAll(/^\s{2}([a-zA-Z][a-zA-Z0-9]*)\??:/gm)].map((m) => m[1]);
  }

  it('KNOWN_RULE_KEYS is exactly the fields of PolicyRule', () => {
    const declared = fieldsOf('PolicyRule');
    // Guard the guard: a regex that stopped matching would make this vacuous.
    expect(declared.length).toBe(5);
    expect([...KNOWN_RULE_KEYS].sort()).toEqual(declared.sort());
  });

  it('KNOWN_CONSTRAINT_KEYS is exactly the fields of PolicyConstraints', () => {
    const declared = fieldsOf('PolicyConstraints');
    expect(declared.length).toBeGreaterThan(0);
    expect([...KNOWN_CONSTRAINT_KEYS].sort()).toEqual(declared.sort());
  });

  it('a constraint in the promise set has an enforcement branch', () => {
    // The set's own comment calls it "a promise about what is applied, not a
    // list of what parses". scopeCheck sat in it for thirteen published
    // versions while its branch could not deny. This asserts the promise.
    const impl = fs.readFileSync(path.resolve(__dirname, 'policy.ts'), 'utf-8');
    const checkConstraints = impl.slice(impl.indexOf('private checkConstraints('), impl.indexOf('export function matchGlob'));
    for (const key of KNOWN_CONSTRAINT_KEYS) {
      expect(checkConstraints, `${key} is promised but never read in checkConstraints`).toContain(`constraints.${key}`);
    }
  });

  it('KNOWN_ENVELOPE_KEYS covers what the documented example writes', () => {
    const doc = fs.readFileSync(path.resolve(__dirname, '..', '..', 'docs', 'use-cases', 'run-broker.md'), 'utf-8');
    // The example a user copies must load. If the docs grow a key, this fails
    // before an operator's file does.
    for (const key of ['version', 'rules']) {
      expect(doc).toContain(`"${key}"`);
      expect(KNOWN_ENVELOPE_KEYS.has(key)).toBe(true);
    }
  });
});

/**
 * The exported allowlists cannot widen what loads.
 *
 * They were exported as `Set` instances, and `const` stops rebinding, not
 * mutation. Measured on the built artifact: `KNOWN_CONSTRAINT_KEYS.add(
 * 'minTrustScoree')` loaded that typo as an unconstrained ALLOW,
 * `KNOWN_ENVELOPE_KEYS.add('denyRules')` loaded a file's allow set and dropped
 * its deny set, and `KNOWN_RULE_KEYS.add('contraints')` loaded a misspelled
 * container as an unconstrained ALLOW. One call each re-opened the three
 * fail-opens the blocks above close, in every PolicyEngine in the process.
 */
describe('the exported key allowlists cannot widen what loads', () => {
  const tmpDirs: string[] = [];

  afterEach(() => {
    for (const d of tmpDirs.splice(0)) {
      try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  });

  function engineFor(doc: unknown): PolicyEngine {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'policy-accept-'));
    tmpDirs.push(dir);
    const file = path.join(dir, 'p.json');
    fs.writeFileSync(file, JSON.stringify(doc));
    return new PolicyEngine({ policyFile: file });
  }

  const ATTEMPTS: Array<[string, ReadonlySet<string>, string]> = [
    ['KNOWN_CONSTRAINT_KEYS', KNOWN_CONSTRAINT_KEYS, 'minTrustScoree'],
    ['KNOWN_RULE_KEYS', KNOWN_RULE_KEYS, 'contraints'],
    ['KNOWN_ENVELOPE_KEYS', KNOWN_ENVELOPE_KEYS, 'denyRules'],
  ];

  /** Every route a caller holding the export has to adding a key to it. */
  const ROUTES: Array<[string, (set: Set<string>, key: string) => unknown]> = [
    ['.add', (set, key) => set.add(key)],
    ['Set.prototype.add.call', (set, key) => Set.prototype.add.call(set, key)],
    ['the set forEach hands its callback', (set, key) => set.forEach((_v, _k, owner) => owner.add(key))],
  ];

  /** Undo a landed add so a failure here does not leak into later tests. */
  function restore(set: ReadonlySet<string>, key: string): void {
    if (set instanceof Set) set.delete(key);
  }

  for (const [name, set, key] of ATTEMPTS) {
    for (const [route, add] of ROUTES) {
      it(`${name} refuses ${route}`, () => {
        try {
          expect(() => add(set as Set<string>, key)).toThrow(TypeError);
          expect(set.has(key)).toBe(false);
        } finally {
          restore(set, key);
        }
      });
    }
  }

  it('the three inputs are still refused through both load paths after every attempt', async () => {
    try {
      for (const [, set, key] of ATTEMPTS) {
        for (const [, add] of ROUTES) {
          try { add(set as Set<string>, key); } catch { /* the refusal is asserted above */ }
        }
      }

      const typo = { id: 'r1', agentSelector: '*', credentialSelector: '*', effect: 'allow', constraints: { minTrustScoree: 999 } };
      const container = { id: 'r2', agentSelector: '*', credentialSelector: '*', effect: 'allow', contraints: { minTrustScore: 999 } };
      const envelope = {
        rules: [{ id: 'a1', agentSelector: '*', credentialSelector: '*', effect: 'allow' }],
        denyRules: [{ id: 'deny-all', agentSelector: '*', credentialSelector: '*', effect: 'deny' }],
      };

      expect(() => new PolicyEngine({}).loadRules([typo as unknown as PolicyRule])).toThrow(/unknown constraint "minTrustScoree"/);
      await expect(engineFor({ rules: [typo] }).loadPolicies()).rejects.toThrow(/unknown constraint "minTrustScoree"/);
      expect(() => new PolicyEngine({}).loadRules([container as unknown as PolicyRule])).toThrow(/unknown field "contraints"/);
      await expect(engineFor({ rules: [container] }).loadPolicies()).rejects.toThrow(/unknown field "contraints"/);
      await expect(engineFor(envelope).loadPolicies()).rejects.toThrow(/unknown top-level key "denyRules"/);
    } finally {
      for (const [, set, key] of ATTEMPTS) restore(set, key);
    }
  });

  it('the read half still answers as it did', () => {
    expect(KNOWN_ENVELOPE_KEYS.size).toBe(2);
    expect([...KNOWN_ENVELOPE_KEYS]).toEqual(['version', 'rules']);
    expect([...KNOWN_ENVELOPE_KEYS.keys()]).toEqual(['version', 'rules']);
    expect([...KNOWN_ENVELOPE_KEYS.values()]).toEqual(['version', 'rules']);
    expect([...KNOWN_ENVELOPE_KEYS.entries()]).toEqual([['version', 'version'], ['rules', 'rules']]);
    const seen: string[] = [];
    KNOWN_RULE_KEYS.forEach(function (this: string[], value, value2, owner) {
      expect(value2).toBe(value);
      expect(owner).toBe(KNOWN_RULE_KEYS);
      this.push(value);
    }, seen);
    expect(seen).toEqual([...KNOWN_RULE_KEYS]);
    expect(KNOWN_CONSTRAINT_KEYS.has('minTrustScore')).toBe(true);
    expect(KNOWN_CONSTRAINT_KEYS.has('scopeCheck')).toBe(false);
  });
});

/**
 * A glob DENY rule must not be defeated by a line terminator.
 *
 * `.` does not match `\n`, and `pattern === '*'` short-circuits before the
 * regex, so a wildcard ALLOW matched a newline-bearing value that every glob
 * DENY missed. Measured: `deny AWS_*` + `allow *` against `"AWS_KEY\n"`
 * returned allowed=true, matching the allow rule, while the same policy against
 * `"AWS_KEY"` correctly denied.
 *
 * Not exploitable today for a credential — `getSecret` rejects such a name at
 * SAFE_NAME before the store, the MCP vault or the env fallback is reached, so
 * nothing resolves. It is the authorization DECISION that was wrong, and this
 * pins it so it stays right if name validation ever moves.
 */
describe('matchGlob is not defeated by a line terminator', () => {
  it.each([
    ['newline', '\n'],
    ['carriage return', '\r'],
    ['line separator U+2028', ' '],
    ['paragraph separator U+2029', ' '],
  ])('a glob matches a value containing a %s, as `*` already did', async (_label, ch) => {
    // The asymmetry IS the defect: these two must agree.
    expect(matchGlob('*', `AWS_KEY${ch}`)).toBe(true);
    expect(matchGlob('AWS_*', `AWS_KEY${ch}`)).toBe(true);
    expect(matchGlob('?', ch)).toBe(true);
  });

  it('a deny rule fires on a newline-bearing credential name', () => {
    const engine = new PolicyEngine();
    engine.loadRules([
      { id: 'deny-aws', agentSelector: '*', credentialSelector: 'AWS_*', constraints: {}, effect: 'deny' },
      { id: 'allow-all', agentSelector: '*', credentialSelector: '*', constraints: {}, effect: 'allow' },
    ]);
    // CONTROL: the ordinary name is denied, so the policy is doing its job.
    expect(engine.evaluate('agent-1', 'AWS_KEY').matchedRuleId).toBe('deny-aws');
    // ARM: pre-fix this returned allowed=true, matched by allow-all.
    expect(engine.evaluate('agent-1', 'AWS_KEY\n').allowed).toBe(false);
    expect(engine.evaluate('agent-1\n', 'AWS_KEY').allowed).toBe(false);
  });

  it('CONTROL: a glob still does NOT match a value it should not', () => {
    // Widening the character class must not widen the match itself.
    expect(matchGlob('AWS_*', 'GCP_KEY')).toBe(false);
    expect(matchGlob('a.b', 'aXb')).toBe(false);
    expect(matchGlob('?', 'ab')).toBe(false);
  });
});

/**
 * `loadRules` accepts what the file loader accepts, and nothing else.
 *
 * It used to validate nothing at all — three lines, a shallow copy — so every
 * check `loadPolicies()` performs was skipped by a caller that had parsed its
 * own rules. That is the 0.22.1 fail-open reached through a second public
 * entry point, in this file.
 *
 * The suite could not see it: 206 broker tests passed identically before and
 * after the fix. Each assertion below is therefore pinned RED against the
 * pre-fix commit, not merely green after it.
 */
describe('loadRules validates what it loads', () => {
  holdClockOutsideClosedWindow();
  const BASE = { id: 'r1', agentSelector: '*', credentialSelector: '*', effect: 'allow' as const };
  const CLOSED = CLOSED_TIMES;
  // Never the default policy file: that is the developer's real one.
  const engineFor = () => new PolicyEngine({ policyFile: '/nonexistent-by-design' });

  it('CONTROL: a rule the file loader accepts still loads and still enforces', () => {
    const e = engineFor();
    e.loadRules([{ ...BASE, constraints: { timeWindow: CLOSED } }]);
    expect(e.ruleCount).toBe(1);
    // A closed window denies — so the constraint is genuinely being applied,
    // which is what makes the refusals below mean something.
    expect(e.evaluate('agent-1', 'ANY_CRED').allowed).toBe(false);
  });

  it('refuses a misspelled constraint, which otherwise deleted the restriction', () => {
    // Pre-fix: loaded, and evaluate() ALLOWED over the same closed window.
    const e = engineFor();
    expect(() => e.loadRules([{ ...BASE, constraints: { timeWindoww: CLOSED } } as never]))
      .toThrow(/unknown constraint "timeWindoww"/);
    expect(e.getRules()).toEqual([]);
  });

  it('refuses scopeCheck — the exact key the published advisory says is refused at load', () => {
    // The advisory sentence carries no qualifier naming the policy file, so it
    // was false through this method until now.
    const e = engineFor();
    expect(() => e.loadRules([{ ...BASE, constraints: { scopeCheck: true } } as never]))
      .toThrow(/does not enforce scopeCheck/);
    expect(e.getRules()).toEqual([]);
  });

  it('refuses a rule that would make evaluate() throw rather than decide', () => {
    // Pre-fix this loaded and `evaluate()` died with a raw TypeError from
    // inside the decision function — the engine accepted a rule it could not
    // enforce and only found out at request time.
    const e = engineFor();
    expect(() => e.loadRules([{ ...BASE, constraints: { timeWindow: { start: 0, end: 1 } } } as never]))
      .toThrow(/timeWindow/);
    expect(() => e.evaluate('agent-1', 'ANY_CRED')).not.toThrow();
    expect(e.evaluate('agent-1', 'ANY_CRED').allowed).toBe(false);
  });

  it('holds no reference the caller can still reach', () => {
    // Pre-fix `{ ...r }` was shallow, so `constraints` stayed the CALLER's
    // object: deleting a key from it after this returned turned a denying
    // policy into an allowing one, with no call into the engine.
    const mine: Record<string, unknown> = { timeWindow: { ...CLOSED } };
    const e = engineFor();
    e.loadRules([{ ...BASE, constraints: mine } as never]);
    expect(e.evaluate('agent-1', 'ANY_CRED').allowed).toBe(false);

    delete mine.timeWindow;
    expect(e.evaluate('agent-1', 'ANY_CRED').allowed, 'the caller mutated the engine from outside').toBe(false);
  });

  it('the accept-set is the SAME function the file loader uses, not a copy of its list', () => {
    // Oracle is behavioural, not a key list: whatever the file path refuses,
    // this path must refuse, so a constraint added to validateRule later
    // reaches both surfaces without anyone remembering to update a second one.
    for (const bad of [
      { constraints: { rateLimit: { maxPerMinute: 60, maxPerHour: 1 } } },
      { constraints: { requireCapability: '' } },
      { contraints: { timeWindow: CLOSED } },
      { agentSelector: '' },
    ]) {
      const e = engineFor();
      expect(() => e.loadRules([{ ...BASE, ...bad } as never]), JSON.stringify(bad)).toThrow();
    }
  });
});

describe('a closed window stays closed at any hour the suite runs at', () => {
  const BASE = { id: 'r1', agentSelector: '*', credentialSelector: '*', effect: 'allow' as const };

  afterEach(() => {
    vi.useRealTimers();
  });

  it.each([
    ['00:00:30', new Date(2026, 5, 1, 0, 0, 30)],
    ['00:01:30', new Date(2026, 5, 1, 0, 1, 30)],
  ])('denies by a closed window and allows by an open one with the clock at %s', (_label, now) => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(now);
    const closed = new PolicyEngine({ policyFile: '/nonexistent-by-design' });
    closed.loadRules([{ ...BASE, constraints: { timeWindow: CLOSED_TIMES } }]);
    expect(closed.evaluate('agent-1', 'ANY_CRED').allowed).toBe(false);

    // A rule that lost its window allows, so the denial above is the window's.
    const lost = new PolicyEngine({ policyFile: '/nonexistent-by-design' });
    lost.loadRules([{ ...BASE, constraints: {} }]);
    expect(lost.evaluate('agent-1', 'ANY_CRED').allowed).toBe(true);
  });
});
