import { describe, it, expect } from 'vitest';
import { GrantPolicy, MAX_GRANT_TTL_SECONDS, type GrantBinding } from './grant-policy';
import { parseLabelMap } from './answer-labels';
import type { ResolutionContext } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };

const CTX: ResolutionContext = {
  agentId: 'aim_orders_reader',
  agentDid: 'did:opena2a:agent:acme/orders-reader',
  issuerDid: 'did:opena2a:authority:opena2a.org',
  issuerChain: ['did:opena2a:authority:partner.example', 'did:opena2a:authority:opena2a.org'],
  trustLevel: 4,
  trustScore: 0.95,
  capabilities: ['orders:read'],
  oasbLevel: 'L2',
  // v1.1: `capabilities` and `scanSummary` are inside the signature. Every test below that
  // expects a grant needs this, because a credential that does not carry these fields under
  // its signature is denied before any predicate is compared.
  signedCapabilities: true,
};

// Carries neither federation predicate (`issuerChainIncludes`, `jurisdiction`): this broker does
// not evaluate them, so a clause carrying either is refused at load (AAP broker profile
// Section 7.1). The refusal cells add one at a time with `withMatch`.
const BINDING: GrantBinding = {
  grant: 'grant://orders-db',
  match: {
    trustClass: 'orders:read',
    minTrustLevel: 3,
    oasbLevel: '>=L2',
  },
  resolve: {
    mode: 'exchange',
    providerId: 'orders-idp',
    scope: 'orders.read',
    audience: 'https://api.orders.internal',
    ttlSeconds: 300,
  },
};

/** A fresh, deeply independent copy, so a test that mutates one cannot leak into another. */
function binding(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return JSON.parse(JSON.stringify({ ...BINDING, ...overrides }));
}

/** A binding whose `match` is BINDING's with the given patch applied. */
function withMatch(patch: Record<string, unknown>): Record<string, unknown> {
  const b = binding();
  b.match = { ...(b.match as object), ...patch };
  return b;
}

/** A binding whose `resolve` is BINDING's with the given patch applied. */
function withResolve(patch: Record<string, unknown>): Record<string, unknown> {
  const b = binding();
  b.resolve = { ...(b.resolve as object), ...patch };
  return b;
}

/** The message `new GrantPolicy(bindings)` throws. A policy that loads fails the calling test. */
function loadError(bindings: unknown[]): string {
  try {
    new GrantPolicy(bindings);
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  throw new Error('expected the policy to refuse to load, and it loaded');
}

/** The refusal of each predicate this broker does not evaluate (AAP broker profile Section 7.1). */
const REFUSED_ISSUER_CHAIN =
  /match\.issuerChainIncludes is a federation predicate this broker does not evaluate; a clause carrying a predicate the broker does not evaluate is refused at load \(AAP broker profile Section 7\.1\)/;
const REFUSED_JURISDICTION =
  /match\.jurisdiction is a residency predicate \(AAP broker profile Section 9\) this broker does not evaluate; a clause carrying a predicate the broker does not evaluate is refused at load \(AAP broker profile Section 7\.1\)/;

/** An agent presenting NO OASB level — the party an unenforced floor lets through. */
const NO_OASB = { ...CTX, oasbLevel: undefined } as ResolutionContext;

describe('GrantPolicy (decision/enforcement split, AAP §3/§7)', () => {
  it('grants when the ATX satisfies the enforced predicates', () => {
    const r = new GrantPolicy([BINDING]).evaluate('orders-db', CTX);
    expect(r.allowed).toBe(true);
    expect(r.binding?.resolve.mode).toBe('exchange');
  });

  it('default-denies an unknown grant', () => {
    const r = new GrantPolicy([BINDING]).evaluate('payroll-db', CTX);
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/default deny/);
  });

  it('denies when the ATX lacks the required trust class', () => {
    const r = new GrantPolicy([BINDING]).evaluate('orders-db', { ...CTX, capabilities: ['weather:read'] });
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/trust class/);
  });

  it('denies when below the minimum trust level', () => {
    const r = new GrantPolicy([BINDING]).evaluate('orders-db', { ...CTX, trustLevel: 1 });
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/trust level/);
  });

  it('denies when below the required OASB level', () => {
    const r = new GrantPolicy([BINDING]).evaluate('orders-db', { ...CTX, oasbLevel: 'L1' });
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/OASB/);
  });

  // AAP broker profile Section 7.1: a broker MUST NOT treat a predicate as satisfied without
  // evaluating it, and one that does not evaluate a predicate present in a clause MUST refuse to
  // load that clause, naming the predicate. This broker evaluates neither federation predicate.
  // Both used to load, and evaluate() then granted an agent from outside the partner set and the
  // named jurisdictions as if each predicate held.
  it('refuses to load a binding whose match carries issuerChainIncludes, naming it and Section 7.1', () => {
    expect(() =>
      new GrantPolicy([withMatch({ issuerChainIncludes: { partnersSet: 'trusted-partners' } })]),
    ).toThrow(/issuerChainIncludes/);
    const message = loadError([withMatch({ issuerChainIncludes: { partnersSet: 'trusted-partners' } })]);
    expect(message).toContain('issuerChainIncludes');
    expect(message).toContain('7.1');
    expect(message).toContain('Grant binding "grant://orders-db": match.issuerChainIncludes');
    expect(message).toMatch(REFUSED_ISSUER_CHAIN);
  });

  it('refuses to load a binding whose match carries jurisdiction, naming it and Sections 7.1 and 9', () => {
    expect(() =>
      new GrantPolicy([withMatch({ jurisdiction: { in: ['us', 'eu'] } })]),
    ).toThrow(/jurisdiction/);
    const message = loadError([withMatch({ jurisdiction: { in: ['us', 'eu'] } })]);
    expect(message).toContain('jurisdiction');
    expect(message).toContain('7.1');
    expect(message).toContain('Section 9');
    expect(message).toContain('Grant binding "grant://orders-db": match.jurisdiction');
    expect(message).toMatch(REFUSED_JURISDICTION);
  });

  it('loads nothing from a list in which one binding carries a predicate it does not evaluate', () => {
    // The clean binding is not loaded on its own either: the constructor refuses the whole list,
    // which is how a grant file that carries either predicate does not load.
    const other = withMatch({ jurisdiction: { in: ['us'] } });
    other.grant = 'grant://payroll-db';
    expect(() => new GrantPolicy([BINDING, other])).toThrow(REFUSED_JURISDICTION);
    // Absence direction: the same list without the predicate loads both bindings.
    delete (other.match as Record<string, unknown>).jurisdiction;
    expect(new GrantPolicy([BINDING, other]).size).toBe(2);
  });

  it('is an empty default-deny policy when constructed with no bindings', () => {
    const p = new GrantPolicy();
    expect(p.size).toBe(0);
    expect(p.evaluate('orders-db', CTX).allowed).toBe(false);
  });
});

/**
 * The floor an operator writes.
 *
 * `parseOasbFloor` used to return rank 0 for a level this build cannot order, and nothing is
 * below 0 — so the STRICTEST floor an operator could write was the one that enforced nothing.
 * Each spelling below is asserted separately because they fail for different reasons: a level
 * outside the vocabulary, a case difference, a word from another vocabulary, an operator
 * comparison syntax we do not parse, and a template that produced an empty string.
 */
describe('GrantPolicy: a floor this build cannot rank is refused at load', () => {
  for (const spec of ['L4', 'L0', 'L9', 'none', 'high', 'hardened', 'l3', 'L2+', '> L2', '>=L4', '>= high']) {
    it(`refuses oasbLevel ${JSON.stringify(spec)}, naming it and the levels this build ranks`, () => {
      expect(() => new GrantPolicy([withMatch({ oasbLevel: spec })])).toThrow(/cannot rank/);
      expect(() => new GrantPolicy([withMatch({ oasbLevel: spec })])).toThrow(
        new RegExp(spec.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')),
      );
      expect(() => new GrantPolicy([withMatch({ oasbLevel: spec })])).toThrow(/L1, L2, L3/);
    });
  }

  it('refuses an empty floor with the message written for it, not the unrankable one', () => {
    // A bare `.toThrow()` here cannot tell which guard fired. Weakening `isNonEmptyString` to a
    // plain `typeof === 'string'` still throws — from the unrankable branch — so the empty-floor
    // message that explains the actual mistake would never be seen and no test would notice.
    expect(() => new GrantPolicy([withMatch({ oasbLevel: '' })])).toThrow(/removes the check/);
  });

  for (const empty of ['   ', '>=', '>= ']) {
    it(`refuses the whitespace-only floor ${JSON.stringify(empty)} rather than dropping the check`, () => {
      // These are non-empty strings, so they reach the rankable check and fail there.
      expect(() => new GrantPolicy([withMatch({ oasbLevel: empty })])).toThrow(/cannot rank/);
    });
  }

  for (const bad of [null, 0, false, 2, [], {}]) {
    it(`refuses a non-string oasbLevel ${JSON.stringify(bad)}`, () => {
      expect(() => new GrantPolicy([withMatch({ oasbLevel: bad })])).toThrow(/oasbLevel/);
    });
  }

  it('suggests the correct casing for a case-only near miss', () => {
    expect(() => new GrantPolicy([withMatch({ oasbLevel: 'l3' })])).toThrow(/did you mean "L3"/);
  });

  it('does NOT suggest a WEAKER level for an out-of-vocabulary one', () => {
    // nearestMatch('L4', ['L1','L2','L3']) returns 'L1' on a Levenshtein tie broken by array
    // order. Suggesting it would talk an operator into the weakest floor in the vocabulary
    // while they believe they are fixing a typo.
    for (const spec of ['L4', 'L0', 'L9']) {
      let message = '';
      try {
        new GrantPolicy([withMatch({ oasbLevel: spec })]);
      } catch (e) {
        message = e instanceof Error ? e.message : String(e);
      }
      // Both halves matter. Without the first, this passes vacuously on a build that does not
      // refuse the level at all — there is no message, so there is no suggestion in it either.
      expect(message).toMatch(/cannot rank/);
      expect(message).not.toMatch(/did you mean/);
    }
  });

  // The absence direction: every level this build DOES rank still loads, and ranks in order.
  for (const spec of ['L1', 'L2', 'L3', '>=L1', '>=L2', '>=L3', '>= L2']) {
    it(`accepts the rankable floor ${JSON.stringify(spec)}`, () => {
      expect(() => new GrantPolicy([withMatch({ oasbLevel: spec })])).not.toThrow();
    });
  }

  it('orders the levels it ranks, so a higher floor denies what a lower one grants', () => {
    const l1 = new GrantPolicy([withMatch({ oasbLevel: '>=L1' })]);
    const l3 = new GrantPolicy([withMatch({ oasbLevel: '>=L3' })]);
    expect(l1.evaluate('orders-db', { ...CTX, oasbLevel: 'L2' }).allowed).toBe(true);
    expect(l3.evaluate('orders-db', { ...CTX, oasbLevel: 'L2' }).allowed).toBe(false);
  });
});

/**
 * The decision an unknown floor ends in, with the floor as the binding's only fault.
 *
 * The cells above stop at the throw. These follow it to the answer an agent gets. Each starts
 * from a binding that loads and GRANTS the agent in hand once the floor is taken out, so the
 * floor is the one thing between that agent and the grant; then puts the unknown level in and
 * asks the same question. A refused list loads nothing, so what answers is a policy holding no
 * binding for the grant, and that is default deny.
 *
 * Three agents, because the old rank-0 floor failed differently for each: it admitted an agent
 * presenting any level this build ranks (nothing is below 0), and at the time it admitted one
 * presenting no level at all. The agent at L3 is the cell that fails if rank 0 comes back.
 */
describe('GrantPolicy: a binding whose only fault is an unknown OASB level grants nothing', () => {
  /** BINDING with the floor taken out of its match: every other predicate, and nothing else. */
  function withoutFloor(): Record<string, unknown> {
    const b = binding() as { match: Record<string, unknown> };
    delete b.match.oasbLevel;
    return b;
  }

  /** The same binding with `level` as its floor: the one member the two differ in. */
  function withFloor(level: string): Record<string, unknown> {
    const b = withoutFloor() as { match: Record<string, unknown> };
    b.match.oasbLevel = level;
    return b;
  }

  /**
   * Load `bindings` and decide `orders-db` for `ctx` with what the load left: the policy when it
   * loads, and a policy holding no binding when it is refused, with the refusal beside it.
   */
  function decide(bindings: unknown[], ctx: ResolutionContext) {
    let policy: GrantPolicy;
    let refusal: string | undefined;
    try {
      policy = new GrantPolicy(bindings);
    } catch (e) {
      refusal = e instanceof Error ? e.message : String(e);
      policy = new GrantPolicy();
    }
    return { refusal, size: policy.size, decision: policy.evaluate('orders-db', ctx) };
  }

  const AGENTS: Array<[string, ResolutionContext]> = [
    ['no OASB level', NO_OASB],
    ['L1, the lowest level this build ranks', { ...CTX, oasbLevel: 'L1' }],
    ['L3, the highest level this build ranks', { ...CTX, oasbLevel: 'L3' }],
  ];

  for (const [who, ctx] of AGENTS) {
    it(`grants an agent presenting ${who} once the floor is taken out`, () => {
      // The control every cell below leans on: without it, a denial there could come from any
      // other predicate of the binding and prove nothing about the floor.
      const { refusal, decision } = decide([withoutFloor()], ctx);
      expect(refusal).toBeUndefined();
      expect(decision.allowed).toBe(true);
    });

    for (const level of ['L4', 'l3', 'high', '>=L4']) {
      it(`refuses the floor ${JSON.stringify(level)} at load and denies an agent presenting ${who}`, () => {
        const { refusal, size, decision } = decide([withFloor(level)], ctx);

        // Refused at load, on this member and by this guard.
        expect(refusal).toContain(`Grant binding "grant://orders-db": match.oasbLevel "${level}" names a level this build cannot rank`);
        // Nothing of the refused binding was kept, and the agent is denied for want of one.
        expect(size).toBe(0);
        expect(decision.allowed).toBe(false);
        expect(decision.code).toBe('policy-no-binding');
      });
    }
  }

  it('grants the same agent when the floor is a level this build ranks and the agent meets it', () => {
    // The absence direction for the floor itself: the member is not what is refused, an
    // unknown level in it is.
    const { refusal, decision } = decide([withFloor('>=L3')], { ...CTX, oasbLevel: 'L3' });
    expect(refusal).toBeUndefined();
    expect(decision.allowed).toBe(true);
  });

  it('loads no binding of a list in which one names an unknown level', () => {
    // A clean binding beside the refused one is not kept on its own: the list loads whole or
    // not at all, so the grant it would have served is denied too.
    const other = withFloor('L4');
    other.grant = 'grant://payroll-db';
    const { refusal, size, decision } = decide([withoutFloor(), other], CTX);
    expect(refusal).toContain('Grant binding "grant://payroll-db": match.oasbLevel "L4"');
    expect(size).toBe(0);
    expect(decision.allowed).toBe(false);
  });
});

/**
 * The level an agent presents.
 *
 * This side cannot be refused at load — it arrives at request time inside the credential — so it
 * denies instead. It was NOT fail-closed before: `OASB_RANK` was an object literal, so a lookup
 * of a prototype key returned a function rather than undefined, `?? 0` never fired, and
 * `function < 3` is false, so the deny branch never ran.
 */
describe('GrantPolicy: a presented level this build cannot rank satisfies no floor', () => {
  const l3 = () => new GrantPolicy([withMatch({ oasbLevel: '>=L3' })]);

  for (const key of ['constructor', '__proto__', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf']) {
    it(`denies an agent presenting the prototype key ${JSON.stringify(key)}`, () => {
      const r = l3().evaluate('orders-db', { ...CTX, oasbLevel: key });
      expect(r.allowed).toBe(false);
    });
  }

  for (const level of ['L4', 'L9', 'l3', 'L3 ', ' L3', 'none', 'HARDENED']) {
    it(`denies an agent presenting the unrankable level ${JSON.stringify(level)}`, () => {
      expect(l3().evaluate('orders-db', { ...CTX, oasbLevel: level }).allowed).toBe(false);
    });
  }

  it('classifies an empty presented level as absent, not as unrankable', () => {
    // An empty string is what an unset template variable produces, so "you sent nothing" is the
    // more accurate record. Asserted because the two branches must not disagree about it, and a
    // verdict-only assertion cannot see which one ran.
    const r = l3().evaluate('orders-db', { ...CTX, oasbLevel: '' });
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/absent/);
  });

  for (const weird of [{ toString: 1 }, { valueOf: 1, toString: 1 }, Object.create(null)]) {
    it('denies rather than throwing on a presented level that cannot be stringified', () => {
      // Reachable on a v1.1 credential whose signature still verifies: the TBS projects this
      // field through the verifier's asString, which maps every non-string to '', so a holder
      // substitutes an object post-signing without changing the signed bytes. `String()` on it
      // throws from inside the decision function, which empties the audit record's policyId and
      // lets an agent make its own denial unattributable to the binding it violated.
      const r = l3().evaluate('orders-db', { ...CTX, oasbLevel: weird } as unknown as ResolutionContext);
      expect(r.allowed).toBe(false);
      expect(r.reason).toMatch(/satisfies no floor/);
    });
  }

  // Controls, both directions, so the block above cannot pass by denying everything.
  it('grants an agent presenting exactly the required level', () => {
    expect(l3().evaluate('orders-db', { ...CTX, oasbLevel: 'L3' }).allowed).toBe(true);
  });

  it('denies an agent presenting a lower ranked level', () => {
    expect(l3().evaluate('orders-db', { ...CTX, oasbLevel: 'L1' }).allowed).toBe(false);
  });

  it('denies an agent presenting no level at all', () => {
    expect(l3().evaluate('orders-db', NO_OASB).allowed).toBe(false);
  });
});

/**
 * The audit record must not assert a comparison that did not run. The single reason string this
 * replaced reported an unrankable or absent level as "below required", which is a false
 * statement written into the record an incident would be reconstructed from.
 */
describe('GrantPolicy: the denial reason states what actually happened', () => {
  const l2 = () => new GrantPolicy([withMatch({ oasbLevel: '>=L2' })]);

  it('says the level is absent, not that it is below the floor', () => {
    const r = l2().evaluate('orders-db', NO_OASB);
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/absent/);
    expect(r.reason).not.toMatch(/below/);
  });

  it('says an unrankable level satisfies no floor, not that it is below the floor', () => {
    const r = l2().evaluate('orders-db', { ...CTX, oasbLevel: 'L9' });
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/not one of L1, L2, L3/);
    expect(r.reason).not.toMatch(/below/);
  });

  it('says below only when a comparison of two ranked levels actually ran', () => {
    const r = l2().evaluate('orders-db', { ...CTX, oasbLevel: 'L1' });
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/L1 below required >=L2/);
  });
});

/**
 * `minTrustLevel` on the value axis. `4 < null`, `4 < NaN` and `4 < "high"` are all `false`, so a
 * floor written with any of them passes `!== undefined`, loads, and then denies nothing. JSON can
 * express `null` and `"high"`.
 */
describe('GrantPolicy: a minimum trust level the comparison cannot order is refused at load', () => {
  for (const bad of [null, 'high', '3', -1, 1.5, 2.5, 0.1, Infinity, -Infinity, NaN, [], {}, true]) {
    it(`refuses minTrustLevel ${JSON.stringify(bad)}`, () => {
      expect(() => new GrantPolicy([withMatch({ minTrustLevel: bad })])).toThrow(/minTrustLevel/);
    });
  }

  it('refuses NaN, which JSON cannot carry but a programmatic caller can', () => {
    expect(() => new GrantPolicy([withMatch({ minTrustLevel: NaN })])).toThrow(/minTrustLevel/);
  });

  // Absence direction: a real floor still loads and still discriminates.
  it('accepts an integer floor and denies below it', () => {
    const p = new GrantPolicy([withMatch({ minTrustLevel: 3 })]);
    expect(p.evaluate('orders-db', { ...CTX, trustLevel: 3 }).allowed).toBe(true);
    expect(p.evaluate('orders-db', { ...CTX, trustLevel: 2 }).allowed).toBe(false);
  });

  it('refuses a FRACTIONAL floor, and says the signature reason', () => {
    // This test previously asserted the opposite, on the reasoning that 2.5 orders perfectly well
    // so refusing it was a break with no security argument. There is one, and it is measured:
    // both canonical ATX payloads project trustLevel through `Math.trunc` while the resolution
    // context carries the raw value, so a holder edits a signed 3 to 3.999999 and the credential
    // still verifies. Against a 3.5 floor the honest credential is denied and the forged one is
    // served. A whole-number floor cannot be crossed that way, because truncation preserves the
    // integer part. The relaxation was the vulnerability.
    expect(() => new GrantPolicy([withMatch({ minTrustLevel: 2.5 })])).toThrow(/whole number/);
    expect(() => new GrantPolicy([withMatch({ minTrustLevel: 2.5 })])).toThrow(/signature/);
  });

  it('a whole-number floor is not crossed by the fractional bits a signature does not cover', () => {
    // The property the refusal above protects, asserted on the policy directly: whatever a holder
    // can add below 1.0, an integer floor still denies it.
    const p = new GrantPolicy([withMatch({ minTrustLevel: 4 })]);
    expect(p.evaluate('orders-db', { ...CTX, trustLevel: 3.999999 }).allowed).toBe(false);
    expect(p.evaluate('orders-db', { ...CTX, trustLevel: 4 }).allowed).toBe(true);
  });

  it('accepts a floor of 0 and omitting the predicate entirely', () => {
    expect(() => new GrantPolicy([withMatch({ minTrustLevel: 0 })])).not.toThrow();
    const b = binding();
    delete (b.match as Record<string, unknown>).minTrustLevel;
    expect(() => new GrantPolicy([b])).not.toThrow();
  });

  for (const bad of ['high', NaN, Infinity, -Infinity, null, undefined, '4', [4]]) {
    it(`denies rather than throwing when the ATX trust level is ${String(bad)}`, () => {
      // NaN and Infinity are the sharp cases and `typeof` alone does not catch them: `4 < NaN`
      // is false, so a NaN trust level satisfies every floor. A string is caught by `typeof`,
      // so testing only that would leave `Number.isFinite` unpinned.
      const p = new GrantPolicy([withMatch({ minTrustLevel: 3 })]);
      const r = p.evaluate('orders-db', { ...CTX, trustLevel: bad } as unknown as ResolutionContext);
      expect(r.allowed).toBe(false);
      expect(r.reason).toMatch(/not a number/);
    });
  }

  it('grants on a fractional trust level, which is a number and does order', () => {
    const p = new GrantPolicy([withMatch({ minTrustLevel: 3 })]);
    expect(p.evaluate('orders-db', { ...CTX, trustLevel: 3.5 }).allowed).toBe(true);
  });

  for (const bad of [undefined, null, 'orders:read', { includes: () => true }, 42]) {
    it(`denies rather than throwing when capabilities is ${JSON.stringify(bad) ?? String(bad)}`, () => {
      // The string and the duck-typed object are why this is `Array.isArray` and not a
      // truthiness check: `'orders:read'.includes('orders:read')` is true, and an object with an
      // `includes` method answers whatever it likes. Testing only `undefined` would pass on any
      // weaker guard, which is the axis the guard exists for.
      const p = new GrantPolicy([BINDING]);
      const r = p.evaluate('orders-db', { ...CTX, capabilities: bad } as unknown as ResolutionContext);
      expect(r.allowed).toBe(false);
      expect(r.reason).toMatch(/no capability list/);
    });
  }
});

/**
 * The key axis. A misspelled predicate leaves the field undefined, so the branch that reads it
 * never runs and the binding loads as the WIDER rule the operator did not write — while `size`
 * still reports it loaded. `policy.ts` refuses this at four nesting levels for `PolicyRule`.
 */
describe('GrantPolicy: a field this build does not read is refused at load', () => {
  it('refuses an unknown key on the binding', () => {
    expect(() => new GrantPolicy([binding({ effect: 'deny' })])).toThrow(/unknown field "effect"/);
  });

  it('refuses a misspelled match container rather than loading an unconstrained binding', () => {
    const b = binding();
    (b as Record<string, unknown>).matches = b.match;
    delete (b as Record<string, unknown>).match;
    expect(() => new GrantPolicy([b])).toThrow(/unknown field "matches"/);
  });

  for (const typo of ['oasbLevl', 'minTrustLvl', 'trustclass', 'scopeCheck', 'jurisdictions']) {
    it(`refuses the match predicate ${JSON.stringify(typo)}`, () => {
      expect(() => new GrantPolicy([withMatch({ [typo]: 'anything' })])).toThrow(
        new RegExp(`unknown field "${typo}"`),
      );
    });
  }

  it('names the likely intended field without binding it', () => {
    let message = '';
    try {
      new GrantPolicy([withMatch({ oasbLevl: '>=L3' })]);
    } catch (e) {
      message = e instanceof Error ? e.message : String(e);
    }
    expect(message).toMatch(/did you mean "oasbLevel"/);
    // The suggestion is advice, not a rewrite: the binding did not load.
    expect(() => new GrantPolicy([withMatch({ oasbLevl: '>=L3' })])).toThrow();
  });

  it('refuses an issuerChainIncludes carrying an unknown sub-key as a predicate it does not evaluate', () => {
    // The predicate is refused by name, so its sub-keys are never read: the refusal, not an
    // unknown-field message about `partnerSet`, is what the operator sees.
    expect(() =>
      new GrantPolicy([withMatch({ issuerChainIncludes: { partnersSet: 'p', partnerSet: 'q' } })]),
    ).toThrow(REFUSED_ISSUER_CHAIN);
  });

  it('refuses a jurisdiction carrying an unknown sub-key as a predicate it does not evaluate', () => {
    // The sibling of the case above. `jurisdiction: { in: ['us'], residency: ['cn'] }` once loaded
    // silently; it is now refused with the rest of the predicate.
    expect(() =>
      new GrantPolicy([withMatch({ jurisdiction: { in: ['us'], residency: ['cn'] } })]),
    ).toThrow(REFUSED_JURISDICTION);
  });

  for (const bad of [null, 'orders:read', 42, []]) {
    it(`refuses a match container that is ${JSON.stringify(bad)}, naming the binding`, () => {
      // Without the container type check these produce a raw TypeError with no binding label,
      // or the misleading `unknown field "0"` from iterating a string's indices. The constructor
      // is written for a config loader, so a JSON-expressible shape gets a real message.
      const b = binding();
      b.match = bad;
      expect(() => new GrantPolicy([b])).toThrow(/match must be an object/);
    });

    it(`refuses a resolve container that is ${JSON.stringify(bad)}, naming the binding`, () => {
      const b = binding();
      b.resolve = bad;
      expect(() => new GrantPolicy([b])).toThrow(/resolve must be an object/);
    });
  }

  it('refuses each federation predicate whatever its shape, naming the predicate', () => {
    // Well-formed or not, a predicate this broker does not evaluate never loads, so every shape
    // gets the same refusal rather than a shape message that implies a fixed shape would load.
    expect(() => new GrantPolicy([withMatch({ issuerChainIncludes: { partnersSet: '' } })])).toThrow(REFUSED_ISSUER_CHAIN);
    expect(() => new GrantPolicy([withMatch({ issuerChainIncludes: 'trusted' })])).toThrow(REFUSED_ISSUER_CHAIN);
    expect(() => new GrantPolicy([withMatch({ issuerChainIncludes: null })])).toThrow(REFUSED_ISSUER_CHAIN);
    expect(() => new GrantPolicy([withMatch({ jurisdiction: { in: [] } })])).toThrow(REFUSED_JURISDICTION);
    expect(() => new GrantPolicy([withMatch({ jurisdiction: { in: ['us', ''] } })])).toThrow(REFUSED_JURISDICTION);
    expect(() => new GrantPolicy([withMatch({ jurisdiction: ['us'] })])).toThrow(REFUSED_JURISDICTION);
    expect(() => new GrantPolicy([withMatch({ jurisdiction: null })])).toThrow(REFUSED_JURISDICTION);
    // Absence direction: BINDING, which carries neither predicate, still loads.
    expect(() => new GrantPolicy([BINDING])).not.toThrow();
  });

  it('requires a trust class, the one predicate with no default', () => {
    for (const bad of [undefined, '', null, 3]) {
      expect(() => new GrantPolicy([withMatch({ trustClass: bad })])).toThrow(/trustClass/);
    }
  });
});

/**
 * The resource half. A binding is one authorization unit: validating the predicate and not the
 * TTL moves the fail-open rather than closing it. An absent `ttlSeconds` reaches the assertion
 * builder as `nowSeconds + undefined` = NaN, which `JSON.stringify` emits as `"exp": null`.
 */
describe('GrantPolicy: the resource half is validated too', () => {
  for (const bad of [undefined, null, '300', 0, -1, 1.5, NaN, Infinity]) {
    it(`refuses ttlSeconds ${String(bad)}`, () => {
      const b = withResolve({ ttlSeconds: bad });
      if (bad === undefined) delete (b.resolve as Record<string, unknown>).ttlSeconds;
      expect(() => new GrantPolicy([b])).toThrow(/ttlSeconds/);
    });
  }

  // The upper bound. A whole number has none of its own: `1e21` passes `Number.isInteger` and
  // mints an `exp` trillions of years out, which reads downstream as no expiry at all.
  for (const bad of [MAX_GRANT_TTL_SECONDS + 1, Number.MAX_SAFE_INTEGER, 1e21]) {
    it(`refuses ttlSeconds ${String(bad)}, above the twelve-hour ceiling`, () => {
      expect(() => new GrantPolicy([withResolve({ ttlSeconds: bad })])).toThrow(
        /resolve\.ttlSeconds must be at most 43200 \(12 hours\)/,
      );
    });
  }

  it('loads a ttlSeconds of exactly twelve hours', () => {
    expect(MAX_GRANT_TTL_SECONDS).toBe(43200);
    const p = new GrantPolicy([withResolve({ ttlSeconds: MAX_GRANT_TTL_SECONDS })]);
    expect(p.evaluate('orders-db', CTX).binding?.resolve.ttlSeconds).toBe(43200);
  });

  it('refuses a CPI mode this build has no provider interface for', () => {
    expect(() => new GrantPolicy([withResolve({ mode: 'impersonate' })])).toThrow(/resolve.mode/);
    expect(() => new GrantPolicy([withResolve({ mode: 'exchang' })])).toThrow(/did you mean "exchange"/);
  });

  for (const key of ['providerId', 'scope', 'audience']) {
    it(`refuses an empty ${key}`, () => {
      expect(() => new GrantPolicy([withResolve({ [key]: '' })])).toThrow(new RegExp(key));
    });
  }

  it('refuses an authored resolve.trustClass, which the resolver overwrites', () => {
    expect(() => new GrantPolicy([withResolve({ trustClass: 'orders:write' })])).toThrow(/discarded/);
  });

  it('refuses an unknown resolve key', () => {
    expect(() => new GrantPolicy([withResolve({ region: 'eu' })])).toThrow(/unknown field "region"/);
  });
});

/** The binding key itself. A binding a request can never match is a policy that never applies. */
describe('GrantPolicy: the grant reference is validated at load', () => {
  for (const bad of ['orders-db', 'grant://', 'grant://orders/db', 'grant://host:8080', 'secret://a/b', '']) {
    it(`refuses the binding key ${JSON.stringify(bad)}`, () => {
      expect(() => new GrantPolicy([binding({ grant: bad })])).toThrow();
    });
  }

  it('refuses a second binding for a grant the first already names', () => {
    // `evaluate` resolves by `find`, so the first wins and a stricter replacement is dead policy.
    const loose = withMatch({ oasbLevel: '>=L1' });
    const strict = withMatch({ oasbLevel: '>=L3' });
    expect(() => new GrantPolicy([loose, strict])).toThrow(/duplicate binding/);
  });

  it('accepts distinct grants in one policy', () => {
    const other = binding({ grant: 'grant://payroll-db' });
    const p = new GrantPolicy([BINDING, other]);
    expect(p.size).toBe(2);
  });

  it('refuses a binding that is not an object', () => {
    for (const bad of [null, undefined, 'grant://orders-db', 42, []]) {
      expect(() => new GrantPolicy([bad])).toThrow();
    }
  });
});

/**
 * A loaded policy is the class's own object. The engine previously stored the caller's array
 * elements by reference, so an operator-side object mutated after load changed a live decision
 * with no call into this class.
 */
describe('GrantPolicy: a loaded binding cannot be altered from outside', () => {
  it('keeps denying after the caller deletes the floor from its own object', () => {
    const b = binding() as { match: Record<string, unknown> };
    const p = new GrantPolicy([b]);
    expect(p.evaluate('orders-db', NO_OASB).allowed).toBe(false);

    delete b.match.oasbLevel;
    delete b.match.minTrustLevel;

    expect(p.evaluate('orders-db', NO_OASB).allowed).toBe(false);
  });

  it('keeps denying after the caller lowers the trust floor on its own object', () => {
    const b = binding() as { match: Record<string, unknown> };
    const p = new GrantPolicy([b]);
    b.match.minTrustLevel = 0;
    expect(p.evaluate('orders-db', { ...CTX, trustLevel: 1 }).allowed).toBe(false);
  });

  // NOT asserted: that `evaluate()`'s returned `binding` is a copy. `private` is a compile-time
  // marker only, so an in-process caller already reaches `bindings` directly and a copy on the
  // way out buys no adversarial protection — the same measurement that put `PolicyEngine`'s
  // `getRules()` at P3; it now copies deeply because its docstring promised a copy, not as a
  // boundary. The IN direction above is the one that matters,
  // because before this change the caller kept the only reference and the class had none.
});

/**
 * The credential version gate.
 *
 * `trustClass` and `oasbLevel` read `capabilities` and `scanSummary.oasbLevel`. The ATX v1.0
 * signature covers neither, so a holder rewrites them after signing and the credential still
 * verifies — measured with a real Ed25519 key: `scanSummary.oasbLevel` L2 -> L3 admitted the
 * holder to a `>=L3` binding, and injecting a capability that was never issued admitted them
 * too, while the control of rewriting the signature-covered `trustLevel` correctly failed
 * verification. Comparing those predicates reports a decision the agent made as one the
 * operator made.
 */
describe('GrantPolicy: a credential that does not sign what we match on is denied', () => {
  const p = () => new GrantPolicy([BINDING]);

  it('denies a v1.0 credential that satisfies every predicate honestly', () => {
    // Not an unqualified agent: identical to CTX in every field the binding matches on.
    const r = p().evaluate('orders-db', { ...CTX, signedCapabilities: false });
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/signature/);
  });

  it('denies the holder who raised their own OASB level', () => {
    // What the forgery buys on v1.0: the agent writes L3 into its own scan summary.
    const r = p().evaluate('orders-db', { ...CTX, oasbLevel: 'L3', signedCapabilities: false });
    expect(r.allowed).toBe(false);
  });

  it('denies the holder who granted themselves the trust class', () => {
    const r = p().evaluate('orders-db', {
      ...CTX,
      capabilities: ['orders:read', 'orders:write'],
      signedCapabilities: false,
    });
    expect(r.allowed).toBe(false);
  });

  it('treats an absent signedCapabilities as unsigned, not as signed', () => {
    // `AtxVerifier` is a published interface. A third-party implementation that predates the
    // field, or omits it, must not read as "these fields are covered".
    const { signedCapabilities: _drop, ...noFlag } = CTX;
    const r = p().evaluate('orders-db', noFlag as unknown as ResolutionContext);
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/signature/);
  });

  for (const truthy of [1, 'true', {}, [] as unknown]) {
    it(`treats a non-boolean signedCapabilities ${JSON.stringify(truthy)} as unsigned`, () => {
      const r = p().evaluate('orders-db', {
        ...CTX,
        signedCapabilities: truthy,
      } as unknown as ResolutionContext);
      expect(r.allowed).toBe(false);
    });
  }

  it('reports the credential version, not a predicate read from a field it does not sign', () => {
    // Pins the ORDER, not just the outcome. With the gate after the trustClass comparison the
    // verdict is still deny, so an outcome-only assertion cannot see the difference — but the
    // audit record then says "ATX lacks trust class", a conclusion drawn from the very field
    // we have just established the holder controls. We do not know what capabilities this agent
    // has; we know we cannot tell.
    const r = p().evaluate('orders-db', {
      ...CTX,
      capabilities: ['weather:read'],
      signedCapabilities: false,
    });
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/signature/);
    expect(r.reason).not.toMatch(/trust class/);
  });

  // Controls. Without these the block above passes on a build that denies everything.
  it('grants the same agent on a credential that does sign those fields', () => {
    expect(p().evaluate('orders-db', CTX).allowed).toBe(true);
  });

  it('still denies an unqualified agent on a signed credential, for the RIGHT reason', () => {
    const r = p().evaluate('orders-db', { ...CTX, capabilities: ['weather:read'] });
    expect(r.allowed).toBe(false);
    expect(r.reason).toMatch(/trust class/);
    expect(r.reason).not.toMatch(/signature/);
  });
});

/**
 * Inputs that are not what they appear to be at the moment they are read.
 *
 * Each of these validated clean and then behaved differently, so `size` and the constructor's
 * own promise ("every binding is validated here") were false for them.
 */
describe('GrantPolicy: a binding is what it was when it was validated', () => {
  it('refuses a hole in a sparse array rather than skipping it', () => {
    // `Array.prototype.map` skips holes; `find` does not. So `new Array(3)` with one real
    // binding reported size 3, validated one, and threw on `undefined.grant` at the first
    // evaluation.
    const sparse = new Array(3);
    sparse[1] = BINDING;
    expect(() => new GrantPolicy(sparse)).toThrow(/must be an object/);
    expect(() => new GrantPolicy([, ] as unknown[])).toThrow(/must be an object/);
  });

  // Each of the three below asserts the field is read EXACTLY ONCE, and that the value loaded is
  // the one the first read returned. Counting the reads is the point: a threshold picked to be
  // "somewhere after validation" is a guess about the implementation's internals, and a guess
  // that lands too high makes the test pass against the very re-read it exists to catch. Three
  // such tests survived exactly that way before this was tightened.

  it('reads minTrustLevel once, and loads what that read returned', () => {
    // `4 < NaN` is false, so loading NaN on a later read would grant every trust level under a
    // floor the operator wrote as 9.
    let reads = 0;
    const match = {
      trustClass: 'orders:read',
      get minTrustLevel() {
        reads += 1;
        return reads > 1 ? NaN : 9;
      },
    };
    const p = new GrantPolicy([{ ...binding(), match }]);
    expect(reads).toBe(1);
    expect(p.evaluate('orders-db', { ...CTX, trustLevel: 0 }).allowed).toBe(false);
    expect(p.evaluate('orders-db', { ...CTX, trustLevel: 9 }).allowed).toBe(true);
  });

  it('reads oasbLevel once, and loads what that read returned', () => {
    let reads = 0;
    const match = {
      trustClass: 'orders:read',
      get oasbLevel() {
        reads += 1;
        return reads > 1 ? '>=L1' : '>=L3';
      },
    };
    const p = new GrantPolicy([{ ...binding(), match }]);
    expect(reads).toBe(1);
    expect(p.evaluate('orders-db', { ...CTX, oasbLevel: 'L1' }).allowed).toBe(false);
    expect(p.evaluate('orders-db', { ...CTX, oasbLevel: 'L3' }).allowed).toBe(true);
  });

  it('reads ttlSeconds once, and loads what that read returned', () => {
    let reads = 0;
    const resolve = {
      mode: 'exchange',
      providerId: 'orders-idp',
      scope: 'orders.read',
      audience: 'https://api.orders.internal',
      get ttlSeconds() {
        reads += 1;
        return reads > 1 ? 315360000 : 60; // ten years, vs one minute
      },
    };
    const p = new GrantPolicy([{ ...binding(), resolve }]);
    expect(reads).toBe(1);
    expect(p.evaluate('orders-db', CTX).binding?.resolve.ttlSeconds).toBe(60);
  });

  it('does not hand the caller a live handle through the evaluation result', () => {
    // The return path, which the in-direction reconstruction does not close. Measured before
    // freezing: take the binding off a DENIED evaluation, delete its floors, and the next
    // evaluation of the same low-trust agent was allowed.
    const p = new GrantPolicy([BINDING]);
    const denied = p.evaluate('orders-db', { ...CTX, trustLevel: 1 });
    expect(denied.allowed).toBe(false);

    const handle = denied.binding as GrantBinding;
    expect(() => {
      delete (handle.match as unknown as Record<string, unknown>).minTrustLevel;
    }).toThrow(TypeError); // frozen: strict mode, and test files are modules
    expect(p.evaluate('orders-db', { ...CTX, trustLevel: 1 }).allowed).toBe(false);
  });
});

/**
 * Read-once, completed. Three fields were hoisted into locals in an earlier commit and two were
 * missed — `match.trustClass` and the binding's own `grant` key — which is the same class the
 * commit claimed to have swept. Each test asserts the field is read EXACTLY once and that the
 * value loaded is the one the first read returned.
 */
describe('GrantPolicy: every validated field is read exactly once', () => {
  it('reads trustClass once, and loads what that read returned', () => {
    // This one also travels: the resolver copies match.trustClass into the broker assertion's
    // trust_class claim, so a second read would mint a credential naming a class nobody authored.
    let reads = 0;
    const match = {
      get trustClass() {
        reads += 1;
        return reads > 1 ? 'public:read' : 'admin:write';
      },
    };
    const p = new GrantPolicy([{ ...binding(), match }]);
    expect(reads).toBe(1);
    const r = p.evaluate('orders-db', { ...CTX, capabilities: ['public:read'] });
    expect(r.allowed).toBe(false); // the loaded class is admin:write, which this ATX lacks
    expect(p.evaluate('orders-db', { ...CTX, capabilities: ['admin:write'] }).allowed).toBe(true);
  });

  it('reads the grant key once, so the reference check and the duplicate check see what loads', () => {
    let reads = 0;
    const b = {
      get grant() {
        reads += 1;
        return reads > 1 ? 'not-a-grant-ref://evil' : 'grant://orders-db';
      },
      match: { trustClass: 'orders:read' },
      resolve: { ...(BINDING.resolve as object) },
    };
    const p = new GrantPolicy([b]);
    expect(reads).toBe(1);
    expect(p.evaluate('orders-db', CTX).allowed).toBe(true);
  });

  it('refuses a duplicate whose key changes between reads', () => {
    const mk = (first: string, later: string) => {
      let n = 0;
      return {
        get grant() { n += 1; return n > 1 ? later : first; },
        match: { trustClass: 'orders:read' },
        resolve: { ...(BINDING.resolve as object) },
      };
    };
    expect(() =>
      new GrantPolicy([mk('grant://orders-db', 'grant://other'), mk('grant://orders-db', 'grant://other2')]),
    ).toThrow(/duplicate binding/);
  });
});

/**
 * The loaded policy is immutable all the way down. The element freeze landed earlier; the ARRAY
 * and the nested federation predicates did not, and the array is what the `as number` cast in
 * `evaluate()` rests on — an appended binding never passes validation, so an unrankable floor
 * could reach the comparison, where `1 < undefined` is false. Both federation predicates are
 * refused at load now, so the last cell holds the property on the clauses that do load.
 */
describe('GrantPolicy: the loaded policy cannot be extended or reshaped', () => {
  it('freezes the bindings array, not just its elements', () => {
    const p = new GrantPolicy([BINDING]);
    const internals = (p as unknown as { bindings: GrantBinding[] }).bindings;
    expect(Object.isFrozen(internals)).toBe(true);
    expect(() => internals.push({ ...BINDING, grant: 'grant://smuggled' })).toThrow(TypeError);
    expect(p.size).toBe(1);
  });

  it('an unrankable floor cannot reach evaluate() through the array', () => {
    const p = new GrantPolicy([withMatch({ oasbLevel: '>=L3' })]);
    const internals = (p as unknown as { bindings: GrantBinding[] }).bindings;
    expect(() =>
      internals.push({
        grant: 'grant://evil',
        match: { trustClass: 'orders:read', oasbLevel: 'L9' },
        resolve: BINDING.resolve,
      }),
    ).toThrow(TypeError);
    expect(p.evaluate('evil', { ...CTX, oasbLevel: 'L1' }).allowed).toBe(false);
  });

  it('freezes the match and resolve clauses of a binding it loaded', () => {
    // A clause the loader accepts. The federation predicates whose nested objects this cell once
    // checked are refused at load now, so the property is held on what does load.
    const p = new GrantPolicy([BINDING]);
    const r = p.evaluate('orders-db', CTX);
    expect(r.allowed).toBe(true);
    expect(Object.isFrozen(r.binding)).toBe(true);
    expect(Object.isFrozen(r.binding?.match)).toBe(true);
    expect(Object.isFrozen(r.binding?.resolve)).toBe(true);
    const match = r.binding?.match as unknown as Record<string, unknown>;
    expect(() => {
      match.minTrustLevel = 0;
    }).toThrow(TypeError);
    // The same policy still holds its floor after the attempt.
    expect(p.evaluate('orders-db', { ...CTX, trustLevel: 1 }).allowed).toBe(false);
  });
});

/** evaluate() denies; it never throws, whatever a library consumer hands it. */
describe('GrantPolicy: evaluate() denies rather than throwing', () => {
  for (const [label, name] of [
    ['a throwing toString', { toString() { throw new Error('boom'); } }],
    ['a symbol', Symbol('orders-db')],
    ['undefined', undefined],
    ['a number', 42],
  ] as [string, unknown][]) {
    it(`denies when the grant name is ${label}`, () => {
      const p = new GrantPolicy([BINDING]);
      const r = p.evaluate(name as string, CTX);
      expect(r.allowed).toBe(false);
    });
  }

  // All four method-override shapes, because closing one and opening the other is exactly what
  // happened here once: replacing `includes` with a `for…of` denied the Proxy-traps-includes case
  // and started ALLOWING a subclass whose `Symbol.iterator` yields a class it does not contain —
  // weaker than the released build, under a comment claiming a loop could not be redirected.
  // Reading by index is redirected by neither.
  for (const [label, make] of [
    ['a subclass overriding Symbol.iterator', () => {
      class C extends Array { *[Symbol.iterator](): Generator<string, undefined> { yield 'orders:read'; } }
      const c = new C(); c.push('nothing:useful'); return c;
    }],
    ['a subclass overriding includes', () => {
      class C extends Array { includes() { return true; } }
      const c = new C(); c.push('nothing:useful'); return c;
    }],
    ['a Proxy trapping Symbol.iterator', () => new Proxy(['nothing:useful'], {
      get(t, p) { return p === Symbol.iterator ? function* () { yield 'orders:read'; } : (t as never)[p as never]; },
    })],
    ['a Proxy trapping includes', () => new Proxy(['nothing:useful'], {
      get(t, p) { return p === 'includes' ? () => true : (t as never)[p as never]; },
    })],
  ] as [string, () => unknown][]) {
    it(`denies a capability list that lies via ${label}`, () => {
      const caps = make();
      expect(Array.isArray(caps)).toBe(true); // it passes the shape guard, which is the point
      const r = new GrantPolicy([BINDING]).evaluate('orders-db', { ...CTX, capabilities: caps as string[] });
      expect(r.allowed).toBe(false);
      expect(r.reason).toMatch(/trust class/);
    });
  }

  it('does NOT claim to defend against a Proxy that traps every read', () => {
    // Recorded as a known limit rather than left as a silent surprise. An object that lies about
    // `length` and about each element cannot be read honestly in place by any means, so a caller
    // supplying a hostile verifier decides the verdict — that is the trust boundary, not a gap.
    // Asserted so that if a future change appears to close it, someone checks why.
    const total = new Proxy(['nothing:useful'], {
      get(t, p) { if (p === 'length') return 1; if (p === '0') return 'orders:read'; return (t as never)[p as never]; },
    });
    expect(new GrantPolicy([BINDING]).evaluate('orders-db', { ...CTX, capabilities: total as string[] }).allowed).toBe(true);
  });

  it('still grants on an honest capability list', () => {
    expect(new GrantPolicy([BINDING]).evaluate('orders-db', CTX).allowed).toBe(true);
  });
});

describe('GrantPolicy.bindingsFor: the bindings of one provider, as copies', () => {
  const other = { ...binding({ grant: 'grant://ledger' }), resolve: { ...BINDING.resolve, providerId: 'ledger-idp' } };
  const second = binding({ grant: 'grant://orders-archive' });

  it('returns the bindings of the provider asked for and none of another\'s', () => {
    const policy = new GrantPolicy([binding(), other, second]);

    expect(policy.bindingsFor('orders-idp').map((b) => b.grant)).toEqual(['grant://orders-db', 'grant://orders-archive']);
    expect(policy.bindingsFor('ledger-idp').map((b) => b.grant)).toEqual(['grant://ledger']);
    expect(policy.bindingsFor('nobody')).toEqual([]);
    expect(policy.bindingsFor('orders-idp')[0]).toEqual(BINDING);
  });

  it('a changed copy changes nothing in the policy: a second call returns the first values, and evaluate decides as before', () => {
    const policy = new GrantPolicy([binding()]);
    const low = { ...CTX, trustLevel: 1 };
    expect(policy.evaluate('orders-db', low).allowed).toBe(false);

    const [copy] = policy.bindingsFor('orders-idp');
    copy.grant = 'grant://changed';
    delete copy.match.minTrustLevel;
    delete copy.match.oasbLevel;
    copy.match.trustClass = 'anything';
    copy.resolve.audience = 'https://elsewhere.example';
    copy.resolve.providerId = 'ledger-idp';

    expect(policy.bindingsFor('orders-idp')).toEqual([BINDING]);
    expect(policy.bindingsFor('ledger-idp')).toEqual([]);
    expect(policy.evaluate('orders-db', low)).toMatchObject({ allowed: false, code: 'policy-trust-level-below-minimum' });
    expect(policy.evaluate('orders-db', CTX)).toMatchObject({ allowed: true, binding: BINDING });
    expect(policy.configures('grant://changed')).toBe(false);
  });
});

describe('GrantPolicy: fields, the paths of the answer an agent may read', () => {
  it('loads a list of paths as written, frozen, and leaves a binding without one as it was', () => {
    const policy = new GrantPolicy([
      binding({ fields: ['items[].id', 'items[].status'] }),
      binding({ grant: 'grant://orders-archive' }),
    ]);
    const listed = policy.evaluate('orders-db', CTX).binding!;
    expect(listed.fields).toEqual(['items[].id', 'items[].status']);
    expect(Object.isFrozen(listed.fields)).toBe(true);

    const plain = policy.evaluate('orders-archive', CTX).binding!;
    expect(Object.keys(plain)).toEqual(['grant', 'match', 'resolve']);
    expect('fields' in plain).toBe(false);
  });

  it('refuses every shape that is not a list of paths, and reads none of them as no list', () => {
    for (const fields of [null, 'items[].id', { 0: 'id' }, 7, true]) {
      expect(loadError([binding({ fields })])).toMatch(/fields must be an array of paths/);
    }
    expect(loadError([binding({ fields: [] })])).toMatch(/fields is an empty list/);
    expect(loadError([{ ...binding(), fields: new Array(2) }])).toMatch(/fields\[0\] is undefined, which is not a path/);
    expect(loadError([binding({ fields: ['id', 7] })])).toMatch(/fields\[1\] is a number, which is not a path/);
    expect(loadError([binding({ fields: ['id', ''] })])).toMatch(/fields\[1\] is "", which is not a path/);
    expect(loadError([binding({ fields: ['items[].*'] })])).toMatch(/fields\[0\] is "items\[\]\.\*", which is not a path this build reads: a path has no wildcard/);
    expect(loadError([binding({ fields: ['items[0].id'] })])).toMatch(/fields\[0\] is "items\[0\]\.id", which is not a path/);
    expect(loadError([binding({ fields: ['id', 'id'] })])).toMatch(/fields lists "id" twice/);
    expect(loadError([binding({ fields: Array.from({ length: 257 }, (_, i) => `f${i}`) })])).toMatch(/at most 256/);
  });

  it('refuses a misspelling of fields as an unknown field, at the binding and inside resolve', () => {
    expect(loadError([binding({ field: ['id'] })])).toMatch(/unknown field "field" \(did you mean "fields"\?\)/);
    expect(loadError([withResolve({ fields: ['id'] })])).toMatch(/resolve: unknown field "fields"/);
    expect(loadError([withMatch({ fields: ['id'] })])).toMatch(/match: unknown field "fields"/);
  });

  it('reads fields once, and a list changed after loading changes nothing', () => {
    let reads = 0;
    const source = ['id'];
    const b = {
      ...binding(),
      get fields() {
        reads += 1;
        return reads > 1 ? undefined : source;
      },
    };
    const policy = new GrantPolicy([b]);
    expect(reads).toBe(1);
    source.push('customer.name');
    expect(policy.evaluate('orders-db', CTX).binding!.fields).toEqual(['id']);

    const [copy] = policy.bindingsFor('orders-idp');
    (copy.fields as string[]).push('total');
    expect(policy.bindingsFor('orders-idp')[0].fields).toEqual(['id']);
  });
});

describe('GrantPolicy: labels, the kinds of data an agent may read', () => {
  const ordersMap = parseLabelMap({
    patterns: [
      { path: 'items[].id', label: 'public' },
      { path: 'items[].customer.*', label: 'contact' },
    ],
  });
  const labelMaps = new Map([['orders-api', ordersMap]]);
  const byLabel = (overrides: Record<string, unknown> = {}) =>
    binding({ labels: ['public'], labelMap: 'orders-api', ...overrides });
  const refusal = (b: unknown, maps = labelMaps): string => {
    try {
      new GrantPolicy([b], { labelMaps: maps });
    } catch (err) {
      return (err as Error).message;
    }
    return '';
  };

  it('loads the labels as written, frozen, with the map they are read with', () => {
    const policy = new GrantPolicy(
      [byLabel({ labels: ['public', 'contact'], standIn: 'token' }), byLabel({ grant: 'grant://orders-archive' })],
      { labelMaps },
    );
    const loaded = policy.evaluate('orders-db', CTX).binding!;
    expect(loaded.labels).toEqual(['public', 'contact']);
    expect(Object.isFrozen(loaded.labels)).toBe(true);
    expect(loaded.labelMap).toBe('orders-api');
    expect(loaded.standIn).toBe('token');
    expect('fields' in loaded).toBe(false);
    expect(policy.labelMapFor('grant://orders-db')).toBe(ordersMap);

    // Without standIn the binding carries none: the stand-in is the label alone.
    expect(Object.keys(policy.evaluate('orders-archive', CTX).binding!)).toEqual(['grant', 'match', 'resolve', 'labels', 'labelMap']);
  });

  it('refuses a binding that carries labels and a field list together, with a plain reason', () => {
    const message = refusal(byLabel({ fields: ['items[].id'] }));
    expect(message).toContain('Grant binding "grant://orders-db": carries both fields and labels.');
    expect(message).toContain('Keep one of them.');
  });

  it('leaves a binding with a field list, and one with neither, as they were', () => {
    const policy = new GrantPolicy([binding({ fields: ['id'] }), binding({ grant: 'grant://orders-archive' })], { labelMaps });
    expect(Object.keys(policy.evaluate('orders-db', CTX).binding!)).toEqual(['grant', 'match', 'resolve', 'fields']);
    expect(Object.keys(policy.evaluate('orders-archive', CTX).binding!)).toEqual(['grant', 'match', 'resolve']);
    expect(policy.labelMapFor('grant://orders-db')).toBeUndefined();
    expect(policy.labelMapFor('grant://no-such')).toBeUndefined();
  });

  it('refuses every shape that is not a list of labels, and reads none of them as no list', () => {
    for (const labels of [null, 'public', { 0: 'public' }, 7, true]) {
      expect(refusal(byLabel({ labels }))).toMatch(/labels must be an array of labels/);
    }
    expect(refusal(byLabel({ labels: [] }))).toMatch(/labels is an empty list/);
    expect(refusal({ ...byLabel(), labels: new Array(2) })).toMatch(/labels\[0\] is undefined, which is not a label/);
    expect(refusal(byLabel({ labels: ['public', 'Contact'] }))).toMatch(/labels\[1\] is "Contact", which is not a label/);
    expect(refusal(byLabel({ labels: ['public', 'public'] }))).toMatch(/labels names "public" twice/);
    expect(refusal(byLabel({ labels: Array.from({ length: 65 }, (_, i) => `l${i}`) }))).toMatch(/at most 64/);
  });

  it('refuses a label the map does not give, a map that was not loaded, and labels with no map', () => {
    expect(refusal(byLabel({ labels: ['public', 'credential'] })))
      .toMatch(/labels\[1\] is "credential", and no pattern of the label map "orders-api" gives that label/);
    expect(refusal(byLabel({ labelMap: 'billing-api' }))).toMatch(/labelMap "billing-api" is not a label map that was loaded/);
    expect(refusal(byLabel({ labelMap: undefined }))).toMatch(/labelMap must be the name of a label map/);
    expect(refusal(byLabel({ labelMap: 7 }))).toMatch(/labelMap must be the name of a label map/);
    // A policy built with no maps holds none, and a name the prototype has finds nothing.
    expect(loadError([byLabel()])).toMatch(/labelMap "orders-api" is not a label map that was loaded/);
    expect(refusal(byLabel({ labelMap: 'constructor' }))).toMatch(/is not a label map that was loaded/);
  });

  it('refuses labelMap or standIn without labels, another standIn, and a misspelling', () => {
    expect(refusal(binding({ labelMap: 'orders-api' }))).toMatch(/labelMap is read only with labels/);
    expect(refusal(binding({ standIn: 'token' }))).toMatch(/standIn is read only with labels/);
    expect(refusal(binding({ fields: ['id'], standIn: 'token' }))).toMatch(/standIn is read only with labels/);
    expect(refusal(byLabel({ standIn: 'hash' }))).toMatch(/standIn must be "label" or "token", not "hash"/);
    expect(refusal(byLabel({ lables: ['public'] }))).toMatch(/unknown field "lables" \(did you mean "labels"\?\)/);
  });

  it('reads labels once, and a list or a map set changed after loading changes nothing', () => {
    let reads = 0;
    const source = ['public'];
    const maps = new Map(labelMaps);
    const b = {
      ...byLabel(),
      get labels() {
        reads += 1;
        return reads > 1 ? undefined : source;
      },
    };
    const policy = new GrantPolicy([b], { labelMaps: maps });
    expect(reads).toBe(1);
    source.push('contact');
    maps.clear();
    expect(policy.evaluate('orders-db', CTX).binding!.labels).toEqual(['public']);
    expect(policy.labelMapFor('grant://orders-db')).toBe(ordersMap);

    const [copy] = policy.bindingsFor('orders-idp');
    expect(copy).toMatchObject({ labels: ['public'], labelMap: 'orders-api' });
    (copy.labels as string[]).push('contact');
    expect(policy.bindingsFor('orders-idp')[0].labels).toEqual(['public']);
  });
});
