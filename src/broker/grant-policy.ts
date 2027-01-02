/**
 * Grant policy — the *resource grant* half of the decision/enforcement split (AAP §3, §7).
 *
 * Maps a grant name to a concrete resource binding (CPI mode, provider, scope, audience,
 * TTL) and the match predicates an agent's verified ATX must satisfy. This is local,
 * operator-owned configuration; it never travels with the agent.
 *
 * The grammar is federation-aware from v1 so federation lights up later with no grammar
 * change (AAP §7.1). A v1 broker MUST parse the full clause — including the federation-only
 * predicates `issuerChainIncludes` and `jurisdiction` — and MUST NOT treat a predicate as
 * satisfied without evaluating it. This broker evaluates neither, so it REFUSES to load a
 * clause that carries either one, naming the predicate in the load error: a clause is enforced
 * whole or not loaded (AAP-BROKER-PROFILE §7.1). It enforces `trustClass`, `oasbLevel`, mode,
 * scope, and ttl, the predicates that section requires at every conformance level.
 * `minTrustLevel` is enforced here as well; it is this build's addition, not a line of that
 * list. Default-deny: no matching binding ⇒ denied (AAP §3.4).
 *
 * WHAT THE PREDICATES BIND, AND AGAINST WHOM. Two of the three — `trustClass` (read from
 * `ctx.capabilities`) and `oasbLevel` (read from `ctx.scanSummary.oasbLevel`) — sit outside
 * the ATX signature on credential version 1.0. Measured with a real key: a holder rewrites
 * `scanSummary.oasbLevel` from L2 to L3 after signing, the credential still verifies, and a
 * `>=L3` binding admitted it; injecting a capability that was never issued admitted it too;
 * the control, rewriting the signature-covered `trustLevel`, correctly failed verification.
 * So on v1.0 the agent, not the operator, decides two of the three predicates.
 *
 * `@opena2a/atx-verify` publishes `ResolutionContext.signedCapabilities` for exactly this
 * decision, and `evaluate()` requires it. A credential that does not carry these fields under
 * its signature is denied rather than compared against predicates its holder chose.
 */

import type { ResolutionContext } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import { MAX_GRANT_TTL_SECONDS, type CpiMode, type ResourceBinding } from './cpi/types';
import type { GrantPolicyDenial } from './types';
import { isGrantRef } from '../grant';
import { nearestMatch } from '../near-miss';
import { fieldPathFault } from './answer-fields';
import { labelFault, type LabelMap } from './answer-labels';
import type { Guard } from './proxy-guard';

export interface GrantMatch {
  /**
   * Trust class (capability) the ATX must carry, e.g. "orders:read".
   *
   * Read from `capabilities`, which the ATX v1.0 signature does not cover, so a credential
   * whose `signedCapabilities` is not true is denied before this predicate is compared. See
   * the file header.
   */
  trustClass: string;
  /**
   * Minimum ATX trust level, as a whole number.
   *
   * `trustLevel` is inside the signature on both credential versions, but only its INTEGER part
   * is: both canonical payloads project it through `Math.trunc` while the resolution context
   * carries the raw value, so a holder can edit a signed `3` to `3.999999` and it still verifies.
   * A whole-number floor is immune — truncation preserves the integer part, so the most a holder
   * can add is just under 1.0, which cannot cross it. A fractional floor is NOT immune, and that
   * is the second reason one is refused at load.
   */
  minTrustLevel?: number;
  /**
   * Minimum OASB level from the ATX scan summary, e.g. ">=L2".
   *
   * Read from `scanSummary.oasbLevel`, which the ATX v1.0 signature does not cover, so a
   * credential whose `signedCapabilities` is not true is denied before this predicate is
   * compared. A floor this build cannot rank is refused at load rather than loading as none.
   */
  oasbLevel?: string;
  /**
   * Federation: the issuer chain must include a node in this partner set (AAP §7). This broker
   * does not evaluate it, so a clause carrying it is refused at load (AAP-BROKER-PROFILE §7.1).
   */
  issuerChainIncludes?: { partnersSet: string };
  /**
   * Residency: the agent's jurisdiction must be one of these (AAP §9). This broker does not
   * evaluate it, so a clause carrying it is refused at load (AAP-BROKER-PROFILE §7.1).
   */
  jurisdiction?: { in: string[] };
}

export interface GrantBinding {
  /** The grant reference this clause governs, e.g. "grant://orders-db". */
  grant: string;
  match: GrantMatch;
  resolve: ResourceBinding;
  /**
   * The fields of the downstream's JSON answer the agent may read, as paths (`items[].id`). With
   * a list, every value no path names reaches the agent as a stand-in, and an answer that is not
   * JSON is refused (see ./answer-fields). Absent: the answer is returned as the downstream gave
   * it.
   */
  fields?: readonly string[];
  /**
   * The labels of data the agent may read, in place of `fields`: a value of the answer is served
   * when the label map named by `labelMap` gives it one of these labels, and reaches the agent as
   * a stand-in otherwise. A value the map gives no label is withheld under every binding (see
   * ./answer-labels). A binding carries `fields` or `labels`, never both.
   */
  labels?: readonly string[];
  /** The label map the answer is read with: its name under `labelMaps`. Set with `labels`. */
  labelMap?: string;
  /**
   * What a stand-in holds for a withheld value that has a label: `label`, the label alone, or
   * `token`, the label and a keyed token that is the same for equal values within one answer.
   * Absent: `label`.
   */
  standIn?: 'label' | 'token';
  /**
   * The guard that reads the agent's request before it is sent and the answer before it is
   * returned (see ./proxy-guard). `name` is the built-in `credential-patterns` or a guard under
   * the grant file's `guards`. `outbound` says what a match in the agent's request comes to:
   * `replace`, the match is sent as a stand-in, or `refuse`, the request is not sent. A match in
   * the answer is always replaced. Absent: nothing is read by a guard.
   */
  guard?: GrantGuardUse;
}

/** The guard a binding names, and what a match in the agent's request comes to. */
export interface GrantGuardUse {
  name: string;
  outbound: 'replace' | 'refuse';
}

/** What a policy is loaded with besides its bindings. */
export interface GrantPolicyOptions {
  /** The label maps a binding may name in `labelMap`, by name. */
  labelMaps?: ReadonlyMap<string, LabelMap>;
  /** The guards a binding may name in `guard.name`, by name. */
  guards?: ReadonlyMap<string, Guard>;
}

export interface GrantEvaluation {
  allowed: boolean;
  binding?: GrantBinding;
  /**
   * Reason for the decision, for a caller's diagnostics; NEVER returned to the agent (AAP §6.6).
   * It can quote what the credential carries, so the grant record writes `code` instead.
   */
  reason: string;
  /** Set on every denial: the predicate that decided, as the code the grant record carries. */
  code?: GrantPolicyDenial;
}

/**
 * The OASB levels this build can ORDER, and therefore the only ones it can treat as a floor.
 *
 * A `Map`, not an object literal, and the difference is not stylistic. `OASB_RANK` is indexed
 * by a string that arrives on the wire inside the agent's own credential. As an object literal,
 * `OASB_RANK["constructor"]` resolved up the prototype chain to `Object.prototype.constructor`
 * — a function, so neither `null` nor `undefined`, so the `?? 0` that was meant to catch an
 * unknown level never fired, and `function < 3` is `false`, so the deny branch never ran.
 * Measured against a `>=L3` floor: `constructor`, `__proto__`, `toString` and `valueOf` were all
 * ALLOWED while `L1` and an absent level were correctly denied. A `Map` has no prototype keys,
 * so `.get()` returns `undefined` for every string that is not a level.
 *
 * The vocabulary is L1-L3, matching AAP-BROKER-PROFILE.md's own glossary ("OASB, Open Agent
 * Security Benchmark (levels L1-L3)"). That reference is informative, not normative, and it is
 * the only OASB definition anywhere in the AAP tree. The ATX WIRE schema is wider
 * (`^L[0-9]$`) and deliberately does not govern here: what an operator may write as a floor and
 * what an agent may present are different populations, and binding the policy vocabulary to
 * what can arrive is the category error. A level outside this set is unrankable, and unrankable
 * is refused on the policy side and denied on the wire side — never silently treated as zero.
 */
const OASB_RANK: ReadonlyMap<string, number> = new Map([
  ['L1', 1],
  ['L2', 2],
  ['L3', 3],
]);

/** The eight keys a grant binding may carry, mirroring `GrantBinding`. */
const KNOWN_BINDING_KEYS = new Set(['grant', 'match', 'resolve', 'fields', 'labels', 'labelMap', 'standIn', 'guard']);

/** The two keys a binding's `guard` carries. */
const KNOWN_GUARD_KEYS = new Set(['name', 'outbound']);

/** The most paths a binding's `fields` may list. */
const MAX_FIELD_PATHS = 256;

/** The most labels a binding's `labels` may name. */
const MAX_BINDING_LABELS = 64;

/**
 * The five predicate names of the `match` grammar, mirroring `GrantMatch`.
 *
 * Two of them, `issuerChainIncludes` and `jurisdiction`, are known here only so that
 * `validateGrantMatch` refuses them by name as predicates this broker does not evaluate, and so
 * that a misspelling of either is still reported as an unknown field.
 *
 * A clause carrying anything else is REFUSED, not ignored. This is the same decision
 * `policy.ts` makes for `PolicyRule` at four nesting levels, and it is here for the same
 * measured reason: a misspelled predicate (`oasbLevl`, `minTrustLvl`) leaves the field
 * `undefined`, so the enforcement branch that reads it never runs, and the binding loads as
 * the WIDER rule the operator did not write — while `size` still counts it loaded.
 */
const KNOWN_MATCH_KEYS = new Set([
  'trustClass',
  'minTrustLevel',
  'oasbLevel',
  'issuerChainIncludes',
  'jurisdiction',
]);

/** The five keys an operator may author on a `resolve` clause. See `OVERWRITTEN_RESOLVE_KEYS`. */
const KNOWN_RESOLVE_KEYS = new Set(['mode', 'providerId', 'scope', 'audience', 'ttlSeconds']);

/**
 * Keys `ResourceBinding` declares but an operator must not author, with the reason.
 *
 * `resolve.trustClass` is injected by the resolver from the matched clause
 * (`grant-resolver.ts` spreads `{ ...binding.resolve, trustClass: binding.match.trustClass }`),
 * so a value written here is silently discarded — the `scopeCheck` shape, where a field the
 * operator wrote had no effect while every surface reported the binding loaded.
 */
const OVERWRITTEN_RESOLVE_KEYS = new Map<string, string>([
  [
    'trustClass',
    'resolve.trustClass is set by the broker from the matched clause\'s match.trustClass, so a ' +
    'value written here is discarded. Remove it; the trust class the assertion carries is the ' +
    'one in match.trustClass.',
  ],
]);

/** The three CPI modes, mirroring `CpiMode` in ./cpi/types. */
const CPI_MODES = new Set<string>(['retrieve', 'assume', 'exchange']);

/**
 * The longest `resolve.ttlSeconds` a binding may carry. Defined beside `ResourceBinding`
 * (./cpi/types), where the assertion builder holds a binding that never passed through this
 * class to the same bound.
 */
export { MAX_GRANT_TTL_SECONDS };

export class GrantPolicy {
  private readonly bindings: readonly GrantBinding[];
  private readonly labelMaps: ReadonlyMap<string, LabelMap>;
  private readonly guards: ReadonlyMap<string, Guard>;

  /**
   * Load grant bindings. Every binding is validated here and REFUSED if this build cannot
   * apply it exactly as written.
   *
   * The constructor is the only write path to `this.bindings` and must stay the only one.
   * When a grant-binding file loader lands, it parses the file and calls this constructor; it
   * does not get its own accept-set. Two load paths that decide the same requests with two
   * accept-sets is not a defect to fix once, it is a defect generator — every constraint added
   * to one of them later applies to one caller and not the other.
   *
   * Each binding is RECONSTRUCTED rather than stored by reference, so a caller that mutates its
   * own object after this returns cannot alter a loaded policy from outside the class.
   */
  constructor(bindings: readonly unknown[] = [], options: GrantPolicyOptions = {}) {
    // A copy, so a map added to the caller's own after this returns is not one a binding was
    // checked against.
    const labelMaps = new Map(options.labelMaps ?? []);
    this.labelMaps = labelMaps;
    const guards = new Map(options.guards ?? []);
    this.guards = guards;
    const seen = new Set<string>();
    // Spread first. `Array.prototype.map` SKIPS holes in a sparse array while `find` does not,
    // so `new Array(3)` — or a trailing elision — produced a policy whose `size` counted three
    // bindings that were never validated, and whose first evaluation threw on `undefined.grant`.
    // Spreading materialises each hole as `undefined`, which the check below already refuses.
    // The ARRAY is frozen, not just its elements. Freezing only the elements left `push` open,
    // and an appended binding never passes `validateGrantBinding` — so an unrankable floor could
    // reach `evaluate()`, where `parseOasbFloor` returns undefined and `1 < undefined` is false:
    // the exact fail-open this class exists to close, re-entered through the back of the array.
    this.bindings = Object.freeze([...bindings].map((b) => validateGrantBinding(b, seen, labelMaps, guards)));
  }

  get size(): number {
    return this.bindings.length;
  }

  /**
   * True when a binding governs exactly this grant reference. The grant record writes a grant
   * reference only when it passes this check, so what it writes is the operator's name and never
   * text an agent chose.
   */
  configures(grant: unknown): boolean {
    return typeof grant === 'string' && this.bindings.some((b) => b.grant === grant);
  }

  /**
   * Copies of the bindings that resolve through `providerId` (`resolve.providerId`), in the
   * order they were loaded. Each is a new object with its own `match`, `resolve`, `fields` and
   * `labels`, so a caller that changes one changes nothing this class decides on.
   */
  bindingsFor(providerId: string): GrantBinding[] {
    return this.bindings
      .filter((b) => b.resolve.providerId === providerId)
      .map((b) => ({
        grant: b.grant,
        match: { ...b.match },
        resolve: { ...b.resolve },
        ...(b.fields === undefined ? {} : { fields: [...b.fields] }),
        ...(b.labels === undefined ? {} : { labels: [...b.labels], labelMap: b.labelMap }),
        ...(b.standIn === undefined ? {} : { standIn: b.standIn }),
        ...(b.guard === undefined ? {} : { guard: { ...b.guard } }),
      }));
  }

  /**
   * The guard the binding of `grant` names. Undefined when no binding governs the grant, or its
   * binding names no guard.
   */
  guardFor(grant: string): Guard | undefined {
    const name = this.bindings.find((b) => b.grant === grant)?.guard?.name;
    return name === undefined ? undefined : this.guards.get(name);
  }

  /**
   * The label map the answer of `grant` is read with: the one its binding names in `labelMap`.
   * Undefined when no binding governs the grant, or its binding names no labels.
   */
  labelMapFor(grant: string): LabelMap | undefined {
    const name = this.bindings.find((b) => b.grant === grant)?.labelMap;
    return name === undefined ? undefined : this.labelMaps.get(name);
  }

  /**
   * The name of the label map the binding of `grant` names in `labelMap`: the operator's own
   * name for the upstream, from the grant file. Undefined when no binding governs the grant, or
   * its binding names no label map. A grant has one binding, so the name is known from the grant
   * reference alone, before any check of the call.
   */
  labelMapNameFor(grant: string): string | undefined {
    return this.bindings.find((b) => b.grant === grant)?.labelMap;
  }

  /**
   * Evaluate a grant name against the policy and a verified-ATX context. Default-deny.
   * `grantName` is the logical name (without the `grant://` scheme).
   */
  evaluate(grantName: string, ctx: ResolutionContext): GrantEvaluation {
    // Interpolating a non-string calls its `toString`, which a hostile object can make throw —
    // from inside the decision function, so a caller's catch decides the outcome. The in-tree
    // caller always passes a parsed string; a library consumer need not.
    if (typeof grantName !== 'string') {
      return {
        allowed: false,
        reason: 'grant name is not a string (default deny)',
        code: 'policy-no-binding',
      };
    }
    const target = `grant://${grantName}`;
    const binding = this.bindings.find((b) => b.grant === target);
    if (!binding) {
      return {
        allowed: false,
        reason: `No binding for ${target} (default deny)`,
        code: 'policy-no-binding',
      };
    }
    const m = binding.match;

    // The credential's own version decides whether the predicates below mean anything.
    //
    // `trustClass` and `oasbLevel` read `capabilities` and `scanSummary.oasbLevel`, and the
    // v1.0 signature covers neither, so on a v1.0 credential the holder supplies the answers
    // to the questions this policy asks. Comparing them would report a decision the agent made
    // as one the operator made. `!== true` rather than `=== false`: a custom `AtxVerifier` — a
    // published interface anyone may implement — that omits the field must not read as signed.
    if (ctx.signedCapabilities !== true) {
      return {
        allowed: false,
        binding,
        reason:
          'ATX does not cover capabilities or scan summary under its signature (credential ' +
          'version 1.0), so the predicates this binding matches on are set by the holder',
        code: 'policy-capabilities-unsigned',
      };
    }

    // Enforced predicates (v1).
    //
    // The context is derived from the agent's credential, so each field is checked for the
    // SHAPE the comparison needs before the comparison runs. A context that cannot be compared
    // denies: the alternative is a raw TypeError thrown from inside the decision function, or a
    // comparison against a non-number that is silently `false` and therefore never denies.
    if (!Array.isArray(ctx.capabilities)) {
      return {
        allowed: false,
        binding,
        reason: 'ATX carries no capability list',
        code: 'policy-no-capability-list',
      };
    }
    // Read by INDEX. `Array.isArray` is true for an Array subclass and for a Proxy over an array,
    // and both can override `includes` — but a `for…of` is no better, because it consults
    // `Symbol.iterator`, which is just as overridable. Measured: a subclass whose iterator yields
    // a class it does not contain is granted by a `for…of` and denied by `includes`, and a Proxy
    // trapping `includes` is the mirror image. Swapping one for the other moves the hole; an
    // index read is redirected by neither.
    //
    // It is NOT a defence against a Proxy that traps every property read: such an object can lie
    // about `length` and about each element, and nothing this function does while reading it in
    // place can prevent that. A caller who supplies a hostile `AtxVerifier` already decides the
    // verdict, so that is the boundary, not a gap. What this closes is the ordinary object that
    // merely overrides a method.
    let hasTrustClass = false;
    const capCount = ctx.capabilities.length;
    for (let i = 0; i < capCount; i += 1) {
      // No `typeof` guard: `m.trustClass` is a validated non-empty string and `===` is strict,
      // so a non-string member can never match it. A guard whose removal no test can detect is
      // not a defence — it is dead code that reads as one.
      if (ctx.capabilities[i] === m.trustClass) { hasTrustClass = true; break; }
    }
    if (!hasTrustClass) {
      return {
        allowed: false,
        binding,
        reason: `ATX lacks trust class "${m.trustClass}"`,
        code: 'policy-trust-class-missing',
      };
    }
    if (m.minTrustLevel !== undefined) {
      if (typeof ctx.trustLevel !== 'number' || !Number.isFinite(ctx.trustLevel)) {
        return {
          allowed: false,
          binding,
          reason: `ATX trust level is not a number, so it satisfies no minimum (required ${m.minTrustLevel})`,
          code: 'policy-trust-level-not-number',
        };
      }
      if (ctx.trustLevel < m.minTrustLevel) {
        return {
          allowed: false,
          binding,
          reason: `trust level ${ctx.trustLevel} below minimum ${m.minTrustLevel}`,
          code: 'policy-trust-level-below-minimum',
        };
      }
    }
    if (m.oasbLevel !== undefined) {
      // Recomputed rather than cached so there is one definition of what a floor means.
      // Non-null asserted rather than branched: the constructor refuses an unrankable floor, and
      // it is the only writer to `this.bindings`, so there is no input that reaches this line
      // with an unrankable `m.oasbLevel`. A defensive branch here would be code no test can
      // reach, which reads as covered while proving nothing.
      const required = parseOasbFloor(m.oasbLevel) as number;
      const have = typeof ctx.oasbLevel === 'string' ? OASB_RANK.get(ctx.oasbLevel) : undefined;
      // Three distinct reasons, because the single reason this replaced asserted a comparison
      // that had not run: an unrankable level was reported as "below required", which is a
      // false statement written into an audit record.
      // An empty string is ABSENT, not unrankable: it is what an unset template variable
      // produces, and "you sent nothing" is the more accurate record than "you sent something I
      // cannot rank". Kept as one predicate so the two branches cannot disagree about it.
      if (ctx.oasbLevel === undefined || ctx.oasbLevel === null || ctx.oasbLevel === '') {
        return {
          allowed: false,
          binding,
          reason: `OASB level absent; binding requires ${m.oasbLevel}`,
          code: 'policy-oasb-level-absent',
        };
      }
      if (have === undefined) {
        return {
          allowed: false,
          binding,
          reason:
            // `describe`, never `String()`. This branch is reached precisely when the value is
            // NOT a string, and `String({ toString: 1 })` throws `TypeError: Cannot convert
            // object to primitive value` — from inside the decision function, which is what the
            // comment above says this code exists to avoid. It is reachable on a v1.1 credential
            // whose signature still verifies: the TBS projects `scanSummary.oasbLevel` through
            // the verifier's `asString`, which maps every non-string to the empty string, so a
            // holder can substitute an object post-signing without changing the signed bytes.
            // The throw cost us the audit record — `policyId` emptied and the reason became
            // "resolution error", so an agent could make its own denial unattributable to the
            // binding it violated.
            `OASB level ${describe(ctx.oasbLevel)} is not one of ${rankableLevels()}, so it ` +
            `satisfies no floor; binding requires ${m.oasbLevel}`,
          code: 'policy-oasb-level-unrankable',
        };
      }
      if (have < required) {
        return {
          allowed: false,
          binding,
          reason: `OASB level ${ctx.oasbLevel} below required ${m.oasbLevel}`,
          code: 'policy-oasb-level-below-floor',
        };
      }
    }

    // `issuerChainIncludes` (federation, AAP §7) and `jurisdiction` (residency, AAP §9) are not
    // evaluated here, and a loaded clause never carries either: this broker does not evaluate
    // them, so a clause carrying one is refused at load (AAP-BROKER-PROFILE §7.1) rather than
    // granted as if it held. Every predicate a loaded clause carries is checked above.

    return { allowed: true, binding, reason: `Granted by binding for ${target}` };
  }
}

/** The levels this build can order, for an error or audit string. */
function rankableLevels(): string {
  return [...OASB_RANK.keys()].join(', ');
}

/**
 * Parse an OASB floor like ">=L2" or "L2" to a numeric rank.
 *
 * Returns `undefined` for a level this build cannot order. It previously returned 0 for that
 * case, which made the STRICTEST floor an operator could write the one that enforced nothing:
 * nothing is below 0, so `oasbLevel: "L4"` — or `"l3"`, or `"high"` — granted an agent
 * presenting no OASB level at all.
 */
function parseOasbFloor(spec: string): number | undefined {
  const level = spec.replace(/^>=\s*/, '').trim();
  return OASB_RANK.get(level);
}

/** A non-empty string, the shape almost every field here needs. */
function isNonEmptyString(v: unknown): v is string {
  return typeof v === 'string' && v !== '';
}

/**
 * Suggest a correction for an unrankable OASB level, and ONLY when it is a pure case difference.
 *
 * Deliberately NOT `nearestMatch`. Measured against the rankable set, `nearestMatch` returns
 * "L1" for "L4", "L0" and "L9" — a Levenshtein tie broken by array order. Telling an operator
 * who wrote "L4" that they may have meant "L1" talks them into the WEAKEST floor in the
 * vocabulary while they believe they are fixing a typo. A case difference is the only near miss
 * where the intended level is unambiguous.
 */
function caseOnlyMatch(level: string): string | undefined {
  for (const known of OASB_RANK.keys()) {
    if (known.toLowerCase() === level.toLowerCase()) return known;
  }
  return undefined;
}

/** Refuse an object carrying a key this build does not read. */
function checkKeys(
  what: string,
  value: Record<string, unknown>,
  known: Set<string>,
  overwritten?: Map<string, string>,
): void {
  for (const key of Object.keys(value)) {
    const reason = overwritten?.get(key);
    if (reason) {
      throw new Error(`${what}: ${reason}`);
    }
    if (known.has(key)) continue;
    const near = nearestMatch(key, [...known]);
    throw new Error(
      `${what}: unknown field "${key}"${near ? ` (did you mean "${near}"?)` : ''}. ` +
      `It may carry: ${[...known].join(', ')}. ` +
      `A field this build does not read is refused rather than ignored, because ignoring ` +
      `"${key}" would drop whatever it was meant to restrict and load the binding as written ` +
      `without it.`,
    );
  }
}

/**
 * Validate one grant binding, or throw naming what is wrong and why refusing beats ignoring.
 *
 * Module-private on purpose. Exporting it — or the `KNOWN_*` sets — would create a second
 * accept-set reachable from outside the module, which is the shape that has already re-opened
 * closed defects in this package.
 *
 * `seen` carries the grant references already loaded in this call, so a duplicate is refused.
 * `evaluate()` resolves a grant by `find`, so the FIRST binding for a name wins and every later
 * one is silently dead — including a stricter one written to replace it.
 */
function validateGrantBinding(
  raw: unknown,
  seen: Set<string>,
  labelMaps: ReadonlyMap<string, LabelMap>,
  guards: ReadonlyMap<string, Guard>,
): GrantBinding {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Grant binding must be an object');
  }
  const b = raw as Record<string, unknown>;

  // Read once. Six reads of `b.grant` meant the reference `isGrantRef` approved, the key `seen`
  // recorded, and the key finally stored could all be different values when the source defines an
  // accessor — defeating BOTH the grant-reference check and the duplicate check.
  const grant = b.grant;
  if (!isNonEmptyString(grant)) {
    throw new Error('Grant binding must have a non-empty "grant" string, e.g. "grant://orders-db"');
  }
  const label = `Grant binding "${grant}"`;

  if (!isGrantRef(grant)) {
    throw new Error(
      `${label}: not a grant reference. A binding is keyed by "grant://name", where name uses ` +
      `RFC 3986 unreserved characters only and never carries a backend, host, path, or port. ` +
      `A binding whose key is not a grant reference can never be matched by a request.`,
    );
  }
  if (seen.has(grant)) {
    throw new Error(
      `${label}: duplicate binding. A grant resolves to the FIRST binding that names it, so a ` +
      `second one never applies — including a stricter one written to replace it. Keep one ` +
      `binding per grant.`,
    );
  }
  seen.add(grant);

  checkKeys(label, b, KNOWN_BINDING_KEYS);

  if (!b.match || typeof b.match !== 'object' || Array.isArray(b.match)) {
    throw new Error(`${label}: match must be an object naming the predicates the ATX must satisfy`);
  }
  if (!b.resolve || typeof b.resolve !== 'object' || Array.isArray(b.resolve)) {
    throw new Error(`${label}: resolve must be an object naming the resource this grant maps to`);
  }

  const match = validateGrantMatch(label, b.match as Record<string, unknown>);
  // Before `resolve`, as `match` is: a guard that cannot be applied as written is said so by
  // its own refusal, whatever the rest of the binding holds.
  const guard = validateGuardUse(label, b.guard, guards);
  const resolve = validateResourceBinding(label, b.resolve as Record<string, unknown>);
  const fields = validateFields(label, b.fields); // Read once. See the note on minTrustLevel.
  const byLabel = validateLabels(label, b, fields !== undefined, labelMaps);

  // Reconstructed, not spread: a shallow copy would leave `match` and `resolve` as the caller's
  // own objects, so deleting a predicate from one after loading would widen a live policy with
  // no call into this class.
  //
  // Frozen because `evaluate()` returns the matched binding, and that is the same object the
  // class decides on. Measured before freezing: a caller took the `binding` off a DENIED
  // evaluation, deleted `match.oasbLevel` and `match.minTrustLevel` from it, and the next
  // evaluation of the same low-trust agent returned allowed. `private` is a compile-time marker
  // and buys nothing against a determined in-process caller, so this is a footgun guard rather
  // than a security boundary — but the footgun is on the return value of a published method,
  // costs one call to remove, and `GrantEvaluation.binding` gives a consumer no hint it is live.
  //
  // `fields` and the three members of a binding by label are set only when the binding carries
  // them, so a binding without them is the object it was before the members existed.
  return Object.freeze({
    grant,
    match: Object.freeze(match),
    resolve: Object.freeze(resolve),
    ...(fields === undefined ? {} : { fields }),
    ...(byLabel ?? {}),
    ...(guard === undefined ? {} : { guard }),
  });
}

/**
 * Validate a binding's `guard`: the name of a guard that was loaded, and what a match in the
 * agent's request comes to. Undefined when the binding carries none.
 *
 * Every other shape is refused, and none is read as "no guard": a guard that failed to load
 * would leave the binding passing text its operator wrote a guard to read.
 */
function validateGuardUse(
  label: string,
  raw: unknown,
  guards: ReadonlyMap<string, Guard>,
): GrantGuardUse | undefined {
  if (raw === undefined) return undefined;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(
      `${label}: guard must be an object such as { "name": "credential-patterns", "outbound": ` +
      `"refuse" }, not ${describe(raw)}. Omit guard to have nothing read by one.`,
    );
  }
  const g = raw as Record<string, unknown>;
  checkKeys(`${label}: guard`, g, KNOWN_GUARD_KEYS);
  // Read once each. See the note on minTrustLevel.
  const name = g.name;
  const outbound = g.outbound;
  if (typeof name !== 'string' || name === '') {
    throw new Error(
      `${label}: guard.name must be the name of a guard, "credential-patterns" or one under the ` +
      `grant file's guards, not ${describe(name)}.`,
    );
  }
  if (!guards.has(name)) {
    throw new Error(
      `${label}: guard.name ${describe(name)} is not a guard that was loaded. Name ` +
      `"credential-patterns", or name the guard and its command under guards in the grant file ` +
      `and write the same name here.`,
    );
  }
  if (outbound !== 'replace' && outbound !== 'refuse') {
    throw new Error(
      `${label}: guard.outbound must be "replace" or "refuse", not ${describe(outbound)}. It ` +
      `says what a match in the agent's request comes to: "replace" sends the request with a ` +
      `stand-in in place of the match, "refuse" does not send it. Neither is assumed.`,
    );
  }
  return Object.freeze({ name, outbound });
}

/**
 * Validate the members of a binding that reads by label: `labels`, `labelMap` and `standIn`.
 * Undefined when the binding carries none of them.
 *
 * `labels` beside `fields` is refused, and so is every shape that is not a list of labels the
 * named map gives: a binding whose labels failed to load would return the downstream's whole
 * answer under a binding its operator wrote to withhold most of it.
 */
function validateLabels(
  label: string,
  b: Record<string, unknown>,
  hasFields: boolean,
  labelMaps: ReadonlyMap<string, LabelMap>,
): Pick<GrantBinding, 'labels' | 'labelMap' | 'standIn'> | undefined {
  // Read once each. See the note on minTrustLevel.
  const rawLabels = b.labels;
  const rawMap = b.labelMap;
  const rawStandIn = b.standIn;
  if (rawLabels === undefined && rawMap === undefined && rawStandIn === undefined) return undefined;

  if (rawLabels !== undefined && hasFields) {
    throw new Error(
      `${label}: carries both fields and labels. Each says which values of the answer the agent ` +
      `may read, fields by path and labels by kind of data, and with both the binding would say ` +
      `two things about one answer. Keep one of them.`,
    );
  }
  if (rawLabels === undefined) {
    const lone = rawMap !== undefined ? 'labelMap' : 'standIn';
    throw new Error(
      `${label}: ${lone} is read only with labels, the list of labels the agent may read. Add ` +
      `labels, or remove ${lone}.`,
    );
  }
  if (!Array.isArray(rawLabels)) {
    throw new Error(
      `${label}: labels must be an array of labels, such as ["public", "contact"], not ` +
      `${describe(rawLabels)}. Omit labels to return the answer as the downstream gave it.`,
    );
  }
  // Spread first, so a hole is read as `undefined` and refused below. See the constructor.
  const labels = [...(rawLabels as unknown[])];
  if (labels.length === 0) {
    throw new Error(
      `${label}: labels is an empty list. It reads two ways, "no label may be read" and "no ` +
      `list", and this build does not choose between them. Omit labels to return the answer as ` +
      `the downstream gave it, or name the labels the agent may read.`,
    );
  }
  if (labels.length > MAX_BINDING_LABELS) {
    throw new Error(`${label}: labels names ${labels.length} labels; it may name at most ${MAX_BINDING_LABELS}.`);
  }

  if (typeof rawMap !== 'string' || rawMap === '') {
    throw new Error(
      `${label}: labelMap must be the name of a label map under the grant file's labelMaps, not ` +
      `${describe(rawMap)}. Labels say what the agent may read, and the map says which field of ` +
      `the answer has which label: without a map every value would be withheld.`,
    );
  }
  const map = labelMaps.get(rawMap);
  if (!map) {
    throw new Error(
      `${label}: labelMap ${describe(rawMap)} is not a label map that was loaded. Name the map ` +
      `and its file under labelMaps in the grant file, and write the same name here.`,
    );
  }

  const seen = new Set<string>();
  labels.forEach((word, index) => {
    const fault = labelFault(word);
    if (fault !== undefined) {
      throw new Error(`${label}: labels[${index}] is ${describe(word)}, which is not a label: ${fault}.`);
    }
    if (seen.has(word as string)) {
      throw new Error(`${label}: labels names ${describe(word)} twice. Name each label once.`);
    }
    seen.add(word as string);
    if (!map.labels.has(word as string)) {
      throw new Error(
        `${label}: labels[${index}] is ${describe(word)}, and no pattern of the label map ` +
        `${describe(rawMap)} gives that label, so nothing would be served under it. A label the ` +
        `map does not know is refused rather than ignored: check its spelling in both files.`,
      );
    }
  });

  if (rawStandIn !== undefined && rawStandIn !== 'label' && rawStandIn !== 'token') {
    throw new Error(
      `${label}: standIn must be "label" or "token", not ${describe(rawStandIn)}. "label" puts ` +
      `the label alone in place of a withheld value; "token" adds a keyed token that is the ` +
      `same for equal values within one answer. Omit it for "label".`,
    );
  }
  return {
    labels: Object.freeze(labels as string[]),
    labelMap: rawMap,
    ...(rawStandIn === undefined ? {} : { standIn: rawStandIn }),
  };
}

/**
 * Validate a binding's `fields`, the paths of the answer an agent may read, and return a frozen
 * copy of them. Undefined when the binding carries none.
 *
 * Every shape but a list of well-formed paths is refused, and none is read as "no list": a list
 * that failed to load would return the downstream's whole answer under a binding its operator
 * wrote to withhold most of it.
 */
function validateFields(label: string, raw: unknown): readonly string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error(
      `${label}: fields must be an array of paths into the answer, such as ["items[].id"], not ` +
      `${describe(raw)}. Omit fields to return the answer as the downstream gave it.`,
    );
  }
  // Spread first, so a hole is read as `undefined` and refused below. See the constructor.
  const paths = [...(raw as unknown[])];
  if (paths.length === 0) {
    throw new Error(
      `${label}: fields is an empty list. It reads two ways, "no field may be read" and "no ` +
      `list", and this build does not choose between them. Omit fields to return the answer as ` +
      `the downstream gave it, or name the fields the agent may read.`,
    );
  }
  if (paths.length > MAX_FIELD_PATHS) {
    throw new Error(`${label}: fields lists ${paths.length} paths; it may list at most ${MAX_FIELD_PATHS}.`);
  }
  const seen = new Set<string>();
  paths.forEach((path, index) => {
    const fault = fieldPathFault(path);
    if (fault !== undefined) {
      throw new Error(
        `${label}: fields[${index}] is ${describe(path)}, which is not a path this build reads: ` +
        `${fault}. A path it cannot read is refused rather than ignored, because the operator ` +
        `who wrote it expects the field it was meant to name to be readable, or withheld.`,
      );
    }
    if (seen.has(path as string)) {
      throw new Error(`${label}: fields lists ${describe(path)} twice. List each path once.`);
    }
    seen.add(path as string);
  });
  return Object.freeze(paths as string[]);
}

function validateGrantMatch(label: string, m: Record<string, unknown>): GrantMatch {
  checkKeys(`${label}: match`, m, KNOWN_MATCH_KEYS);

  // Read once, like every other field below. Validating `m.trustClass` and then reading it AGAIN
  // to store it let an accessor load a different class than the one that passed — and this one
  // also travels: `grant-resolver.ts` copies it into the broker assertion's `trust_class` claim,
  // so the minted credential would carry a class the operator never wrote.
  const trustClass = m.trustClass;
  if (!isNonEmptyString(trustClass)) {
    throw new Error(
      `${label}: match.trustClass must be a non-empty string, e.g. "orders:read". It is the ` +
      `capability the ATX must carry, and it is also the trust class the broker assertion claims.`,
    );
  }

  const out: GrantMatch = { trustClass };

  // Read ONCE into a local, then validate and store THAT. Reading `m.minTrustLevel` again to
  // store it would validate one value and load another whenever the source object defines an
  // accessor rather than a data property: measured, a getter returning 9 four times and then
  // `NaN` passed validation and loaded `NaN`, which orders below nothing and grants every trust
  // level. Not reachable from JSON, but the constructor is written for a config loader that does
  // not exist yet, and "the field is read twice" is not a property a future caller can see.
  const minTrustLevel = m.minTrustLevel;
  if (minTrustLevel !== undefined) {
    // Two distinct failures, refused together. `null`, `NaN` and any non-numeric string pass
    // `!== undefined` and then make the comparison in `evaluate()` unconditionally false —
    // `4 < null`, `4 < NaN` and `4 < "high"` are all `false` — so the floor loads and denies
    // nothing. JSON can express `null` and `"high"`. A negative floor orders correctly but sits
    // below every trust level a verifier emits, so it is a floor that admits everyone.
    if (typeof minTrustLevel !== 'number' || !Number.isInteger(minTrustLevel) || minTrustLevel < 0) {
      throw new Error(
        `${label}: match.minTrustLevel must be a whole number of zero or more, not ` +
        `${describe(minTrustLevel)}. A value the comparison cannot order is not a low minimum — ` +
        `it is no minimum, and the binding would grant every trust level. A FRACTIONAL floor is ` +
        `refused for a second reason: only the integer part of trustLevel is inside the ATX ` +
        `signature, so a holder can raise a signed 3 to 3.999999 and still verify.`,
      );
    }
    out.minTrustLevel = minTrustLevel;
  }

  const oasbLevel = m.oasbLevel; // Read once. See the note on minTrustLevel above.
  if (oasbLevel !== undefined) {
    if (!isNonEmptyString(oasbLevel)) {
      throw new Error(
        `${label}: match.oasbLevel must be a non-empty string like ">=L2", not ` +
        `${describe(oasbLevel)}. An empty floor is not a floor everything satisfies — it ` +
        `removes the check. Omit oasbLevel to require no OASB level.`,
      );
    }
    if (parseOasbFloor(oasbLevel) === undefined) {
      const bare = oasbLevel.replace(/^>=\s*/, '').trim();
      const cased = caseOnlyMatch(bare);
      throw new Error(
        `${label}: match.oasbLevel "${oasbLevel}" names a level this build cannot rank` +
        `${cased ? ` (did you mean "${cased}"? levels are case-sensitive)` : ''}. ` +
        `This build ranks: ${rankableLevels()}. ` +
        `A floor it cannot rank is refused rather than ignored, because ignoring it would ` +
        `leave the binding with no OASB floor at all while reporting it loaded.`,
      );
    }
    out.oasbLevel = oasbLevel;
  }

  // Predicates this broker does not evaluate. AAP-BROKER-PROFILE §7.1: a broker MUST NOT treat a
  // predicate as satisfied without evaluating it, and a broker that does not evaluate a predicate
  // present in a clause MUST refuse to load that clause, naming the predicate. Loading either one
  // granted a clause such as "partners only, in us or eu" to every agent that met the rest of it.
  // The refusal is on presence, before any shape is read, so no shape of either predicate loads.
  // Both names stay in KNOWN_MATCH_KEYS, so this message rather than an unknown-field one is what
  // the operator sees, and a misspelling of either is still an unknown field.
  if (m.issuerChainIncludes !== undefined) {
    throw new Error(
      `${label}: match.issuerChainIncludes is a federation predicate this broker does not ` +
      `evaluate; a clause carrying a predicate the broker does not evaluate is refused at load ` +
      `(AAP broker profile Section 7.1). Remove match.issuerChainIncludes to load the binding ` +
      `without that restriction.`,
    );
  }
  if (m.jurisdiction !== undefined) {
    throw new Error(
      `${label}: match.jurisdiction is a residency predicate (AAP broker profile Section 9) this ` +
      `broker does not evaluate; a clause carrying a predicate the broker does not evaluate is ` +
      `refused at load (AAP broker profile Section 7.1). Remove match.jurisdiction to load the ` +
      `binding without that restriction.`,
    );
  }

  return out;
}

function validateResourceBinding(label: string, r: Record<string, unknown>): ResourceBinding {
  checkKeys(`${label}: resolve`, r, KNOWN_RESOLVE_KEYS, OVERWRITTEN_RESOLVE_KEYS);

  const mode = r.mode;
  if (!isNonEmptyString(mode) || !CPI_MODES.has(mode)) {
    const near = typeof mode === 'string' ? nearestMatch(mode, [...CPI_MODES]) : undefined;
    throw new Error(
      `${label}: resolve.mode must be one of ${[...CPI_MODES].join(', ')}, not ` +
      `${describe(mode)}${near ? ` (did you mean "${near}"?)` : ''}.`,
    );
  }
  const [providerId, scope, audience] = (['providerId', 'scope', 'audience'] as const).map((key) => {
    const value = r[key];
    if (!isNonEmptyString(value)) {
      throw new Error(`${label}: resolve.${key} must be a non-empty string, not ${describe(value)}`);
    }
    return value;
  });
  // Read once. See the note on minTrustLevel in validateGrantMatch.
  //
  // An absent or non-numeric TTL reaches the assertion builder as `nowSeconds + undefined`, which
  // is NaN, which `JSON.stringify` emits as `"exp": null` — a broker assertion a downstream
  // verifier may read as carrying no expiry at all. An integer is required separately from that:
  // `exp` is a NumericDate (RFC 7519 §2), so a fractional TTL mints a claim whose type the spec
  // does not admit, and a non-positive one mints a credential already expired at issue.
  const ttlSeconds = r.ttlSeconds;
  if (typeof ttlSeconds !== 'number' || !Number.isInteger(ttlSeconds) || ttlSeconds <= 0) {
    throw new Error(
      `${label}: resolve.ttlSeconds must be a whole number of seconds greater than zero, not ` +
      `${describe(ttlSeconds)}. A TTL this build cannot add to a timestamp mints a credential ` +
      `whose expiry serialises to null, and \`exp\` is a whole number of seconds (RFC 7519 §2).`,
    );
  }
  if (ttlSeconds > MAX_GRANT_TTL_SECONDS) {
    throw new Error(
      `${label}: resolve.ttlSeconds must be at most ${MAX_GRANT_TTL_SECONDS} (12 hours), not ` +
      `${ttlSeconds}. Twelve hours is the longest assumed-role session the major cloud ` +
      `security-token services issue, and a TTL far past it reads downstream as no expiry.`,
    );
  }

  return {
    mode: mode as CpiMode,
    providerId: providerId as string,
    scope: scope as string,
    audience: audience as string,
    ttlSeconds,
  };
}

/** Describe a rejected value in an error without printing an object's contents. */
function describe(v: unknown): string {
  if (v === null) return 'null';
  if (v === undefined) return 'undefined';
  if (typeof v === 'number' && Number.isNaN(v)) return 'NaN';
  if (typeof v === 'string') return `"${v}"`;
  if (Array.isArray(v)) return 'an array';
  return `a ${typeof v}`;
}
