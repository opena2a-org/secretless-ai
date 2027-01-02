/**
 * Policy engine — default-deny allowlist for credential access.
 *
 * Loads policy rules from ~/.secretless-ai/broker-policies.json and evaluates
 * each resolve request against them. Deny rules are evaluated first (short-circuit).
 * All constraints must pass for an allow rule to grant access.
 */

import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import type { PolicyRule, PolicyConstraints, AgentIdentity, PolicyEvaluationCode } from './types';
import { RateLimiter } from './rate-limiter';
import { nearestMatch } from '../near-miss';
import { compareToBaseline, loadBaseline } from '../scope/baselines';
import type { ScopeLookup } from '../scope/types';

const DEFAULT_POLICY_FILE = path.join(os.homedir(), '.secretless-ai', 'broker-policies.json');

export interface PolicyEvaluation {
  /** Whether the request is allowed. */
  allowed: boolean;
  /** ID of the matching rule, or empty string if default-deny. */
  matchedRuleId: string;
  /** Human-readable reason for the decision, as the `/resolve` 403 body carries it. */
  reason: string;
  /** The check that decided, as the audit record carries it. */
  code: PolicyEvaluationCode;
  /**
   * Present on a denial that stands only because the credential's permissions
   * have not been looked up: every other constraint of the rule passed. Pass
   * the evaluation and a lookup to `applyScopeLookup` for the decision. A
   * caller that does not read this member denies.
   */
  awaitsScopeLookup?: true;
}

/** The result of an allow rule's constraints: passed, or the check that failed. */
type ConstraintCheck =
  | { passed: true; reason: '' }
  | { passed: false; reason: string; code: PolicyEvaluationCode; awaitsScopeLookup?: true };

/**
 * The refusal of a constraint that reads the agent's AIM identity, when AIM gave an identity and
 * has not verified the agent. A trust score or a capability of such an agent meets no constraint,
 * whatever its value.
 */
const AGENT_UNVERIFIED: ConstraintCheck = {
  passed: false,
  reason: 'AIM has not verified this agent',
  code: 'rule-agent-unverified',
};

export class PolicyEngine {
  private rules: PolicyRule[] = [];
  /** The file the current rules were loaded from; null before a load, after an absent file, and after `loadRules`. */
  private loadedFromFile: string | null = null;
  private readonly rateLimiter: RateLimiter;
  private readonly policyFile: string;

  /**
   * The engine always builds its own `RateLimiter`; there is no option to
   * supply one. That limiter is the only implementation of the `rateLimit`
   * constraint, so a caller-supplied one decided whether a loaded
   * `maxPerMinute` was enforced at all: a limiter whose `check()` always
   * answered true removed the constraint while the policy still read as
   * loaded. A `rateLimiter` passed from JavaScript, where the type does not
   * stop it, is refused rather than ignored, so a caller that relied on it
   * finds out at construction.
   */
  constructor(options?: { policyFile?: string }) {
    if ((options as Record<string, unknown> | undefined)?.rateLimiter !== undefined) {
      throw new TypeError(
        'PolicyEngine does not accept a rateLimiter option: the rateLimit constraint ' +
        'is enforced by the engine\'s own limiter. Remove rateLimiter from the options.',
      );
    }
    this.policyFile = options?.policyFile ?? DEFAULT_POLICY_FILE;
    this.rateLimiter = new RateLimiter();
  }

  /**
   * Load policies from the policy file. Safe to call multiple times (reloads).
   * Returns the number of rules loaded.
   *
   * ASYNC because the duplicate-member scan it depends on lives in
   * `@opena2a/atx-verify`, which is ESM-only while this package is CommonJS —
   * the same dynamic-import mechanism the `/grant` path already uses in
   * `server.ts`. The whole chain above this call is already async
   * (`commands/broker.ts` -> `daemon.ts` -> `server.start()`), so the await
   * costs one keyword at the single call site. The signature change IS
   * consumer-visible for anyone using `PolicyEngine` as a library; a call left
   * un-awaited leaves the engine at zero rules, which is default-deny.
   */
  async loadPolicies(): Promise<number> {
    if (!fs.existsSync(this.policyFile)) {
      this.rules = [];
      this.loadedFromFile = null;
      return 0;
    }

    // Resolved BEFORE the load block and with its OWN message, because a module
    // that will not load is an installation fault and not a fault in the
    // operator's file. Reporting it as "Failed to load policies from <their
    // file>" would send them to debug the wrong artifact.
    //
    // There is deliberately no catch that continues without the scan. Falling
    // back to a bare JSON.parse here is not a degraded mode — it is the
    // pre-0.23.0 code path verbatim, the one this check exists to close. A
    // security check that cannot run must withhold, not wave the input through.
    let firstDuplicateMember: (text: string) => string | null;
    try {
      ({ firstDuplicateMember } = await import('@opena2a/atx-verify'));
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(
        `Cannot load policies from ${this.policyFile}: the duplicate-member scanner ` +
        `(@opena2a/atx-verify) could not be loaded, so the policy file was not applied and no ` +
        `credential will be served. This is an installation fault, not a fault in your policy ` +
        `file. Do not edit or delete the file to clear it.\n` +
        `  Verify: node -e "import('@opena2a/atx-verify').then(() => console.log('ok'))"\n` +
        `  Fix:    npm install\n` +
        `          and check that node -v prints 20.19.0 or later\n` +
        `  Cause:  ${detail}`,
      );
    }

    try {
      const raw = fs.readFileSync(this.policyFile, 'utf-8');

      // Scanned on the RAW TEXT, and on the SAME binding `JSON.parse` consumes
      // below — never a re-read and never a normalised copy, or the two would
      // be judging different bytes.
      //
      // It has to happen out here because `JSON.parse` resolves a duplicated
      // key before any consumer of the parsed object can see it: a reviver is
      // handed each member exactly once, already collapsed. Issue #140's filed
      // direction proposed that reviver; it cannot work, and the control it
      // would produce never fires.
      let duplicate: string | null;
      try {
        duplicate = firstDuplicateMember(raw);
      } catch {
        // StrictParseError. The scanner is lax on scalar tokens but strict on
        // structure, so this is text it cannot vouch for as a single JSON
        // value. Refusing here rather than letting JSON.parse decide keeps the
        // accept-set of the file and the accept-set of the check identical.
        throw new Error(
          `Policy file is not a single well-formed JSON value that the duplicate-member ` +
          `scanner can vouch for, so it was not applied. Check the file for truncation, ` +
          `trailing content after the closing brace, or a malformed string escape.`,
        );
      }
      if (duplicate !== null) {
        throw new Error(
          `Policy file has a duplicate member "${duplicate}". A member name that collides with ` +
          `another member of the same object is refused rather than resolved. Where the collision ` +
          `is exact, JSON.parse keeps the last occurrence, so the restrictive half of the rule is ` +
          `the half that disappears, while the rule count, getRules() and /health all report it ` +
          `loaded. ` +
          `The colliding member may be spelled differently in the file than it reads here: names ` +
          `are compared after JSON escape decoding and case folding, so a case variant or an ` +
          `escaped spelling collides too. Remove the duplicate and keep the one you meant.`,
        );
      }

      const parsed = JSON.parse(raw);

      // Accept both { rules: [...] } and bare array [...] formats
      const rules = Array.isArray(parsed) ? parsed : parsed.rules;
      if (!Array.isArray(rules)) {
        throw new Error('Policy file must contain a "rules" array or be a JSON array');
      }

      // The ENVELOPE gets the same treatment as a rule. Measured: a file with
      // `{"rules": [allow], "denyRules": [deny-all]}` loaded the allow set,
      // ignored the deny set, and served the credential — the operator's deny
      // rules were never in the engine and nothing said so. This defect has now
      // been found at four nesting levels, so the check goes at every level
      // rather than at the one where the last instance turned up.
      if (!Array.isArray(parsed)) {
        for (const key of Object.keys(parsed)) {
          if (ENVELOPE_KEYS.has(key)) continue;
          const near = nearestMatch(key, [...ENVELOPE_KEYS]);
          throw new Error(
            `Policy file has an unknown top-level key "${key}"${near ? ` (did you mean "${near}"?)` : ''}. ` +
            `A policy file may carry: ${[...ENVELOPE_KEYS].join(', ')}. ` +
            `Rules under a key this build does not read would never be loaded, and nothing ` +
            `downstream could tell that from a file that declared no such rules.`,
          );
        }
      }

      this.rules = rules.map((r: unknown) => validateRule(r));
      this.loadedFromFile = this.policyFile;
      return this.rules.length;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      throw new Error(`Failed to load policies from ${this.policyFile}: ${message}`);
    }
  }

  /**
   * Load policies from an in-memory array.
   *
   * ACCEPTS EXACTLY WHAT `loadPolicies()` ACCEPTS INSIDE A `rules` ARRAY, and
   * throws on anything else — the same `validateRule`, not a subset and not a
   * parallel check. Two public methods that load the same type into the same
   * field and decide the same requests must have one accept-set, or every
   * constraint added to `validateRule` later applies to one caller and not the
   * other. That is not a defect to fix once, it is a defect generator.
   *
   * It used to validate nothing. Measured on 0.22.1: a closed `timeWindow`
   * denied, the SAME window under a misspelled `timeWindoww` allowed, and
   * `scopeCheck: true` allowed — a key `loadPolicies()` refused outright then.
   * That is the 0.22.1 fail-open reached through a second entry point.
   *
   * It also used to ALIAS the caller's objects — `{ ...r }` is shallow, so
   * `constraints` stayed the caller's. Measured: deleting `timeWindow` from
   * one's own object AFTER this returned turned a denying policy into an
   * allowing one with no call into the engine. `validateRule` reconstructs
   * `constraints` from scratch, so the engine now holds nothing the caller can
   * reach.
   *
   * Stays SYNCHRONOUS. `loadPolicies()` is async only because the raw-text
   * duplicate scan is an ESM import, and a parsed JS object cannot carry two
   * members of the same name — there is no in-memory analogue of that check,
   * nor of the envelope check. That is the entire delta between the two.
   *
   * Stays EXPORTED. It is the only in-memory path to a loaded policy; removing
   * it would route every programmatic consumer onto a policy file on disk,
   * which is the weaker of the two surfaces.
   */
  loadRules(rules: PolicyRule[]): void {
    this.rules = rules.map(r => validateRule(r));
    this.loadedFromFile = null;
  }

  /**
   * Evaluate whether an agent may access a credential.
   *
   * Evaluation order:
   * 1. Deny rules checked first (any match = denied)
   * 2. Allow rules checked next (first match with passing constraints = allowed)
   * 3. Default deny if no allow rule matches
   *
   * Synchronous, so it makes no lookup. A rule with `scopeCheck` whose other
   * constraints pass comes back denied with `awaitsScopeLookup` set, and
   * `applyScopeLookup` turns that into the decision.
   */
  evaluate(
    agentId: string,
    credentialName: string,
    agentIdentity?: AgentIdentity,
  ): PolicyEvaluation {
    // Phase 1: Check deny rules first
    for (const rule of this.rules) {
      if (rule.effect !== 'deny') continue;
      if (!matchGlob(rule.agentSelector, agentId)) continue;
      if (!matchGlob(rule.credentialSelector, credentialName)) continue;

      return {
        allowed: false,
        matchedRuleId: rule.id,
        reason: `Denied by rule "${rule.id}"`,
        code: 'rule-deny',
      };
    }

    // Phase 2: Check allow rules
    for (const rule of this.rules) {
      if (rule.effect !== 'allow') continue;
      if (!matchGlob(rule.agentSelector, agentId)) continue;
      if (!matchGlob(rule.credentialSelector, credentialName)) continue;

      // Check constraints
      const constraintResult = this.checkConstraints(
        rule.constraints,
        agentId,
        credentialName,
        agentIdentity,
      );

      if (!constraintResult.passed) {
        return {
          allowed: false,
          matchedRuleId: rule.id,
          reason: constraintResult.reason,
          code: constraintResult.code,
          ...(constraintResult.awaitsScopeLookup ? { awaitsScopeLookup: true as const } : {}),
        };
      }

      return {
        allowed: true,
        matchedRuleId: rule.id,
        reason: `Allowed by rule "${rule.id}"`,
        code: 'rule-allow',
      };
    }

    // Phase 3: Default deny
    return {
      allowed: false,
      matchedRuleId: '',
      reason: 'No matching allow rule (default deny)',
      code: 'rule-default-deny',
    };
  }

  /**
   * Decide an evaluation that waits on a scope lookup.
   *
   * FAILURE DIRECTION: DENY. Access is allowed only when the lookup answered in
   * full, a baseline is stored for this credential and provider, and the
   * credential holds no permission the baseline lacks. A lookup that failed or
   * ran out of time denies, and so does a baseline that is missing, unreadable
   * or of another provider. Passing on any of those would leave a check that
   * holds only while nothing goes wrong, and an outage, or a key stripped of
   * the right to list its own policies, would open it.
   *
   * Permissions the credential has lost do not deny: the baseline is a ceiling.
   *
   * An evaluation that waits on no lookup is returned unchanged, so this cannot
   * turn any other denial into an allow. No permission name is put in `reason`,
   * which the agent receives.
   */
  applyScopeLookup(evaluation: PolicyEvaluation, credentialName: string, lookup: ScopeLookup): PolicyEvaluation {
    if (!evaluation.awaitsScopeLookup) return evaluation;
    const { matchedRuleId } = evaluation;
    const deny = (reason: string, code: PolicyEvaluationCode): PolicyEvaluation =>
      ({ allowed: false, matchedRuleId, reason, code });

    if (!lookup.ok) {
      return lookup.cause === 'timed-out'
        ? deny('Scope check: the permission lookup ran out of time', 'rule-scope-lookup-timed-out')
        : deny('Scope check: the permission lookup failed', 'rule-scope-lookup-failed');
    }

    // Read here and not left to compareToBaseline, which takes a missing
    // baseline as an empty one: a credential with no permissions would pass.
    const baseline = loadBaseline(credentialName);
    if (!baseline || !Array.isArray(baseline.permissions) || baseline.provider !== lookup.provider) {
      return deny('Scope check: no baseline is stored for this credential', 'rule-scope-no-baseline');
    }
    if (compareToBaseline(credentialName, lookup.provider, lookup.permissions).hasExpanded) {
      return deny('Scope check: the credential holds permissions its baseline does not', 'rule-scope-expanded');
    }

    return {
      allowed: true,
      matchedRuleId,
      reason: `Allowed by rule "${matchedRuleId}"`,
      code: 'rule-allow',
    };
  }

  /**
   * True when a loaded rule's `credentialSelector` equals this credential name exactly. A
   * `resolve` record writes a name it could not resolve only when it passes this check, so what it
   * writes is the operator's text and never text an agent chose.
   */
  configures(credentialName: unknown): boolean {
    return typeof credentialName === 'string' && this.rules.some((r) => r.credentialSelector === credentialName);
  }

  /** The file the current rules were loaded from, or null (absent file, or rules set in memory). */
  get loadedFrom(): string | null {
    return this.loadedFromFile;
  }

  /** Get the current policy rule count. */
  get ruleCount(): number {
    return this.rules.length;
  }

  /**
   * Get a copy of the loaded rules that shares no object with the engine.
   *
   * It used to copy each rule shallowly, so `constraints` (and the `timeWindow`
   * and `rateLimit` objects inside it) were the ones `evaluate()` reads.
   * Measured: deleting `minTrustScore` from the returned rule turned a denying
   * policy into an allowing one with no further call into the engine.
   *
   * This is not a boundary against code already running in this process —
   * `private` is a compile-time marker and `rules` is reachable directly. It
   * keeps a caller that only meant to read the policy from changing it.
   *
   * `structuredClone` rather than a field-by-field copy, so a constraint added
   * to `validateRule` later is copied too instead of shared or dropped.
   */
  getRules(): PolicyRule[] {
    return this.rules.map(r => structuredClone(r));
  }

  private checkConstraints(
    constraints: PolicyConstraints,
    agentId: string,
    credentialName: string,
    agentIdentity?: AgentIdentity,
  ): ConstraintCheck {
    // Time window check
    if (constraints.timeWindow) {
      if (!isWithinTimeWindow(constraints.timeWindow.start, constraints.timeWindow.end)) {
        return {
          passed: false,
          reason: `Outside allowed time window (${constraints.timeWindow.start}-${constraints.timeWindow.end})`,
          code: 'rule-outside-time-window',
        };
      }
    }

    // Trust score check
    if (constraints.minTrustScore !== undefined) {
      if (!agentIdentity) {
        return {
          passed: false,
          reason: `Trust score required (min ${constraints.minTrustScore}) but no agent identity available`,
          code: 'rule-trust-score-no-identity',
        };
      }
      if (agentIdentity.verified !== true) return AGENT_UNVERIFIED;
      if (agentIdentity.trustScore < constraints.minTrustScore) {
        return {
          passed: false,
          reason: `Trust score ${agentIdentity.trustScore} below minimum ${constraints.minTrustScore}`,
          code: 'rule-trust-score-below-minimum',
        };
      }
    }

    // Capability check. `!== undefined`, not truthiness — see the load-time
    // check: an empty string is falsy and used to skip this whole block.
    if (constraints.requireCapability !== undefined) {
      if (!agentIdentity) {
        return {
          passed: false,
          reason: `Capability "${constraints.requireCapability}" required but no agent identity available`,
          code: 'rule-capability-no-identity',
        };
      }
      if (agentIdentity.verified !== true) return AGENT_UNVERIFIED;
      if (!agentIdentity.capabilities.includes(constraints.requireCapability)) {
        return {
          passed: false,
          reason: `Agent lacks required capability "${constraints.requireCapability}"`,
          code: 'rule-capability-missing',
        };
      }
    }

    // Rate limit check — evaluated after every constraint above so that a
    // request one of them denies does not consume a rate limit slot
    if (constraints.rateLimit) {
      const key = `${agentId}:${credentialName}`;
      if (!this.rateLimiter.check(key, constraints.rateLimit.maxPerMinute)) {
        return {
          passed: false,
          reason: `Rate limit exceeded (${constraints.rateLimit.maxPerMinute}/min)`,
          code: 'rule-rate-limit-exceeded',
        };
      }
    }

    // Scope check — after the rate limit, because it costs calls to the
    // provider. A request it denies has used a slot, so an agent that retries
    // a denied credential sends the provider no more lookups than the rule
    // allows resolves. The comparison is in applyScopeLookup; until a lookup
    // is given to it, this denies.
    if (constraints.scopeCheck) {
      return {
        passed: false,
        reason: 'Scope check: the credential\'s permissions have not been looked up',
        code: 'rule-scope-lookup-failed',
        awaitsScopeLookup: true,
      };
    }

    return { passed: true, reason: '' };
  }
}

/**
 * Simple glob matching supporting * (any chars) and ? (single char).
 * Not a full glob implementation — covers the common policy selector patterns.
 */
export function matchGlob(pattern: string, value: string): boolean {
  if (pattern === '*') return true;
  if (pattern === value) return true;

  // Convert glob to regex: escape special chars, then convert * and ?
  //
  // `[\s\S]` and `[^]`-style classes rather than `.`, because `.` does not match
  // a line terminator: `matchGlob('AWS_*', 'AWS_KEY\n')` was FALSE while
  // `matchGlob('*', 'AWS_KEY\n')` was true (the `*` fast path above skips the
  // regex entirely). A glob DENY rule therefore missed any value carrying \n,
  // \r, U+2028 or U+2029 while a wildcard ALLOW matched it — the deny rule the
  // operator wrote silently did not fire. Measured; also measured that such a
  // name does not currently resolve to a credential, because `getSecret`
  // rejects it at `SAFE_NAME` before any lookup. So this is the policy decision
  // being wrong rather than a credential being served, and it is fixed here so
  // that it stays that way if name validation ever moves.
  //
  // Matched with two cursors, not a compiled regex (#141). The regex turned
  // each `*` into a quantifier, so a selector with several wildcards backtracked
  // exponentially on a FAILING match: `"*a" x 10` against forty `a`s took
  // 15.56 s, and `"*a" x 14` did not return in 120 s. The selector is the
  // operator's but the value is the requester's, and deny rules are walked
  // first, so one such rule let a request stall the deny loop. Here a mismatch
  // only ever resumes from the LAST `*` seen, which bounds the work at
  // pattern length x value length. Semantics are the regex's: `*` is any run
  // (line terminators included), `?` is one UTF-16 code unit, everything else
  // is literal and case-sensitive.
  let p = 0;
  let v = 0;
  let star = -1; // index of the last `*` in the pattern
  let resume = 0; // value index that `*` currently stops before
  while (v < value.length) {
    if (p < pattern.length && pattern[p] === '*') {
      star = p++;
      resume = v;
    } else if (p < pattern.length && (pattern[p] === '?' || pattern[p] === value[v])) {
      p++;
      v++;
    } else if (star !== -1) {
      // Let the last `*` absorb one more character and retry after it.
      p = star + 1;
      v = ++resume;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === '*') p++;
  return p === pattern.length;
}

/**
 * Check if the current time is within a time window (24h format).
 * Handles windows that cross midnight (e.g., "22:00"-"06:00").
 */
export function isWithinTimeWindow(start: string, end: string): boolean {
  const now = new Date();
  const currentMinutes = now.getHours() * 60 + now.getMinutes();

  const startMinutes = parseTimeToMinutes(start);
  const endMinutes = parseTimeToMinutes(end);

  if (startMinutes <= endMinutes) {
    // Normal window (e.g., 09:00-17:00)
    return currentMinutes >= startMinutes && currentMinutes <= endMinutes;
  } else {
    // Overnight window (e.g., 22:00-06:00)
    return currentMinutes >= startMinutes || currentMinutes <= endMinutes;
  }
}

function parseTimeToMinutes(time: string): number {
  const parts = time.split(':');
  if (parts.length !== 2) {
    throw new Error(`Invalid time format: "${time}". Expected HH:MM`);
  }
  const hours = parseInt(parts[0], 10);
  const minutes = parseInt(parts[1], 10);
  if (isNaN(hours) || isNaN(minutes) || hours < 0 || hours > 23 || minutes < 0 || minutes > 59) {
    throw new Error(`Invalid time value: "${time}"`);
  }
  return hours * 60 + minutes;
}

/**
 * Every constraint this build knows how to ENFORCE.
 *
 * Derived by hand and pinned by a test against `PolicyConstraints`, so a new
 * constraint added to the type without being added here fails the suite rather
 * than being silently refused at runtime — and one added here without an
 * enforcement branch in `checkConstraints` fails too. The set is a promise
 * about what is applied, not a list of what parses, and only this module can
 * write to it: the export below is a read-only view (see `readOnlyView`).
 */
const CONSTRAINT_KEYS = new Set([
  'timeWindow',
  'rateLimit',
  'minTrustScore',
  'requireCapability',
  'scopeCheck',
]);

/**
 * The five keys a policy rule may carry, mirroring `PolicyRule` in ./types.
 *
 * A rule is refused if it carries anything else. Misspelling the CONTAINER
 * reaches the same place misspelling a constraint did: `contraints: {...}` left
 * `r.constraints` undefined, so the block below never ran, and the rule loaded
 * as an unconstrained ALLOW while `loadPolicies()`, `getRules()` and `/health`
 * all reported it loaded. That is the same fail-open the constraint-key check
 * closes, one level up, and it was reachable in the build that fixed the inner
 * one.
 *
 * Deliberately NOT tolerating bare annotation keys (`description`, `comment`):
 * each tolerated key is one more near-miss neighbour for the typo this exists
 * to catch. Notes go under an `x-` key instead — see ANNOTATION_PREFIX.
 *
 * Deliberately NOT auto-correcting a near miss to the key it resembles. Binding
 * a key the operator did not write is a guess about intent inside the
 * authorization path; the error names the likely intent instead.
 */
const RULE_KEYS = new Set([
  'id',
  'agentSelector',
  'credentialSelector',
  'constraints',
  'effect',
]);

/** Top-level keys of the policy FILE. `version` is in the documented example. */
const ENVELOPE_KEYS = new Set(['version', 'rules']);

/**
 * A read-only view of one of the accept-sets above, for export.
 *
 * They were exported as the `Set` instances the validators consult, and
 * `const` stops rebinding, not mutation: a consumer's
 * `KNOWN_CONSTRAINT_KEYS.add('minTrustScoree')` made every PolicyEngine in the
 * process load that typo as an unconstrained ALLOW, and the same call on the
 * rule and envelope sets re-opened the misspelled-container and dropped-deny-set
 * defects. `Object.freeze` does not reach a Set's entries, so freezing the Set
 * would not have closed it.
 *
 * The validators read the private Set. The view is a frozen plain object with
 * the read half of the Set interface and no internal Set slot, so it has no
 * `add`, `delete` or `clear`, `Set.prototype.add.call(view, key)` throws a
 * TypeError, and `forEach` hands its callback the view, never the Set behind it.
 */
function readOnlyView(keys: Set<string>): ReadonlySet<string> {
  const view: ReadonlySet<string> = Object.freeze({
    get size() {
      return keys.size;
    },
    has: (key: string) => keys.has(key),
    forEach(callback: (value: string, value2: string, set: ReadonlySet<string>) => void, thisArg?: unknown): void {
      keys.forEach((value) => callback.call(thisArg, value, value, view));
    },
    entries: () => keys.entries(),
    keys: () => keys.keys(),
    values: () => keys.values(),
    [Symbol.iterator]: () => keys.values(),
  });
  return view;
}

/** Every constraint this build enforces. Read-only; see `readOnlyView`. */
export const KNOWN_CONSTRAINT_KEYS = readOnlyView(CONSTRAINT_KEYS);

/** The keys a policy rule may carry. Read-only; see `readOnlyView`. */
export const KNOWN_RULE_KEYS = readOnlyView(RULE_KEYS);

/** The top-level keys of a policy file. Read-only; see `readOnlyView`. */
export const KNOWN_ENVELOPE_KEYS = readOnlyView(ENVELOPE_KEYS);

/**
 * Sub-keys of each structured constraint.
 *
 * The destructuring below reads `{start, end}` and `{maxPerMinute}` and drops
 * everything else, so `rateLimit: {maxPerMinute: 60, maxPerHour: 1}` silently
 * discarded the hourly cap and permitted 3600/hour, and `timeWindow` with a
 * mistyped `End` kept the open window the operator meant to close. Same defect
 * as the container, one level further in.
 */
const KNOWN_CONSTRAINT_SUBKEYS = new Map<string, Set<string>>([
  ['timeWindow', new Set(['start', 'end'])],
  ['rateLimit', new Set(['maxPerMinute'])],
]);

/** Refuse a structured constraint carrying a sub-key we would silently drop. */
function checkSubKeys(ruleId: string, constraint: string, value: object): void {
  const known = KNOWN_CONSTRAINT_SUBKEYS.get(constraint);
  if (!known) return;
  for (const key of Object.keys(value)) {
    if (known.has(key)) continue;
    const near = nearestMatch(key, [...known]);
    throw new Error(
      `Rule "${ruleId}": ${constraint} has an unknown field "${key}"` +
      `${near ? ` (did you mean "${near}"?)` : ''}. ` +
      `${constraint} takes: ${[...known].join(', ')}. ` +
      `A field this build does not read is refused rather than dropped, because dropping ` +
      `it would loosen the limit the operator wrote.`,
    );
  }
}

/**
 * A rule key starting with this holds an operator's note (#143).
 *
 * Accepted on a RULE only — not on the file envelope, not inside
 * `constraints`, where every key is a restriction, and not inside a structured
 * constraint. The value must be a string. Strictness can be loosened later
 * without breaking anyone; a wider format cannot be taken back.
 *
 * Dropped at load. `validateRule` rebuilds the rule from its five fields, so a
 * note never reaches `getRules()`, `/health`, `/status`, `broker status` or the
 * audit log, and is not an output channel.
 */
const ANNOTATION_PREFIX = 'x-';

/**
 * Names the part after `x-` may not resemble: every rule field and every
 * constraint.
 *
 * `x-` is a shared prefix, so a plain `startsWith('x-')` allowlist ships the
 * fail-open KNOWN_RULE_KEYS closes wearing a prefix: `x-constraints` would load
 * as a sanctioned, ignored key that reads exactly like it carries the
 * operator's restriction. Constraint names are here too because a constraint
 * written at rule level (`x-timeWindow`) reads the same way.
 */
const ANNOTATION_RESERVED_NAMES: readonly string[] = [
  ...KNOWN_RULE_KEYS,
  ...KNOWN_CONSTRAINT_KEYS,
];

/** Why `key` cannot name an annotation, or null if it can. `key` starts with the prefix. */
function annotationNameProblem(key: string): string | null {
  const name = key.slice(ANNOTATION_PREFIX.length);
  if (name === '') {
    return `annotation "${key}" has no name after the "${ANNOTATION_PREFIX}" prefix. Name it, for example "x-note".`;
  }
  const near = nearestMatch(name, ANNOTATION_RESERVED_NAMES);
  if (near) {
    return (
      `annotation "${key}" reads like the policy field "${near}". The broker accepts an ` +
      `annotation and does not act on it, so a name that resembles a policy field would look ` +
      `like it restricts the rule while restricting nothing. Choose a name that does not ` +
      `resemble one, such as "x-note"; if you meant "${near}" itself, write it without the ` +
      `"${ANNOTATION_PREFIX}" prefix in its own place.`
    );
  }
  return null;
}

/** "HH:MM", 00:00-23:59. */
const TIME_OF_DAY = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;

function validateRule(raw: unknown): PolicyRule {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Policy rule must be an object');
  }

  const r = raw as Record<string, unknown>;

  if (typeof r.id !== 'string' || !r.id) {
    throw new Error('Policy rule must have a non-empty "id" string');
  }

  // Top-level keys are checked BEFORE the constraint block, because the defect
  // this closes is that a misspelled container never reaches that block at all.
  for (const key of Object.keys(r)) {
    if (RULE_KEYS.has(key)) continue;
    if (key.startsWith(ANNOTATION_PREFIX)) {
      const problem = annotationNameProblem(key);
      if (problem) throw new Error(`Rule "${r.id}": ${problem}`);
      if (typeof r[key] !== 'string') {
        throw new Error(
          `Rule "${r.id}": annotation "${key}" must be a string ` +
          `(got ${r[key] === null ? 'null' : Array.isArray(r[key]) ? 'an array' : typeof r[key]}).`,
        );
      }
      continue;
    }
    const near = nearestMatch(key, [...RULE_KEYS]);
    // Offered only when that spelling would load: never for a misspelled field
    // or a misplaced constraint, whose `x-` form is refused above.
    const asNote = key.toLowerCase().startsWith(ANNOTATION_PREFIX)
      ? `${ANNOTATION_PREFIX}${key.slice(ANNOTATION_PREFIX.length)}`
      : `${ANNOTATION_PREFIX}${key}`;
    const noteHint = annotationNameProblem(asNote)
      ? ''
      : ` To keep it as a note instead, write it as a string under "${asNote}"; ` +
        `the broker accepts keys starting with "${ANNOTATION_PREFIX}" and does not act on them.`;
    throw new Error(
      `Rule "${r.id}": unknown field "${key}"${near ? ` (did you mean "${near}"?)` : ''}. ` +
      `A rule may carry: ${[...RULE_KEYS].join(', ')}. ` +
      `A field this build does not read is refused rather than ignored, because ignoring ` +
      `"${key}" would drop whatever it was meant to restrict and load the rule as written ` +
      `without it.${noteHint}`,
    );
  }
  // Non-empty, and the DENY direction is why: an empty selector matches nothing,
  // so a deny rule written with one never fires while a sibling `allow: *`
  // does — the restriction disappears and the permission survives. Measured.
  if (typeof r.agentSelector !== 'string' || r.agentSelector === '') {
    throw new Error(
      `Rule "${r.id}": agentSelector must be a non-empty string. An empty selector matches ` +
      `no agent, so a deny rule carrying one silently never fires. Use "*" to match every agent.`,
    );
  }
  if (typeof r.credentialSelector !== 'string' || r.credentialSelector === '') {
    throw new Error(
      `Rule "${r.id}": credentialSelector must be a non-empty string. An empty selector matches ` +
      `no credential, so a deny rule carrying one silently never fires. Use "*" to match every one.`,
    );
  }
  if (r.effect !== 'allow' && r.effect !== 'deny') {
    throw new Error(`Rule "${r.id}": effect must be "allow" or "deny"`);
  }

  /**
   * Constraint parsing REFUSES what it cannot apply.
   *
   * This block used to accept a rule and silently drop any constraint it could
   * not type-match, which is the worst possible reading of an unrecognised
   * policy: the RESTRICTIVE half of the operator's rule evaporated and the
   * PERMISSIVE half survived. Measured on 0.22.0 — a `timeWindow` written with
   * numeric hours instead of "HH:MM" strings, or `rateLimit.maxPerMinute` as
   * the string "1", produced `constraints: {}` and `evaluate()` returned
   * `allowed: true, reason: 'Allowed by rule "r1"'`, while `loadPolicies()`
   * returned 1 and `getRules()` showed the rule present. Every surface the
   * operator could check reported the policy as loaded.
   *
   * A numeric string is not a hypothetical: it is what a YAML-to-JSON
   * conversion, a templating layer or an env-var substitution produces. The
   * sharpest case is `minTrustScore: "80"` — the trust floor vanishes and any
   * agent matching the selector is served.
   *
   * The surrounding function already throws on a malformed `id`,
   * `agentSelector`, `credentialSelector` or `effect`. This block is now
   * consistent with the rest of its own function rather than the exception
   * inside it, and `checkConstraints` — which is correctly fail-closed — is no
   * longer defeated by its own input layer.
   */
  const constraints: PolicyConstraints = {};
  if (r.constraints !== undefined && r.constraints !== null) {
    if (typeof r.constraints !== 'object' || Array.isArray(r.constraints)) {
      throw new Error(`Rule "${r.id}": constraints must be an object`);
    }
    const c = r.constraints as Record<string, unknown>;

    for (const key of Object.keys(c)) {
      if (key.startsWith(ANNOTATION_PREFIX)) {
        throw new Error(
          `Rule "${r.id}": constraints carries the annotation "${key}". Annotations are ` +
          `accepted on the rule itself, beside "id", and not inside constraints, where every ` +
          `key is a restriction the broker applies.`,
        );
      }
      if (!CONSTRAINT_KEYS.has(key)) {
        throw new Error(
          `Rule "${r.id}": unknown constraint "${key}". ` +
          `Known constraints: ${[...CONSTRAINT_KEYS].join(', ')}. ` +
          `A constraint this build cannot apply is refused rather than ignored, ` +
          `because ignoring it would widen the rule.`,
        );
      }
    }

    if (c.timeWindow !== undefined) {
      const tw = c.timeWindow;
      if (typeof tw !== 'object' || tw === null || Array.isArray(tw)) {
        throw new Error(`Rule "${r.id}": timeWindow must be an object with "start" and "end"`);
      }
      const { start, end } = tw as Record<string, unknown>;
      if (typeof start !== 'string' || typeof end !== 'string') {
        throw new Error(
          `Rule "${r.id}": timeWindow.start and timeWindow.end must be "HH:MM" strings ` +
          `(got ${typeof start} and ${typeof end})`,
        );
      }
      if (!TIME_OF_DAY.test(start) || !TIME_OF_DAY.test(end)) {
        throw new Error(`Rule "${r.id}": timeWindow.start and timeWindow.end must be "HH:MM", 00:00-23:59`);
      }
      checkSubKeys(r.id, 'timeWindow', tw);
      constraints.timeWindow = { start, end };
    }

    if (c.rateLimit !== undefined) {
      const rl = c.rateLimit;
      if (typeof rl !== 'object' || rl === null || Array.isArray(rl)) {
        throw new Error(`Rule "${r.id}": rateLimit must be an object with "maxPerMinute"`);
      }
      const { maxPerMinute } = rl as Record<string, unknown>;
      if (typeof maxPerMinute !== 'number' || !Number.isFinite(maxPerMinute) || maxPerMinute <= 0) {
        throw new Error(
          `Rule "${r.id}": rateLimit.maxPerMinute must be a positive number (got ${JSON.stringify(maxPerMinute)})`,
        );
      }
      checkSubKeys(r.id, 'rateLimit', rl);
      constraints.rateLimit = { maxPerMinute };
    }

    if (c.minTrustScore !== undefined) {
      if (typeof c.minTrustScore !== 'number' || !Number.isFinite(c.minTrustScore)) {
        throw new Error(
          `Rule "${r.id}": minTrustScore must be a number (got ${JSON.stringify(c.minTrustScore)})`,
        );
      }
      constraints.minTrustScore = c.minTrustScore;
    }

    if (c.requireCapability !== undefined) {
      if (typeof c.requireCapability !== 'string') {
        throw new Error(`Rule "${r.id}": requireCapability must be a string`);
      }
      // Non-empty, because the enforcement branch guards on TRUTHINESS: an
      // empty string skipped the whole capability check, including its
      // fail-closed "no agent identity" arm, so the gate vanished while
      // getRules() still showed `requireCapability: ""`. Measured: "deploy"
      // with no identity denies, "" with no identity allows. `${VAR}` with the
      // variable unset is exactly how a templating layer produces it — the same
      // substitution story as the numeric strings this function already refuses.
      if (c.requireCapability === '') {
        throw new Error(
          `Rule "${r.id}": requireCapability must not be empty. An empty capability is not ` +
          `a capability that everything satisfies — it removes the check. Name the capability, ` +
          `or omit requireCapability entirely.`,
        );
      }
      constraints.requireCapability = c.requireCapability;
    }

    if (c.scopeCheck !== undefined) {
      // `false` is refused too: it reads as a rule that has the check while
      // the check is off, and leaving the key out says the same plainly.
      if (c.scopeCheck !== true) {
        throw new Error(
          `Rule "${r.id}": scopeCheck must be true (got ${JSON.stringify(c.scopeCheck)}). ` +
          `Leave it out for a rule that does not check the credential's permissions.`,
        );
      }
      constraints.scopeCheck = true;
    }
  }

  return {
    id: r.id,
    agentSelector: r.agentSelector,
    credentialSelector: r.credentialSelector,
    constraints,
    effect: r.effect,
  };
}
