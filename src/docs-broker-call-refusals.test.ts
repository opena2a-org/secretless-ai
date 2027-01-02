import * as fs from 'fs';
import * as path from 'path';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const home = vi.hoisted(() => ({ dir: '' }));

// Scope baselines are stored under os.homedir(), resolved when the module loads, so the
// temporary home is made inside the mock factory, before that happens.
vi.mock('os', async () => {
  const actual = await vi.importActual<typeof import('os')>('os');
  const realFs = await vi.importActual<typeof import('fs')>('fs');
  const realPath = await vi.importActual<typeof import('path')>('path');
  home.dir = realFs.mkdtempSync(realPath.join(actual.tmpdir(), 'secretless-call-refusals-'));
  return { ...actual, homedir: () => home.dir };
});

import { reasonRow } from './broker/decision-event-table';
import { PolicyEngine, type PolicyEvaluation } from './broker/policy';
import { AUDIT_REASONS, type AgentIdentity, type PolicyConstraints, type PolicyRule } from './broker/types';
import { fencedBlocks } from './docs-pages.test-support';
import { saveBaseline } from './scope/baselines';
import type { ScopeLookup } from './scope/types';

/**
 * The pages under docs/use-cases/ against every reason the broker gives when it refuses an
 * agent's call. docs-broker-policy-refusals.test.ts does the same for a file refused at load.
 *
 * The broker gives a reason in two forms, and both are collected here from the code:
 *
 *   - a code, in the audit log's record of the call. The source has its own list of them,
 *     AUDIT_REASONS (src/broker/types.ts), and the decision event table says which are a
 *     decision on a call. Every such code is a refusal unless GIVEN_WHEN_ALLOWED names it, so
 *     a code added to the broker is a refusal here until someone says it is not;
 *   - a sentence, in the 403 answer of `/resolve`, which is what the agent is shown. No list of
 *     these exists, so TEXT_CASES drives the policy engine with one fixture for each.
 *
 * It fails, naming the reason, when no page writes one in a code span exactly as the broker
 * gives it. It also fails when a refusal's code or sentence in src/broker/policy.ts has no case
 * here, when src/broker/server.ts answers a 403 this test does not know, and when nothing is
 * collected.
 *
 * The table of broker-decision-events.md is not read. It has a row for every code and says of
 * none what it means, and src/broker/decision-events.test.ts already holds it to the source: with
 * it counted, no code could be found missing here.
 *
 * A request answered as malformed (400, 405, 415) is not a refusal in this sense. The broker
 * decides nothing about it and records nothing, and the answer says what is wrong with it.
 */

const ROOT = path.join(__dirname, '..');
const PAGES_DIR = path.join(ROOT, 'docs', 'use-cases');
const WHERE = 'explain it under "When a call is refused" in docs/use-cases/run-broker.md';
const CASE_TIMEOUT_MS = 10_000;

const source = (name: string): string => fs.readFileSync(path.join(ROOT, 'src', 'broker', name), 'utf-8');

// ---------------------------------------------------------------------------
// The codes
// ---------------------------------------------------------------------------

/** The codes of a call that was let through. Every other code of a decision on a call is a refusal. */
const GIVEN_WHEN_ALLOWED: readonly string[] = [
  'resolved-retrieve',
  'resolved-assume',
  'resolved-exchange',
  'rule-allow',
  'credential-granted',
];

/** The codes of `codes` a refused call is recorded with. A code the event table lacks is one. */
function refusalCodes(codes: readonly string[]): string[] {
  return codes.filter((code) => reasonRow(code)?.upstream !== null && !GIVEN_WHEN_ALLOWED.includes(code));
}

const CODES = refusalCodes(AUDIT_REASONS);

// ---------------------------------------------------------------------------
// The sentences
// ---------------------------------------------------------------------------

const RULE_ID = 'scanner-github-readonly';
const AGENT = 'scan-01';
const CREDENTIAL_NAME = 'GITHUB_TOKEN';
const PROVIDER = 'vault';

const NOON = new Date(2026, 0, 5, 12, 0);
const EVENING = new Date(2026, 0, 5, 20, 0);

const identity = (trustScore: number, capabilities: string[], verified = true): AgentIdentity =>
  ({ agentId: AGENT, trustScore, capabilities, verified });

/** An engine that holds one rule, for the agent and the credential name above. */
function engine(constraints: PolicyConstraints, over: Partial<PolicyRule> = {}): PolicyEngine {
  const made = new PolicyEngine({ policyFile: path.join(home.dir, 'no-policy-file.json') });
  made.loadRules([
    { id: RULE_ID, agentSelector: 'scan-*', credentialSelector: CREDENTIAL_NAME, constraints, effect: 'allow', ...over },
  ]);
  return made;
}

const decide = (constraints: PolicyConstraints, agent?: AgentIdentity): PolicyEvaluation =>
  engine(constraints).evaluate(AGENT, CREDENTIAL_NAME, agent);

/** The decision of a rule with `scopeCheck`, once its lookup came to `lookup`. */
function decideScope(lookup: ScopeLookup): PolicyEvaluation {
  const made = engine({ scopeCheck: true });
  return made.applyScopeLookup(made.evaluate(AGENT, CREDENTIAL_NAME), CREDENTIAL_NAME, lookup);
}

interface TextCase {
  /** Text of the one `reason:` or `deny(` in src/broker/policy.ts that gives the sentence. */
  site: string;
  /** The code the same refusal is recorded with. */
  code: string;
  refuse: () => PolicyEvaluation;
}

const TEXT_CASES: TextCase[] = [
  {
    site: 'Denied by rule "',
    code: 'rule-deny',
    refuse: () => engine({}, { effect: 'deny' }).evaluate(AGENT, CREDENTIAL_NAME),
  },
  {
    site: 'No matching allow rule',
    code: 'rule-default-deny',
    refuse: () => engine({}).evaluate('deploy-01', CREDENTIAL_NAME),
  },
  {
    site: 'Outside allowed time window (',
    code: 'rule-outside-time-window',
    refuse: () => {
      vi.setSystemTime(EVENING);
      return decide({ timeWindow: { start: '09:00', end: '18:00' } });
    },
  },
  {
    site: 'AIM has not verified this agent',
    code: 'rule-agent-unverified',
    refuse: () => decide({ minTrustScore: 0.7 }, identity(0.9, [], false)),
  },
  {
    site: 'Trust score required (min ',
    code: 'rule-trust-score-no-identity',
    refuse: () => decide({ minTrustScore: 0.7 }),
  },
  {
    site: ' below minimum ',
    code: 'rule-trust-score-below-minimum',
    refuse: () => decide({ minTrustScore: 0.7 }, identity(0.5, [])),
  },
  {
    site: '" required but no agent identity available',
    code: 'rule-capability-no-identity',
    refuse: () => decide({ requireCapability: 'deploy' }),
  },
  {
    site: 'Agent lacks required capability "',
    code: 'rule-capability-missing',
    refuse: () => decide({ requireCapability: 'deploy' }, identity(0.9, ['scan'])),
  },
  {
    site: 'Rate limit exceeded (',
    code: 'rule-rate-limit-exceeded',
    refuse: () => {
      const made = engine({ rateLimit: { maxPerMinute: 30 } });
      for (let i = 0; i < 30; i++) expect(made.evaluate(AGENT, CREDENTIAL_NAME).allowed).toBe(true);
      return made.evaluate(AGENT, CREDENTIAL_NAME);
    },
  },
  {
    site: 'the permission lookup failed',
    code: 'rule-scope-lookup-failed',
    refuse: () => decideScope({ ok: false, cause: 'failed' }),
  },
  {
    site: 'the permission lookup ran out of time',
    code: 'rule-scope-lookup-timed-out',
    refuse: () => decideScope({ ok: false, cause: 'timed-out' }),
  },
  {
    site: 'no baseline is stored for this credential',
    code: 'rule-scope-no-baseline',
    refuse: () => decideScope({ ok: true, provider: PROVIDER, permissions: ['orders:read'] }),
  },
  {
    site: 'the credential holds permissions its baseline does not',
    code: 'rule-scope-expanded',
    refuse: () => {
      saveBaseline({
        credentialName: CREDENTIAL_NAME, provider: PROVIDER, permissions: ['orders:read'], checkedAt: NOON.toISOString(),
      });
      return decideScope({ ok: true, provider: PROVIDER, permissions: ['orders:read', 'orders:write'] });
    },
  },
];

/** A `reason:` of src/broker/policy.ts that is not a sentence a refused agent gets, and why. */
const TEXT_ASIDES: Array<{ site: string; why: string }> = [
  { site: 'reason: string', why: 'a type' },
  { site: "reason: ''", why: 'the constraints passed' },
  { site: 'reason: constraintResult.reason', why: 'hands on the sentence of the check that failed' },
  { site: 'Allowed by rule "', why: 'the call was allowed' },
  { site: 'have not been looked up', why: 'the server looks them up and answers with that decision, never with this' },
];

/** Every `reason:` and `deny(` of src/broker/policy.ts, to the end of its line. */
function textSites(): Array<{ line: number; text: string }> {
  return source('policy.ts').split('\n').flatMap((text, i) =>
    /\breason:|\bdeny\(/.test(text) ? [{ line: i + 1, text: text.trim() }] : []);
}

/** The bodies src/broker/server.ts answers a 403 with, as it writes them. */
const FORBIDDEN_BODIES = [
  "{ error: 'Access denied', reason: evaluation.reason }",
  "{ error: 'Access denied', reason: decision.reason }",
  "{ error: 'denied' }",
];

// ---------------------------------------------------------------------------
// The pages
// ---------------------------------------------------------------------------

const EVENTS_PAGE = 'broker-decision-events.md';
/** The section of EVENTS_PAGE that lists every code and explains none, up to the next heading. */
const LISTING = /^## The table\n[\s\S]*?(?=^## )/m;

const pageText = (name: string): string => fs.readFileSync(path.join(PAGES_DIR, name), 'utf-8');

/** The code spans of a page, outside its fenced blocks. */
function codeSpans(text: string): string[] {
  const { lines, blocks } = fencedBlocks(text);
  const fenced = new Set<number>();
  for (const block of blocks) {
    for (let i = block.start; i <= block.start + block.body.length + 1; i++) fenced.add(i);
  }
  return lines.flatMap((line, i) => (fenced.has(i) ? [] : [...line.matchAll(/`([^`]+)`/g)].map((m) => m[1])));
}

/** What the pages under docs/use-cases/ write in code spans, without the listing. */
function writtenOnPages(): Set<string> {
  const names = fs.readdirSync(PAGES_DIR).filter((name) => name.endsWith('.md')).sort();
  return new Set(names.flatMap((name) => {
    const text = pageText(name);
    return codeSpans(name === EVENTS_PAGE ? text.replace(LISTING, '') : text);
  }));
}

const WRITTEN = writtenOnPages();

/** The reasons of `reasons` that no page writes exactly. */
const missing = (reasons: readonly string[]): string[] => reasons.filter((reason) => !WRITTEN.has(reason));

describe('the use-case pages explain every reason the broker refuses a call for', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'], now: NOON });
  });

  afterEach(() => {
    vi.useRealTimers();
    fs.rmSync(path.join(home.dir, '.secretless-ai'), { recursive: true, force: true });
  });

  afterAll(() => {
    fs.rmSync(home.dir, { recursive: true, force: true });
  });

  it('collects reasons, and reads pages to find them on', () => {
    expect(CODES.length, 'reason codes of a refused call').toBeGreaterThan(0);
    expect(TEXT_CASES.length, 'sentences of a refused /resolve call').toBeGreaterThan(0);
    expect(WRITTEN.size, 'code spans under docs/use-cases/').toBeGreaterThan(0);
    expect(GIVEN_WHEN_ALLOWED.filter((code) => !(AUDIT_REASONS as readonly string[]).includes(code))).toEqual([]);
  }, CASE_TIMEOUT_MS);

  it('names a code that is new to the broker and on no page', () => {
    const added = 'policy-example-not-written';
    expect(missing(refusalCodes([...AUDIT_REASONS, added]))).toContain(added);
  }, CASE_TIMEOUT_MS);

  it(`leaves out the listing of ${EVENTS_PAGE}, which names every code and explains none`, () => {
    const listing = pageText(EVENTS_PAGE).match(LISTING);
    expect(listing, `the section "The table" of ${EVENTS_PAGE}`).not.toBeNull();
    const listed = codeSpans((listing as RegExpMatchArray)[0]);
    expect(CODES.filter((code) => !listed.includes(code))).toEqual([]);
  }, CASE_TIMEOUT_MS);

  describe('the code in the audit log', () => {
    it.each(CODES)('%s', (code) => {
      expect(missing([code]), `no page under docs/use-cases/ writes this reason: ${WHERE}`).toEqual([]);
    }, CASE_TIMEOUT_MS);
  });

  describe('the sentence in the 403 answer of /resolve', () => {
    it.each(TEXT_CASES)('$code: $site', ({ site, code, refuse }) => {
      const refused = refuse();
      expect(refused).toMatchObject({ allowed: false, code });
      expect(refused.awaitsScopeLookup, 'the decision is final').toBeUndefined();
      expect(refused.reason).toContain(site);
      expect(missing([refused.reason]), `no page under docs/use-cases/ writes this reason: ${WHERE}`).toEqual([]);
    }, CASE_TIMEOUT_MS);

    it('every code of a policy refusal has a case above', () => {
      const driven = TEXT_CASES.map((c) => c.code);
      expect(
        CODES.filter((code) => code.startsWith('rule-') && !driven.includes(code)),
        'a policy refusal with no case here: add the case, and its sentence to the page',
      ).toEqual([]);
    }, CASE_TIMEOUT_MS);

    it('every sentence of src/broker/policy.ts is a case above or a named aside', () => {
      const sites = textSites();
      expect(sites.length).toBeGreaterThan(0);
      for (const { site } of TEXT_CASES) {
        expect(sites.filter((s) => s.text.includes(site)), `the one place that gives "${site}"`).toHaveLength(1);
      }
      for (const { site } of TEXT_ASIDES) {
        expect(sites.filter((s) => s.text.includes(site)).length, `a place that holds "${site}"`).toBeGreaterThan(0);
      }
      const owned = [...TEXT_CASES, ...TEXT_ASIDES].map((c) => c.site);
      expect(
        sites.filter((s) => !owned.some((site) => s.text.includes(site))).map((s) => `src/broker/policy.ts:${s.line} ${s.text}`),
        'a sentence with no case here: add the case, and the sentence to the page',
      ).toEqual([]);
    }, CASE_TIMEOUT_MS);

    it('src/broker/server.ts answers a 403 with that sentence, or with no reason', () => {
      const answers = source('server.ts').match(/sendJson\(res, 403\b.*/g) ?? [];
      expect(answers.length).toBeGreaterThan(0);
      expect(
        answers.filter((answer) => !FORBIDDEN_BODIES.some((body) => answer === `sendJson(res, 403, ${body});`)),
        'a 403 this test does not know: collect the reason it gives, and add it to the page',
      ).toEqual([]);
    }, CASE_TIMEOUT_MS);
  });
});
