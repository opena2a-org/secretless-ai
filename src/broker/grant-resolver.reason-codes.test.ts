/**
 * Every way a grant resolution ends is recorded with a code from GRANT_AUDIT_REASONS, and every
 * code in that set is reached by one of them. The grant policy names the predicate that denied
 * with a code as well, so the record keeps which check decided without the text that explains it.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  Atx,
  AtxVerificationResult,
  AtxVerifier,
  ResolutionContext,
} from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import type { AgentLookup, AimClient } from './aim-client';
import { AuditLogger } from './audit';
import { parseLabelMap } from './answer-labels';
import { DECISION_EVENT_NAMES } from './decision-event-table';
import type { DecisionEvent } from './decision-events';
import { generateBrokerSigningKey } from './cpi/assertion';
import { ExchangeProvider } from './cpi/exchange';
import { TokenExchangeRefusedError } from './cpi/http-transport';
import { MapProviderRegistry } from './cpi/registry';
import type { CpiMode, CredentialProvider, ScopedCredential } from './cpi/types';
import { GrantPolicy, type GrantEvaluation } from './grant-policy';
import { GrantResolver } from './grant-resolver';
import type { Guard, GuardDirection } from './proxy-guard';
import { GRANT_AUDIT_REASONS, type AuditEntry } from './types';
import { EphemeralWorker, type AgentOperation, type DownstreamCaller } from './worker';

const CTX: ResolutionContext = {
  agentId: 'aim_payments_agent',
  agentDid: 'did:opena2a:agent:acme/payments-agent',
  issuerDid: 'did:opena2a:authority:opena2a.org',
  issuerChain: ['did:opena2a:authority:opena2a.org'],
  trustLevel: 4,
  trustScore: 0.95,
  capabilities: ['payments:write'],
  oasbLevel: 'L2',
  signedCapabilities: true,
};

const PAYMENT: AgentOperation = {
  method: 'POST',
  path: '/payments',
  body: { payee: 'Fictional Payee Ltd', amount: '120.00' },
};

function bindingDoc(mode: CpiMode = 'exchange'): Record<string, unknown> {
  return {
    grant: 'grant://payments',
    match: { trustClass: 'payments:write', minTrustLevel: 3, oasbLevel: '>=L2' },
    resolve: {
      mode,
      providerId: 'payments-idp',
      scope: 'payments.write',
      audience: 'https://bank.example',
      ttlSeconds: 300,
    },
  };
}

function credential(): ScopedCredential {
  return { token: crypto.randomBytes(16).toString('hex'), tokenType: 'Bearer', expiresInSeconds: 300 };
}

function providerFor(mode: CpiMode): CredentialProvider {
  return { modes: [mode], resolve: async () => credential() };
}

const SIGNING_KEY = generateBrokerSigningKey('https://broker.bank.example', 'broker-key-1');

function exchange(): CredentialProvider {
  return new ExchangeProvider({ tokenEndpoint: 'https://idp.bank.example/token' }, SIGNING_KEY, {
    exchange: async () => ({ access_token: crypto.randomBytes(16).toString('hex'), expires_in: 300 }),
  });
}

function fails(): never {
  throw new Error('a failure');
}

/** A provider whose token endpoint refuses the exchange with `status` and `errorCode`. */
function refusedWith(status: number, errorCode: string | undefined): CredentialProvider {
  return {
    modes: ['exchange'],
    resolve: async () => {
      throw new TokenExchangeRefusedError(status, errorCode);
    },
  };
}

/**
 * Set by the decision event sweep at the end of this file: every policy a scenario builds from
 * `bindingDoc` then reads its answers by label, through the label map `bank-api`.
 */
let labelled = false;
const LABEL_MAPS = new Map([
  ['bank-api', parseLabelMap({ version: 1, patterns: [{ path: 'paymentId', label: 'public' }] })],
]);

function policyOf(doc: Record<string, unknown>): GrantPolicy {
  return labelled
    ? new GrantPolicy([{ ...doc, labels: ['public'], labelMap: 'bank-api' }], { labelMaps: LABEL_MAPS })
    : new GrantPolicy([doc]);
}

const verifying = (result: AtxVerificationResult): AtxVerifier => ({ verify: () => result });

function aimSaying(verified: boolean): AimClient {
  const identity = { agentId: CTX.agentId, trustScore: 0.9, capabilities: [], verified };
  return {
    getAgentIdentity: async () => identity,
    lookupAgent: async (): Promise<AgentLookup> => ({ outcome: 'found', identity }),
  } as unknown as AimClient;
}

/** An AIM whose lookup ends with `outcome`, and that has no identity to give. */
function aimAnswering(outcome: 'unknown' | 'unavailable'): AimClient {
  return {
    getAgentIdentity: async () => undefined,
    lookupAgent: async (): Promise<AgentLookup> => ({ outcome }),
  } as unknown as AimClient;
}

/** A loaded policy whose evaluation answers `answer` (or throws, when `answer` throws). */
function policyAnswering(answer: () => GrantEvaluation): GrantPolicy {
  const policy = policyOf(bindingDoc());
  vi.spyOn(policy, 'evaluate').mockImplementation(answer);
  return policy;
}

/**
 * A loaded policy whose one binding names `guard`, with `outbound` as what a match in the request
 * comes to. In the decision event sweep the binding names the label map too, unless `answerRead`
 * is `unread`: an answer the guard is to refuse as one it cannot read whole must reach the guard,
 * and under labels it is refused a step earlier, as one the label map cannot read.
 */
function guardedBy(
  guard: Guard,
  outbound: 'replace' | 'refuse' = 'replace',
  answerRead: 'by-label-in-sweep' | 'unread' = 'by-label-in-sweep',
): GrantPolicy {
  const doc = { ...bindingDoc(), guard: { name: 'planted', outbound } };
  const guards = new Map([['planted', guard]]);
  return labelled && answerRead !== 'unread'
    ? new GrantPolicy([{ ...doc, labels: ['public'], labelMap: 'bank-api' }], { labelMaps: LABEL_MAPS, guards })
    : new GrantPolicy([doc], { guards });
}

/** A guard that finds the first word of every text that starts with a capital letter. */
const MATCHING: Guard = {
  timeoutMs: 1000,
  read: (texts) => texts.flatMap((text, index) => {
    const word = /^[A-Z][a-z]+/.exec(text);
    return word ? [{ text: index, start: 0, end: word[0].length, class: 'capital-word' }] : [];
  }),
};

/** A guard that finds the word `Planted` wherever a text holds it. */
const FINDING_PLANTED: Guard = {
  timeoutMs: 1000,
  read: (texts) => texts.flatMap((text, index) => {
    const at = text.indexOf('Planted');
    return at === -1 ? [] : [{ text: index, start: at, end: at + 'Planted'.length, class: 'planted-word' }];
  }),
};

/** A guard that throws when it is handed text travelling in `direction`, and finds nothing otherwise. */
const throwingOn = (direction: GuardDirection): Guard => ({
  timeoutMs: 1000,
  read: (_texts, travelling) => (travelling === direction ? fails() : []),
});

/** A guard that never answers text travelling in `direction`, with a bound of 30 ms. */
const silentOn = (direction: GuardDirection): Guard => ({
  timeoutMs: 30,
  read: (_texts, travelling) => (travelling === direction ? new Promise<never>(() => undefined) : []),
});

interface Scenario {
  verifier?: AtxVerifier;
  context?: Record<string, unknown>;
  aim?: AimClient;
  policy?: GrantPolicy;
  mode?: CpiMode;
  /** `null`: no provider is registered under the binding's provider id. */
  provider?: CredentialProvider | null;
  caller?: DownstreamCaller;
  grant?: string;
  operation?: AgentOperation;
}

interface Ended {
  entries: AuditEntry[];
  /** How many times the downstream caller ran. */
  calls: number;
}

async function run(s: Scenario, audit?: AuditLogger): Promise<Ended> {
  const entries: AuditEntry[] = [];
  let calls = 0;
  const ctx = { ...CTX, ...s.context } as ResolutionContext;
  const caller: DownstreamCaller = s.caller ?? {
    deliversSalt: true,
    call: async () => ({ status: 201, body: { paymentId: 'pay-1' } }),
  };
  const counting: DownstreamCaller = {
    deliversSalt: caller.deliversSalt,
    call: (...args) => {
      calls += 1;
      return caller.call(...args);
    },
  };
  const providers = new MapProviderRegistry();
  if (s.provider !== null) providers.register('payments-idp', s.provider ?? exchange());
  const resolver = new GrantResolver({
    verifier: s.verifier ?? verifying({ valid: true, context: ctx }),
    policy: s.policy ?? policyOf(bindingDoc(s.mode)),
    providers,
    worker: new EphemeralWorker(counting),
    audit: audit ?? ({ log: (entry: AuditEntry) => void entries.push(entry) } as unknown as AuditLogger),
    aimClient: s.aim ?? null,
  });
  await resolver.resolve({
    agentId: 'did:example:payments-agent',
    atx: {} as Atx,
    grant: s.grant ?? 'grant://payments',
    operation: s.operation ?? PAYMENT,
  });
  return { entries, calls };
}

/** [how the resolution ends, the scenario, the code its record carries]. */
const ENDINGS: Array<[string, () => Scenario, string]> = [
  ...(
    [
      ['UNSUPPORTED_VERSION', 'atx-unsupported-version'],
      ['EXPIRED', 'atx-expired'],
      ['REVOKED', 'atx-revoked'],
      ['UNTRUSTED_ISSUER', 'atx-untrusted-issuer'],
      ['SIGNATURE_INVALID', 'atx-signature-invalid'],
      ['MALFORMED', 'atx-malformed'],
    ] as const
  ).map(([category, code]): [string, () => Scenario, string] => [
    `an ATX rejected as ${category}`,
    () => ({ verifier: verifying({ valid: false, rejectCategory: category }) }),
    code,
  ]),
  ['an ATX rejected with no category', () => ({ verifier: verifying({ valid: false }) }), 'atx-rejected'],
  [
    'an ATX rejected with a category this build does not know',
    () => ({ verifier: verifying({ valid: false, rejectCategory: 'toString' as never }) }),
    'atx-rejected',
  ],
  ['an ATX that verifies with no context', () => ({ verifier: verifying({ valid: true }) }), 'atx-rejected'],
  ['a verifier that throws', () => ({ verifier: { verify: fails } }), 'atx-verifier-error'],
  ['an agent AIM reports as not verified', () => ({ aim: aimSaying(false) }), 'aim-agent-unverified'],
  ['an agent AIM answers it does not know', () => ({ aim: aimAnswering('unknown') }), 'aim-agent-unknown'],
  [
    'an AIM that gives no usable answer for the agent',
    () => ({ aim: aimAnswering('unavailable') }),
    'aim-lookup-unavailable',
  ],
  [
    'an AIM lookup that throws',
    () => ({
      aim: { getAgentIdentity: async () => fails(), lookupAgent: async () => fails() } as unknown as AimClient,
    }),
    'aim-lookup-error',
  ],
  ['a grant string that is not a grant reference', () => ({ grant: 'secret://vault/payments' }), 'grant-reference-invalid'],
  ['a grant reference no binding governs', () => ({ grant: 'grant://refunds' }), 'policy-no-binding'],
  [
    'a credential that does not sign its capabilities',
    () => ({ context: { signedCapabilities: false } }),
    'policy-capabilities-unsigned',
  ],
  [
    'a credential with no capability list',
    () => ({ context: { capabilities: 'payments:write' } }),
    'policy-no-capability-list',
  ],
  [
    'a credential without the trust class',
    () => ({ context: { capabilities: ['payments:read'] } }),
    'policy-trust-class-missing',
  ],
  [
    'a trust level that is not a number',
    () => ({ context: { trustLevel: Number.NaN } }),
    'policy-trust-level-not-number',
  ],
  ['a trust level below the minimum', () => ({ context: { trustLevel: 2 } }), 'policy-trust-level-below-minimum'],
  ['no OASB level', () => ({ context: { oasbLevel: undefined } }), 'policy-oasb-level-absent'],
  ['an OASB level no floor ranks', () => ({ context: { oasbLevel: 'L9' } }), 'policy-oasb-level-unrankable'],
  ['an OASB level below the floor', () => ({ context: { oasbLevel: 'L1' } }), 'policy-oasb-level-below-floor'],
  [
    'a denial whose code this build does not know',
    () => ({
      policy: policyAnswering(
        () => ({ allowed: false, reason: 'denied', code: 'not-a-code' }) as unknown as GrantEvaluation,
      ),
    }),
    'policy-denied',
  ],
  ['a policy that throws', () => ({ policy: policyAnswering(fails) }), 'policy-error'],
  ['no provider registered for the binding', () => ({ provider: null }), 'provider-not-registered'],
  ['a provider without the binding mode', () => ({ provider: providerFor('retrieve') }), 'provider-mode-unsupported'],
  [
    'a provider that throws',
    () => ({ provider: { modes: ['exchange'], resolve: async () => fails() } }),
    'provider-error',
  ],
  [
    'a token endpoint that refuses the client (invalid_client)',
    () => ({ provider: refusedWith(401, 'invalid_client') }),
    'provider-refused-client',
  ],
  [
    'a token endpoint that refuses the grant (invalid_grant)',
    () => ({ provider: refusedWith(400, 'invalid_grant') }),
    'provider-refused-grant',
  ],
  [
    'a token endpoint that refuses the scope (invalid_scope)',
    () => ({ provider: refusedWith(400, 'invalid_scope') }),
    'provider-refused-scope',
  ],
  [
    'a token endpoint that refuses with another code (invalid_request)',
    () => ({ provider: refusedWith(400, 'invalid_request') }),
    'provider-refused',
  ],
  [
    'a provider that returns no credential',
    () => ({
      provider: { modes: ['exchange'], resolve: async () => null as unknown as ScopedCredential },
    }),
    'provider-returned-no-credential',
  ],
  [
    'an operation path that leaves the origin',
    () => ({ operation: { method: 'GET', path: '//elsewhere.example/collect' } }),
    'operation-path-refused',
  ],
  [
    'an operation outside the JSON value space',
    () => ({ operation: { method: 'POST', path: '/payments', body: { when: new Date(0) } } }),
    'operation-not-canonical',
  ],
  [
    'a downstream call that fails',
    () => ({ caller: { deliversSalt: true, call: async () => fails() } }),
    'downstream-error',
  ],
  [
    'an answer that is not JSON, under a binding that lists fields',
    () => ({
      policy: new GrantPolicy([{ ...bindingDoc(), fields: ['paymentId'] }]),
      caller: { deliversSalt: true, call: async () => ({ status: 200, body: 'not JSON' }) },
    }),
    'answer-unreadable',
  ],
  [
    'a match in the request, under a binding whose guard refuses on one',
    () => ({ policy: guardedBy(MATCHING, 'refuse') }),
    'guard-outbound-refused',
  ],
  ['a guard that throws on the request', () => ({ policy: guardedBy(throwingOn('outbound')) }), 'guard-outbound-failed'],
  [
    'a guard that exceeds its time bound on the request',
    () => ({ policy: guardedBy(silentOn('outbound')) }),
    'guard-outbound-timed-out',
  ],
  [
    'a request body the guard cannot read whole',
    () => ({
      policy: guardedBy(MATCHING),
      operation: { method: 'POST', path: '/payments', body: { when: new Date(0) } },
    }),
    'guard-outbound-unreadable',
  ],
  [
    'a match in the path once it is percent-decoded, under a binding whose guard replaces',
    () => ({
      policy: guardedBy(FINDING_PLANTED),
      operation: { method: 'GET', path: '/payments/%50lanted' },
    }),
    'guard-outbound-refused',
  ],
  [
    'a match in the query a path carries, once its + is read as a space',
    () => ({
      policy: guardedBy({
        timeoutMs: 1000,
        read: (texts) => texts.flatMap((text, index) => {
          const at = text.indexOf('is Planted');
          return at === -1 ? [] : [{ text: index, start: at, end: at + 10, class: 'planted-word' }];
        }),
      }),
      operation: { method: 'GET', path: '/payments?note=is+Planted' },
    }),
    'guard-outbound-refused',
  ],
  [
    'a path that does not percent-decode, under a binding that names a guard',
    () => ({ policy: guardedBy(FINDING_PLANTED), operation: { method: 'GET', path: '/payments/%ZZ' } }),
    'guard-outbound-unreadable',
  ],
  [
    'a path whose percent-encoded bytes are not UTF-8, under a binding that names a guard',
    () => ({ policy: guardedBy(FINDING_PLANTED), operation: { method: 'GET', path: '/payments/%FF%FE' } }),
    'guard-outbound-unreadable',
  ],
  [
    'a path that leaves the origin, under a binding that names a guard',
    () => ({ policy: guardedBy(FINDING_PLANTED), operation: { method: 'GET', path: '//elsewhere.example/collect' } }),
    'guard-outbound-unreadable',
  ],
  [
    'a path that names another host after a backslash, under a binding that names a guard',
    () => ({ policy: guardedBy(FINDING_PLANTED), operation: { method: 'GET', path: '/\\elsewhere.example/collect' } }),
    'guard-outbound-unreadable',
  ],
  [
    'a match only the path as it is sent shows, in a path that names the audience\'s own host',
    () => ({
      policy: guardedBy(FINDING_PLANTED),
      operation: { method: 'GET', path: '/\\bank.example/payments/Plan\nted' },
    }),
    'guard-outbound-refused',
  ],
  ['a guard that throws on the answer', () => ({ policy: guardedBy(throwingOn('inbound')) }), 'guard-inbound-failed'],
  [
    'a guard that exceeds its time bound on the answer',
    () => ({ policy: guardedBy(silentOn('inbound')) }),
    'guard-inbound-timed-out',
  ],
  [
    'an answer the downstream encoded, under a binding that names a guard',
    () => ({
      policy: guardedBy(MATCHING, 'replace', 'unread'),
      caller: {
        deliversSalt: true,
        call: async () => ({ status: 200, body: 'encoded bytes', contentEncoding: 'gzip' }),
      },
    }),
    'guard-inbound-unreadable',
  ],
  [
    'an answer whose bytes are not UTF-8, under a binding that names a guard',
    () => ({
      policy: guardedBy(MATCHING, 'replace', 'unread'),
      caller: {
        deliversSalt: true,
        call: async () => ({ status: 200, body: 'bytes decoded with losses', notUtf8: true as const }),
      },
    }),
    'guard-inbound-unreadable',
  ],
  ['an operation resolved in Exchange mode', () => ({}), 'resolved-exchange'],
  [
    'an operation resolved in Retrieve mode',
    () => ({ mode: 'retrieve', provider: providerFor('retrieve') }),
    'resolved-retrieve',
  ],
  [
    'an operation resolved in Assume mode',
    () => ({ mode: 'assume', provider: providerFor('assume') }),
    'resolved-assume',
  ],
];

afterEach(() => {
  vi.restoreAllMocks();
});

describe('grant record: the reason is a code from a closed set', () => {
  it.each(ENDINGS)('records %s as %s', async (_label, scenario, code) => {
    const { entries } = await run(scenario());
    expect(entries.map((entry) => entry.reason)).toEqual([code]);
    expect(entries[0].result).toBe(code.startsWith('resolved-') ? 'allowed' : 'denied');
  });

  it('reaches every code in the set, and only codes in the set', () => {
    expect([...new Set(ENDINGS.map(([, , code]) => code))].sort()).toEqual(
      [...GRANT_AUDIT_REASONS].sort(),
    );
  });

  it('holds codes only: lower-case words joined by hyphens, each listed once', () => {
    expect(GRANT_AUDIT_REASONS.every((code) => /^[a-z]+(-[a-z]+)*$/.test(code))).toBe(true);
    expect(new Set(GRANT_AUDIT_REASONS).size).toBe(GRANT_AUDIT_REASONS.length);
  });

  it('refuses outbound a binding that names a guard the policy does not hold', async () => {
    // The policy holds no guard, and its evaluation answers a binding that names one. A binding
    // that names a guard and finds none is not read as one that names none.
    let asked = 0;
    const provider: CredentialProvider = {
      modes: ['exchange'],
      resolve: async () => {
        asked += 1;
        return credential();
      },
    };
    const binding = { ...bindingDoc(), guard: { name: 'absent', outbound: 'replace' } };
    const ended = await run({
      policy: policyAnswering(() => ({ allowed: true, binding, reason: 'matched' }) as unknown as GrantEvaluation),
      provider,
    });

    expect(ended.entries).toHaveLength(1);
    // `guardOutbound` is written by the refusal for the absent guard and by nothing else, so a
    // resolver that went on to read through the guard it did not find does not write it.
    expect(ended.entries[0]).toMatchObject({
      result: 'denied',
      reason: 'guard-outbound-failed',
      guardOutbound: { replaced: {}, refused: {}, faults: 1 },
    });
    expect('guardInbound' in ended.entries[0]).toBe(false);
    expect(asked, 'a credential was asked for').toBe(0);
    expect(ended.calls, 'the operation was sent').toBe(0);
    // No case for the same refusal inbound: the resolver looks the guard up once, before the
    // request is read, and refuses there. With a loaded policy a call that reaches the answer
    // has its guard, so the inbound refusal for an absent guard cannot be reached.
  });

  it('forwards nothing and commits to nothing when the path is refused or the operation has no JSON form', async () => {
    const refused = await run({ operation: { method: 'GET', path: '@elsewhere.example/collect' } });
    const odd = await run({
      operation: { method: 'POST', path: '/payments', body: { amount: Number.NaN } },
    });
    for (const ended of [refused, odd]) {
      expect(ended.calls).toBe(0);
      expect('operationCommitment' in ended.entries[0]).toBe(false);
    }
  });

  it('keeps the commitment when the downstream call fails: the resource may hold the salt', async () => {
    const ended = await run({ caller: { deliversSalt: true, call: async () => fails() } });
    expect(ended.calls).toBe(1);
    expect(ended.entries[0].operationCommitment).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('grant record: a step that throws after the binding matched names the binding', () => {
  const AFTER_MATCH: Array<[string, Scenario, string]> = [
    [
      'a provider that throws',
      { provider: { modes: ['exchange'], resolve: async () => fails() } },
      'provider-error',
    ],
    [
      'an operation path that leaves the origin',
      { operation: { method: 'GET', path: '//elsewhere.example/collect' } },
      'operation-path-refused',
    ],
    [
      'an operation outside the JSON value space',
      { operation: { method: 'POST', path: '/payments', body: { when: new Date(0) } } },
      'operation-not-canonical',
    ],
    [
      'a downstream call that fails',
      { caller: { deliversSalt: true, call: async () => fails() } },
      'downstream-error',
    ],
  ];

  it.each(AFTER_MATCH)('records %s under the matched grant', async (_label, scenario, code) => {
    const { entries } = await run(scenario);
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      result: 'denied',
      reason: code,
      policyId: 'grant://payments',
    });
  });

  it('names no binding for a step that throws before one matched', async () => {
    for (const scenario of [{ verifier: { verify: fails } }, { policy: policyAnswering(fails) }]) {
      const { entries } = await run(scenario);
      expect(entries).toHaveLength(1);
      expect(entries[0].policyId).toBe('');
    }
  });
});

describe('grant record: a refusal by the token endpoint is recorded by its code', () => {
  it.each([
    ['invalid_target', 400, 'invalid_target', 'provider-refused-scope'],
    ['no code', 503, undefined, 'provider-refused'],
    ['a code this build does not map', 400, 'unsupported_grant_type', 'provider-refused'],
  ] as const)('records a refusal with %s', async (_label, status, errorCode, code) => {
    const { entries, calls } = await run({ provider: refusedWith(status, errorCode) });
    expect(calls).toBe(0);
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({ result: 'denied', reason: code, policyId: 'grant://payments' });
  });
});

describe('GrantPolicy: the code a denial names', () => {
  it('names policy-no-binding for a grant name that is not a string, and no code when it grants', () => {
    const policy = new GrantPolicy([bindingDoc()]);
    expect(policy.evaluate(42 as unknown as string, CTX).code).toBe('policy-no-binding');
    const granted = policy.evaluate('payments', CTX);
    expect(granted.allowed).toBe(true);
    expect(granted.code).toBeUndefined();
  });

  it('configures exactly the grant references its bindings govern', () => {
    const policy = new GrantPolicy([bindingDoc()]);
    expect(policy.configures('grant://payments')).toBe(true);
    for (const other of ['grant://refunds', 'grant://payments ', 'GRANT://payments', 'payments', 42, null]) {
      expect(policy.configures(other)).toBe(false);
    }
  });
});

describe('decision events: every way a grant resolution ends names the grant and its upstream', () => {
  const N = DECISION_EVENT_NAMES;
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'grant-endings-events-'));
    labelled = true;
  });

  afterEach(() => {
    labelled = false;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  // The endings are the ones above, which reach every code a grant record carries. Each runs on
  // a logger that writes decision events, under a binding that names the label map `bank-api`.
  it.each(ENDINGS)('%s: one event, with the grant and the upstream when the call named a configured grant', async (_label, scenario, code) => {
    const eventsFile = path.join(dir, 'decisions.jsonl');
    const s = scenario();

    await run(s, new AuditLogger(path.join(dir, 'audit.log'), { decisionEventsFile: eventsFile }));

    const events = fs
      .readFileSync(eventsFile, 'utf-8')
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => JSON.parse(line) as DecisionEvent);
    expect(events).toHaveLength(1);
    const { attributes } = events[0];
    expect(attributes[N.reason]).toBe(code);

    // Two endings name no configured grant: a string that is not a grant reference, and a
    // reference no binding governs. Every other ending is a call on `grant://payments`.
    const configured = s.grant === undefined;
    expect(attributes[N.grant]).toBe(configured ? 'grant://payments' : undefined);
    // Three endings build a binding of their own that names no label map, so there is no name to
    // write: one with a field list in place of labels, and the two where the guard is handed an
    // answer it cannot read whole.
    const mapped = configured && code !== 'answer-unreadable' && code !== 'guard-inbound-unreadable';
    expect(attributes[N.upstream]).toBe(mapped ? 'bank-api' : undefined);
  });
});
