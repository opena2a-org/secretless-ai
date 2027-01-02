/**
 * The one table the broker's decision events are written from.
 *
 * The broker can write each decision it makes on an agent's call a second time, as the event an
 * OpenTelemetry proposal for generative-AI tool calls names `gen_ai.tool.call.decision` (see
 * ./decision-events). That proposal is not a released convention and may change. Every name an
 * event carries is a row here, with where the name comes from and the date it was taken, so a
 * change upstream is one edit in this file.
 *
 * What was taken from the proposal is the event's name, and nothing else: its attribute names
 * and values were not read when this table was written. Until they are, the attributes are
 * written under this tool's own names (`secretless.broker.*`), and their rows say so.
 *
 * Every reason code of the broker's record (AUDIT_REASONS) has a row. A row's `upstream` is the
 * event the code is written as, or null for a code that is not a decision on an agent's call. A
 * code with no row fails `reasonsWithoutRow`, which a test holds empty.
 */

import { AUDIT_REASONS, type AuditReason } from './types';

/** What a row of the table names. */
export type ConventionRowKind =
  /** The event's name. */
  | 'event'
  /** An attribute's name. `ours` is what of the broker's record it carries. */
  | 'attribute'
  /** A value of the decision attribute. `ours` is the record's `result`. */
  | 'decision'
  /** A reason code. `upstream` is the event it is written as, or null when it is not one. */
  | 'reason';

/** The decisions the broker makes on a call, by the check that made them. */
export type DecisionKind =
  /** A grant, on `POST /grant` or on the proxy route: refused by the check named, or run. */
  | 'grant'
  /** A proxied call refused before it reached the grant checks. */
  | 'proxy'
  /** A `/resolve` call decided by a policy rule's scope check. */
  | 'scope'
  /** A `/resolve` call refused by a policy rule's rate limit. */
  | 'rate-limit'
  /** A `/resolve` call decided by any other check of the policy, or by the store behind it. */
  | 'resolve'
  /** A call with no broker token. */
  | 'auth'
  /** A call refused because the duplicate-member scanner did not load. */
  | 'scanner'
  /** A grant or a denial an embedder reported through `CredentialEventEmitter`. */
  | 'credential-event';

/** One row: an upstream name, what of ours it stands for, where the name comes from, and when. */
export interface ConventionRow {
  readonly kind: ConventionRowKind;
  /** The name as written in an event. Null only on a reason code that is written as no event. */
  readonly upstream: string | null;
  /** A reason code, a member of the broker's record, or a value of its `result`. */
  readonly ours: string;
  /** On a reason code that is a decision on a call: the check that made it. */
  readonly decision?: DecisionKind;
  /** Where the upstream name comes from. */
  readonly source: string;
  /** The day the name was taken from that source, as YYYY-MM-DD. */
  readonly date: string;
}

/** The upstream proposal, as it was named to this repository. It was not read at its source. */
const PROPOSAL =
  'OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source';
const PROPOSAL_DATE = '2026-11-25';

/** A name this tool chose because the proposal's own name for it was not read. */
const OWN = 'secretless-ai; a name of its own, because the proposal\'s name for it was not read';
const OWN_DATE = '2026-12-26';

/** The event's name. */
const EVENT = 'gen_ai.tool.call.decision';

const reason = (ours: AuditReason, decision: DecisionKind): ConventionRow => ({
  kind: 'reason', upstream: EVENT, ours, decision, source: PROPOSAL, date: PROPOSAL_DATE,
});

/** A reason code that is not a decision on an agent's call: no event is written for it. */
const noEvent = (ours: AuditReason): ConventionRow => ({
  kind: 'reason', upstream: null, ours, source: PROPOSAL, date: PROPOSAL_DATE,
});

export const DECISION_EVENT_TABLE: readonly ConventionRow[] = Object.freeze([
  { kind: 'event', upstream: EVENT, ours: 'decision', source: PROPOSAL, date: PROPOSAL_DATE },

  { kind: 'attribute', upstream: 'secretless.broker.decision', ours: 'result', source: OWN, date: OWN_DATE },
  { kind: 'attribute', upstream: 'secretless.broker.reason', ours: 'reason', source: OWN, date: OWN_DATE },
  { kind: 'attribute', upstream: 'secretless.broker.grant', ours: 'grant', source: OWN, date: OWN_DATE },
  { kind: 'attribute', upstream: 'secretless.broker.upstream', ours: 'upstream', source: OWN, date: OWN_DATE },

  { kind: 'decision', upstream: 'allow', ours: 'allowed', source: OWN, date: OWN_DATE },
  { kind: 'decision', upstream: 'deny', ours: 'denied', source: OWN, date: OWN_DATE },

  // A grant, on POST /grant or on the proxy route.
  reason('atx-unsupported-version', 'grant'),
  reason('atx-expired', 'grant'),
  reason('atx-revoked', 'grant'),
  reason('atx-untrusted-issuer', 'grant'),
  reason('atx-signature-invalid', 'grant'),
  reason('atx-malformed', 'grant'),
  reason('atx-rejected', 'grant'),
  reason('atx-verifier-error', 'grant'),
  reason('aim-agent-unverified', 'grant'),
  reason('aim-agent-unknown', 'grant'),
  reason('aim-lookup-unavailable', 'grant'),
  reason('aim-lookup-error', 'grant'),
  reason('grant-reference-invalid', 'grant'),
  reason('policy-no-binding', 'grant'),
  reason('policy-capabilities-unsigned', 'grant'),
  reason('policy-no-capability-list', 'grant'),
  reason('policy-trust-class-missing', 'grant'),
  reason('policy-trust-level-not-number', 'grant'),
  reason('policy-trust-level-below-minimum', 'grant'),
  reason('policy-oasb-level-absent', 'grant'),
  reason('policy-oasb-level-unrankable', 'grant'),
  reason('policy-oasb-level-below-floor', 'grant'),
  reason('policy-denied', 'grant'),
  reason('policy-error', 'grant'),
  reason('provider-not-registered', 'grant'),
  reason('provider-mode-unsupported', 'grant'),
  reason('provider-error', 'grant'),
  reason('provider-refused-client', 'grant'),
  reason('provider-refused-grant', 'grant'),
  reason('provider-refused-scope', 'grant'),
  reason('provider-refused', 'grant'),
  reason('provider-returned-no-credential', 'grant'),
  reason('operation-path-refused', 'grant'),
  reason('operation-not-canonical', 'grant'),
  reason('downstream-error', 'grant'),
  reason('answer-unreadable', 'grant'),
  reason('guard-outbound-refused', 'grant'),
  reason('guard-outbound-failed', 'grant'),
  reason('guard-outbound-timed-out', 'grant'),
  reason('guard-outbound-unreadable', 'grant'),
  reason('guard-inbound-failed', 'grant'),
  reason('guard-inbound-timed-out', 'grant'),
  reason('guard-inbound-unreadable', 'grant'),
  reason('resolved-retrieve', 'grant'),
  reason('resolved-assume', 'grant'),
  reason('resolved-exchange', 'grant'),

  // AIM answered a lookup with a 4xx, or did not answer the probe at start. The call the lookup
  // was made for has a record of its own, and that record is the decision.
  noEvent('aim-unauthorized'),
  noEvent('aim-forbidden'),
  noEvent('aim-not-found'),
  noEvent('aim-rate-limited'),
  noEvent('aim-client-error'),
  noEvent('aim-unreachable'),
  // The broker started or is stopping: no call was decided.
  noEvent('broker-started'),
  noEvent('broker-stopping'),

  reason('auth-refused-socket', 'auth'),
  reason('auth-refused-http', 'auth'),
  reason('scanner-unavailable-resolve', 'scanner'),
  reason('scanner-unavailable-grant', 'scanner'),
  reason('proxy-agent-credential-unreadable', 'proxy'),

  // A /resolve call, by the check of the policy that decided.
  reason('rule-allow', 'resolve'),
  reason('rule-deny', 'resolve'),
  reason('rule-default-deny', 'resolve'),
  reason('rule-outside-time-window', 'resolve'),
  reason('rule-agent-unverified', 'resolve'),
  reason('rule-trust-score-no-identity', 'resolve'),
  reason('rule-trust-score-below-minimum', 'resolve'),
  reason('rule-capability-no-identity', 'resolve'),
  reason('rule-capability-missing', 'resolve'),
  reason('rule-rate-limit-exceeded', 'rate-limit'),
  reason('rule-scope-lookup-failed', 'scope'),
  reason('rule-scope-lookup-timed-out', 'scope'),
  reason('rule-scope-no-baseline', 'scope'),
  reason('rule-scope-expanded', 'scope'),
  reason('credential-not-found', 'resolve'),
  reason('backend-error', 'resolve'),

  // What an embedder reports through CredentialEventEmitter. A grant and a denial are decisions
  // on a call. The rest of a credential's life is not: nothing was asked for and decided.
  noEvent('credential-requested'),
  reason('credential-granted', 'credential-event'),
  reason('credential-denied', 'credential-event'),
  noEvent('credential-expired-after-use'),
  noEvent('credential-expired-unused'),
  noEvent('credential-revoked'),
  noEvent('credential-rotated'),
  noEvent('credential-leak-detected'),
]);

/** The table's row for a reason code, or undefined when the table has none. */
export function reasonRow(code: string): ConventionRow | undefined {
  return REASON_ROWS.get(code);
}

const REASON_ROWS: ReadonlyMap<string, ConventionRow> = new Map(
  DECISION_EVENT_TABLE.filter((row) => row.kind === 'reason').map((row) => [row.ours, row]),
);

/**
 * The codes of `codes` the table has no row for, in their order. Empty for AUDIT_REASONS: a code
 * added to the broker's record without a row here is returned, and the test of this function
 * fails until the row says whether the code is a decision on a call.
 */
export function reasonsWithoutRow(codes: readonly string[] = AUDIT_REASONS): string[] {
  return codes.filter((code) => !REASON_ROWS.has(code));
}

function nameOf(kind: ConventionRowKind, ours: string): string {
  const row = DECISION_EVENT_TABLE.find((r) => r.kind === kind && r.ours === ours);
  if (!row || row.upstream === null) throw new Error(`the decision event table has no ${kind} row for ${ours}`);
  return row.upstream;
}

/** The names an event is written with, each read from its row of the table. */
export const DECISION_EVENT_NAMES = Object.freeze({
  event: nameOf('event', 'decision'),
  decision: nameOf('attribute', 'result'),
  reason: nameOf('attribute', 'reason'),
  grant: nameOf('attribute', 'grant'),
  upstream: nameOf('attribute', 'upstream'),
  allow: nameOf('decision', 'allowed'),
  deny: nameOf('decision', 'denied'),
});
