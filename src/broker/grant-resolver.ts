/**
 * Grant resolver — the AAP §6 resolution flow, the enforcement point of the
 * decision/enforcement split (§3). Given a presented ATX, a grant reference, and a
 * logical operation, it:
 *
 *   1. verifies the ATX locally (signature/suite/expiry/CRL — §6 step 2),
 *   2. when AIM is configured, cross-checks the agent's identity there and denies unless AIM
 *      answers that it knows and has verified the agent,
 *   3. evaluates local grant policy against the verified context (default-deny — §3.4),
 *   4. resolves a scoped credential via the selected CPI provider (§5), and holds the life it
 *      reports to the binding's TTL,
 *   5. runs the operation in an ephemeral worker and returns ONLY the result (§6.5),
 *   6. under a binding that lists fields, replaces every value of the answer no path names, and
 *      under a binding that names labels, every value whose label it does not name or that has
 *      no label,
 *   7. under a binding that names a guard, hands the agent's request to the guard before step
 *      4 and the answer to it after step 6 (see ./proxy-guard),
 *   8. audits every step to the signed, hash-chained audit log (§6.7; see audit.ts).
 *
 * Every failure yields the SAME opaque typed denial (§6.6): the agent learns nothing
 * about policy internals or backend topology. The audit record names the check that
 * decided with a code from a closed set (GRANT_AUDIT_REASONS), never with text.
 *
 * When the worker's downstream caller delivers salts, the broker commits to the operation it
 * forwards: it draws a fresh 32-byte salt, hands it to the caller with the operation, and
 * writes only SHA-256(salt || JCS(operation)) to the record. The resource keeps the salt beside
 * the operation in its own record, so whoever holds both can open the commitment.
 *
 * When the matched binding lists the fields an agent may read, the downstream's answer is read
 * here, before it is returned to either route: a value no listed path names leaves as a stand-in,
 * and an answer that cannot be read field by field is denied whole (see ./answer-fields). The
 * record carries how many values were replaced, never one of them.
 *
 * When the matched binding names labels instead, the answer is read here the same way with the
 * binding's label map (see ./answer-labels): a value is served when its label is one the binding
 * names, and a value with another label, or with none, leaves as a stand-in. The record of that
 * read is written here, by the broker: the grant, the label map's upstream, per label how many
 * values were served and withheld, and how many had no label. Never a value.
 *
 * When the matched binding names a guard, the guard reads in both directions. Outbound, the
 * operation's path, query and body are read before a credential is asked for: a match is sent
 * as a stand-in or the request is refused, as the binding says, and a match in the path is
 * always refused, because a path with a stand-in in it names another resource. The path is read
 * as written, as it is sent and as the upstream decodes it, and one that does not percent-decode
 * is refused. Each member of the query is read once more as it is sent, `name=value`.
 * Inbound, the answer is read after the field rules, and a match leaves as a stand-in. An answer
 * the downstream encoded, or whose bytes are not UTF-8, is refused. A guard that fails, takes
 * longer than its bound, or is handed something it cannot read whole is a refusal in either
 * direction. A refusal by the guard is the denial every refusal is: the agent is given no
 * reason. The record carries the direction and the fault as its reason code, and, per
 * direction, counts by class. Never a value.
 */

import * as crypto from 'crypto';
import type {
  Atx,
  AtxVerifier,
  RejectCategory,
} from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import type { GrantPolicy } from './grant-policy';
import {
  capCredentialLife,
  type CpiMode,
  type ProviderRegistry,
  type ScopedCredential,
} from './cpi/types';
import {
  resolveDownstreamUrl,
  type AgentOperation,
  type EphemeralWorker,
  type OperationResult,
} from './worker';
import type { AuditLogger } from './audit';
import type { DecisionContext } from './decision-events';
import type { AimClient } from './aim-client';
import { canonicalizeJson } from './jcs';
import { GRANT_AUDIT_REASONS, type CodedAuditEntry, type GrantAuditReason } from './types';
import { DID, unparsed } from './parsed-form';
import { TokenExchangeRefusedError } from './cpi/http-transport';
import { parseGrantRef } from '../grant';
import { filterAnswer } from './answer-fields';
import { filterByLabels, type LabelCount } from './answer-labels';
import {
  decodedPathForms, guardValues, queryMembersAsSent,
  type GuardCounts, type GuardDirection, type GuardFault,
} from './proxy-guard';

export interface GrantResolverDeps {
  verifier: AtxVerifier;
  policy: GrantPolicy;
  providers: ProviderRegistry;
  worker: EphemeralWorker;
  audit?: AuditLogger;
  aimClient?: AimClient | null;
}

export interface GrantResolveInput {
  agentId: string;
  atx: Atx;
  /** grant://name */
  grant: string;
  operation: AgentOperation;
}

/** The code the record of a refusal by a binding's guard holds: the direction and the fault. */
export type GuardRefusal = Extract<GrantAuditReason, `guard-${string}`>;

/** Opaque denial. One code for every failure mode (AAP §6.6). No detail crosses to the agent. */
export interface TypedDenial {
  code: 'denied';
}

export type GrantResolveOutcome =
  | { ok: true; result: OperationResult }
  | { ok: false; denial: TypedDenial };

const DENIED: GrantResolveOutcome = { ok: false, denial: { code: 'denied' } };

/** Bytes of salt drawn for each committed operation (256 bits). */
const SALT_BYTES = 32;

/** A CGT `jti`: 16 random bytes, lowercase hex (AAP §8.1). */
const JTI = /^[0-9a-f]{32}$/;

const KNOWN_REASONS: ReadonlySet<string> = new Set(GRANT_AUDIT_REASONS);

/** The code a rejected ATX is recorded under, by the verifier's reject category. */
const ATX_REJECTED: ReadonlyMap<string, GrantAuditReason> = new Map(
  Object.entries({
    UNSUPPORTED_VERSION: 'atx-unsupported-version',
    EXPIRED: 'atx-expired',
    REVOKED: 'atx-revoked',
    UNTRUSTED_ISSUER: 'atx-untrusted-issuer',
    SIGNATURE_INVALID: 'atx-signature-invalid',
    MALFORMED: 'atx-malformed',
  } satisfies Record<RejectCategory, GrantAuditReason>),
);

/** The code a completed resolution is recorded under, by the CPI mode that resolved it. */
const RESOLVED: Record<CpiMode, GrantAuditReason> = {
  retrieve: 'resolved-retrieve',
  assume: 'resolved-assume',
  exchange: 'resolved-exchange',
};

/**
 * The code a token endpoint's refusal is recorded under, by the `error` code of its answer
 * (RFC 6749 §5.2, RFC 8693 §2.2.2). Any other code, or none, is `provider-refused`.
 */
const REFUSED: ReadonlyMap<string, GrantAuditReason> = new Map([
  ['invalid_client', 'provider-refused-client'],
  ['invalid_grant', 'provider-refused-grant'],
  ['invalid_scope', 'provider-refused-scope'],
  ['invalid_target', 'provider-refused-scope'],
]);

/**
 * The code a failure in the provider step is recorded under: a refusal by the token endpoint
 * by its code, any other failure as `provider-error`. Only the closed code is read from the
 * refusal; no text of it is recorded.
 */
function providerFailure(err: unknown): GrantAuditReason {
  if (!(err instanceof TokenExchangeRefusedError)) return 'provider-error';
  const code = err.errorCode;
  return (code === undefined ? undefined : REFUSED.get(code)) ?? 'provider-refused';
}

/** The agent-supplied id when it parses as a DID; otherwise the marker. */
function parsedDid(value: unknown): string {
  return typeof value === 'string' && DID.test(value) ? value : unparsed(value);
}

/** The jti a provider reported, when it is in the form a CGT jti takes; otherwise the marker. */
function parsedJti(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  return typeof value === 'string' && JTI.test(value) ? value : unparsed(value);
}

/** The policy's denial code when it is one this build knows; otherwise the general one. */
function policyDenial(code: unknown): GrantAuditReason {
  return typeof code === 'string' && code.startsWith('policy-') && KNOWN_REASONS.has(code)
    ? (code as GrantAuditReason)
    : 'policy-denied';
}

/** Two counts by class as one, in the order of the classes' names. */
function sumByClass(a: Record<string, number>, b: Record<string, number>): Record<string, number> {
  const sum: Record<string, number> = {};
  for (const name of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
    sum[name] = (a[name] ?? 0) + (b[name] ?? 0);
  }
  return sum;
}

/** The members of an operation the downstream caller acts on: method, path, query and body. */
function forwardedMembers(op: AgentOperation): AgentOperation {
  return {
    method: op.method,
    path: op.path,
    ...(op.query === undefined ? {} : { query: op.query }),
    ...(op.body === undefined ? {} : { body: op.body }),
  };
}

/**
 * The commitment a grant record carries for an operation: the lowercase hex SHA-256 of `salt`
 * followed by the operation's RFC 8785 (JCS) bytes. `canonical` is that JCS text.
 */
function operationCommitment(salt: Uint8Array, canonical: string): string {
  return crypto.createHash('sha256').update(salt).update(canonical, 'utf-8').digest('hex');
}

export class GrantResolver {
  constructor(private readonly deps: GrantResolverDeps) {}

  /**
   * What a decision event may say of a call that named `grant`, besides the decision and its
   * reason: the grant, when the policy configures it, and the name of the label map its binding
   * names, the operator's name for the upstream. Undefined for a reference that names no
   * configured grant, so text an agent chose is never written.
   *
   * Both are read from the grant reference alone, with no credential and before any check. Every
   * record of a call that named a grant takes its context from here: the ones `resolve` writes,
   * and the ones the server writes for a proxied call it refuses before `resolve` runs.
   */
  decisionContext(grant: unknown): DecisionContext | undefined {
    const policy = this.deps.policy;
    if (typeof grant !== 'string' || !policy.configures(grant)) return undefined;
    const upstream = policy.labelMapNameFor(grant);
    return upstream === undefined ? { grant } : { grant, upstream };
  }

  async resolve(input: GrantResolveInput): Promise<GrantResolveOutcome> {
    const start = Date.now();
    // Until the ATX is verified the record has only the agent-supplied id, and writes it only in
    // parsed form. Once verified, it names the agent by the verified ATX DID, so a caller cannot
    // attribute its action to, or run the AIM cross-check against, a different principal (the
    // verified ATX is the source of truth, never the top-level `input.agentId`).
    let recordedAgent = parsedDid(input.agentId);
    let recordedGrant = unparsed(input.grant);
    let cgtJti: string | undefined;
    let committed: string | undefined;
    // How many values of the answer were replaced, once an answer was read under a field list.
    let replacedValues: number | undefined;
    // What reading the answer under labels came to, once an answer was read that way: counts.
    let labelRead:
      | { upstream: string; labelCounts: Record<string, LabelCount>; unlabelled: number }
      | undefined;
    // The grant of the binding the policy matched, once it has matched: a step after the match
    // that throws is recorded against the binding it ran under.
    let matchedGrant = '';
    // What a decision event says of the call besides the record: the grant it named and that
    // grant's upstream, read from the grant reference alone. One source for every record below,
    // so a refusal made before the policy is evaluated carries them like one made after. Only a
    // logger that writes decision events calls it, and nothing of it goes into the record.
    const decision = (): DecisionContext | undefined => this.decisionContext(input.grant);
    // What the binding's guard did in each direction, once it has read that direction: counts.
    const guarded: Partial<Record<GuardDirection, GuardCounts>> = {};
    const audit = (result: 'allowed' | 'denied', reason: GrantAuditReason, policyId = '') => {
      const entry: CodedAuditEntry = {
        timestamp: new Date().toISOString(),
        eventType: 'grant',
        agentId: recordedAgent,
        credentialName: recordedGrant,
        policyId,
        result,
        reason,
        latencyMs: Date.now() - start,
      };
      if (cgtJti !== undefined) entry.cgtJti = cgtJti;
      if (committed !== undefined) entry.operationCommitment = committed;
      if (replacedValues !== undefined) entry.replacedValues = replacedValues;
      if (labelRead !== undefined) {
        entry.upstream = labelRead.upstream;
        entry.labelCounts = labelRead.labelCounts;
        entry.unlabelled = labelRead.unlabelled;
      }
      if (guarded.outbound !== undefined) entry.guardOutbound = guarded.outbound;
      if (guarded.inbound !== undefined) entry.guardInbound = guarded.inbound;
      this.deps.audit?.log(entry, decision);
    };

    // The step in progress, recorded if it throws. Exception text can come from a provider or the
    // downstream and carry what the operation named, so a failure is recorded as a code.
    let failure: GrantAuditReason = 'policy-error';
    try {
      // The grant reference is recorded only when it names a configured grant: there is no
      // grant-name grammar to parse it against, so the configured names are the parsed form.
      if (this.deps.policy.configures(input.grant)) recordedGrant = input.grant;

      // 1. Verify the ATX locally.
      failure = 'atx-verifier-error';
      const verification = this.deps.verifier.verify(input.atx);
      if (!verification.valid || !verification.context) {
        audit('denied', ATX_REJECTED.get(String(verification.rejectCategory)) ?? 'atx-rejected');
        return DENIED;
      }
      const ctx = verification.context;
      // The verified ATX identity supersedes the agent-supplied id for every downstream
      // decision and audit record.
      const did: unknown = ctx.agentDid;
      recordedAgent = typeof did === 'string' && did !== '' ? did : unparsed(did);

      // 2. AIM identity cross-check, against the VERIFIED identity, when the operator configured
      // AIM. A configured check decides: the grant goes on only when AIM answers that it knows
      // the agent and has verified it. An agent AIM does not know, or no usable answer from AIM,
      // is denied like any other step that cannot decide. With no AIM configured, it is skipped.
      if (this.deps.aimClient) {
        failure = 'aim-lookup-error';
        const lookup = await this.deps.aimClient.lookupAgent(ctx.agentId);
        if (lookup.outcome === 'unknown') {
          audit('denied', 'aim-agent-unknown');
          return DENIED;
        }
        if (lookup.outcome !== 'found') {
          audit('denied', 'aim-lookup-unavailable');
          return DENIED;
        }
        if (lookup.identity.verified !== true) {
          audit('denied', 'aim-agent-unverified');
          return DENIED;
        }
      }

      // 3. Parse the grant reference (rejects any backend-leaking shape) and evaluate policy.
      let grantName: string;
      try {
        grantName = parseGrantRef(input.grant).name;
      } catch {
        audit('denied', 'grant-reference-invalid');
        return DENIED;
      }
      failure = 'policy-error';
      const evaluation = this.deps.policy.evaluate(grantName, ctx);
      if (!evaluation.allowed || !evaluation.binding) {
        audit('denied', policyDenial(evaluation.code), evaluation.binding?.grant ?? '');
        return DENIED;
      }
      const binding = evaluation.binding;
      matchedGrant = binding.grant;

      // The binding's guard, if it names one. A binding that names a guard and finds none is
      // not read as one that names none: the request is refused.
      const guard = binding.guard === undefined ? undefined : this.deps.policy.guardFor(binding.grant);
      const refusedByGuard = (direction: GuardDirection, fault: GuardFault): GrantResolveOutcome => {
        guarded[direction] = { replaced: {}, refused: {}, faults: 1 };
        const reason: GuardRefusal = `guard-${direction}-${fault}`;
        audit('denied', reason, binding.grant);
        return DENIED;
      };
      let operation = input.operation;
      if (binding.guard !== undefined) {
        // Outbound: the path, the query and the body, before a credential is asked for. The
        // method is the one other member the downstream caller sends, and it is one of a fixed
        // list (`PROXY_METHODS`, ./proxy) on both routes: `/grant` refuses another where it
        // reads the request, and the proxy route where it reads the request line.
        failure = 'guard-outbound-failed';
        if (guard === undefined) return refusedByGuard('outbound', 'failed');
        const op = input.operation;
        const read = await guardValues(guard, 'outbound', [op.path, op.query, op.body]);
        if (!read.ok) return refusedByGuard('outbound', read.fault);
        const matched = Object.keys(read.matches).length > 0;
        const refusedForMatch = (matches: Record<string, number>): GrantResolveOutcome => {
          guarded.outbound = { replaced: {}, refused: matches, faults: 0 };
          audit('denied', 'guard-outbound-refused', binding.grant);
          return DENIED;
        };
        // A path with a stand-in in it names another resource, so a match there is refused
        // under either choice.
        if (matched && (binding.guard.outbound === 'refuse' || read.changed[0])) {
          return refusedForMatch(read.matches);
        }
        // The path as the upstream reads it. The worker resolves it as a URL against this
        // binding's audience, which removes a tab or a line break inside it and a host that is
        // the audience's own, and it travels percent-encoded. So a value written with a line
        // break in it, or with `%3D` for `=`, is a value to the upstream and other characters
        // to a rule: the guard reads the path as the worker sends it, made by the worker's own
        // function with the same audience, and each decoded form too. A path the worker
        // refuses, or one that does not decode, cannot be read as the upstream would read it:
        // it is refused here, before a credential is asked for. A match in a form is a match
        // in the path. Each form is read alone, and only when the path as written matched
        // nothing, so one value is not counted once for each form that shows it.
        const forms = decodedPathForms(op.path, binding.resolve.audience);
        if (forms === undefined) return refusedByGuard('outbound', 'unreadable');
        for (const form of forms) {
          const decoded = await guardValues(guard, 'outbound', [form]);
          if (!decoded.ok) return refusedByGuard('outbound', decoded.fault);
          if (Object.keys(decoded.matches).length > 0) {
            return refusedForMatch(sumByClass(read.matches, decoded.matches));
          }
        }
        // The query as the upstream reads it. A member is sent as `name=value`, and its name
        // and its value were read above as two texts, so a rule that describes the two together
        // matched neither: each member is read once more as one text. Only a member the reading
        // above left as it was is read again, so one value is not counted twice. A match here
        // follows the binding: refused, or the member's value replaced whole by the stand-in.
        let query = read.changed[1] ? read.values[1] : op.query;
        let replaced = read.matches;
        const asSent = queryMembersAsSent(op.query);
        const kept = read.changed[1] ? queryMembersAsSent(query) : asSent;
        if (asSent === undefined || kept === undefined) return refusedByGuard('outbound', 'unreadable');
        const keptTexts = new Set(kept.map(([name, value]) => `${name}=${value}`));
        const members = asSent.filter(([name, value]) => keptTexts.has(`${name}=${value}`));
        let queryChanged = read.changed[1];
        if (members.length > 0) {
          const together = await guardValues(
            guard, 'outbound', members.map(([name, value]) => `${name}=${value}`), true,
          );
          if (!together.ok) return refusedByGuard('outbound', together.fault);
          if (Object.keys(together.matches).length > 0) {
            if (binding.guard.outbound === 'refuse') return refusedForMatch(together.matches);
            const standIns = new Map<string, unknown>();
            members.forEach(([name], i) => {
              if (together.changed[i]) standIns.set(name, together.values[i]);
            });
            // Object.fromEntries defines each name as an own property, `__proto__` included.
            query = Object.fromEntries(
              Object.entries(query as Record<string, unknown>)
                .map(([name, value]) => [name, standIns.has(name) ? standIns.get(name) : value]),
            );
            replaced = sumByClass(read.matches, together.matches);
            queryChanged = true;
          }
        }
        guarded.outbound = { replaced, refused: {}, faults: 0 };
        if (queryChanged || read.changed[2]) {
          operation = {
            ...op,
            ...(queryChanged ? { query: query as Record<string, string> } : {}),
            ...(read.changed[2] ? { body: read.values[2] } : {}),
          };
        }
      }

      // 4. Select the CPI provider and resolve a scoped credential (confined to the broker).
      failure = 'provider-error';
      const provider = this.deps.providers.get(binding.resolve.providerId);
      if (!provider) {
        audit('denied', 'provider-not-registered', binding.grant);
        return DENIED;
      }
      if (!provider.modes.includes(binding.resolve.mode)) {
        audit('denied', 'provider-mode-unsupported', binding.grant);
        return DENIED;
      }
      // The trust class comes from the MATCHED policy clause: the broker assertion's
      // trust_class claim carries the abstract ATX capability (AAP-SPEC §4.2), not the
      // downstream scope the binding resolves to.
      const cred = await provider.resolve(ctx, {
        ...binding.resolve,
        trustClass: binding.match.trustClass,
      });
      if (!cred || typeof cred !== 'object') {
        audit('denied', 'provider-returned-no-credential', binding.grant);
        return DENIED;
      }
      // The binding's TTL is the operator's ceiling on the credential's life, and it holds for
      // whichever provider the registry returned, not only for one that caps its own report. The
      // worker is handed a copy this call owns, with the life held to the TTL policy loaded, so a
      // provider that reports a longer life, NaN or a string cannot hand the downstream caller a
      // life the binding does not allow. Each named member is read from the provider's object
      // once, and by name, so a credential that keeps them on its prototype still carries them;
      // the rest keeps any member a provider adds for the caller it is paired with.
      const { token, tokenType, expiresInSeconds: stated, ...added } = cred;
      const confined: ScopedCredential = {
        ...added,
        token,
        tokenType,
        expiresInSeconds: capCredentialLife(stated, binding.resolve.ttlSeconds),
      };
      // The CGT jti, read from the copy above, so the record links to the token service's record.
      cgtJti = parsedJti(added.cgtJti);

      // 5. Run the operation in an ephemeral worker. Only the result crosses back.
      //
      // The worker pins the path to the binding's origin before any caller runs. The same check
      // runs here first, so a refused path is recorded as refused, with no commitment: nothing
      // was forwarded.
      failure = 'operation-path-refused';
      resolveDownstreamUrl(binding.resolve.audience, operation.path);

      // No commitment without a holder of its salt: a salt is drawn only for a caller that
      // delivers it to the resource. The commitment is over the operation's JCS bytes, and the
      // caller is handed the operation rebuilt from those bytes, so what it forwards is exactly
      // what the record commits to. The salt itself is never written, and is wiped once the
      // call returns.
      let salt: Buffer | undefined;
      if (this.deps.worker.deliversSalt) {
        failure = 'operation-not-canonical';
        const canonical = canonicalizeJson(forwardedMembers(operation));
        salt = crypto.randomBytes(SALT_BYTES);
        committed = operationCommitment(salt, canonical);
        operation = JSON.parse(canonical) as AgentOperation;
      }

      failure = 'downstream-error';
      let result: OperationResult;
      try {
        result = await this.deps.worker.run(
          binding.resolve,
          confined,
          operation,
          salt === undefined ? undefined : Buffer.from(salt),
        );
      } finally {
        salt?.fill(0);
      }
      // What the downstream said of its answer's encoding is read here and travels no further.
      // Neither does what the caller said of its bytes: an answer that is not UTF-8 was decoded
      // with replacement characters, so its body is not what the downstream sent.
      const contentEncoding: unknown = result?.contentEncoding;
      const notUtf8: unknown = result?.notUtf8;
      if (contentEncoding !== undefined || notUtf8 !== undefined) {
        const { contentEncoding: _stated, notUtf8: _bytes, ...answer } = result;
        result = answer;
      }

      // 6. Under a binding that lists fields, only the listed values cross back.
      //
      // The result is rebuilt from the status and the filtered body, so a member a caller added
      // to its result does not travel beside them. An answer the filter refuses throws, and is
      // recorded below as `answer-unreadable`: the operation ran, and none of its answer is
      // returned.
      if (binding.fields !== undefined) {
        failure = 'answer-unreadable';
        if (!Number.isInteger(result.status)) throw new Error('the answer carries no status');
        const filtered = filterAnswer(result.body, binding.fields);
        result = { status: result.status, body: filtered.body };
        replacedValues = filtered.replaced;
      } else if (binding.labels !== undefined) {
        // The same, by label. A binding that names labels and finds no map is not read as one
        // that names none: the answer is refused.
        failure = 'answer-unreadable';
        if (!Number.isInteger(result.status)) throw new Error('the answer carries no status');
        const map = this.deps.policy.labelMapFor(binding.grant);
        if (map === undefined || binding.labelMap === undefined) {
          throw new Error('the binding names labels and the policy holds no label map for it');
        }
        const read = filterByLabels(result.body, map, binding.labels, {
          token: binding.standIn === 'token',
        });
        result = { status: result.status, body: read.body };
        labelRead = {
          upstream: binding.labelMap,
          labelCounts: read.labelCounts,
          unlabelled: read.unlabelled,
        };
      }

      // 7. Inbound: the answer, after the field rules, through the binding's guard. An answer
      // the downstream said it encoded was not decoded, and one whose bytes are not UTF-8 was
      // decoded with losses, so the guard cannot read what the downstream sent: refused.
      if (binding.guard !== undefined) {
        failure = 'guard-inbound-failed';
        // The guard was looked up once, before the request was read, and a binding that found
        // none was refused there: this line is not reached with a loaded policy.
        if (guard === undefined) return refusedByGuard('inbound', 'failed');
        if (contentEncoding !== undefined || notUtf8 !== undefined || !Number.isInteger(result.status)) {
          return refusedByGuard('inbound', 'unreadable');
        }
        const read = await guardValues(guard, 'inbound', [result.body]);
        if (!read.ok) return refusedByGuard('inbound', read.fault);
        guarded.inbound = { replaced: read.matches, refused: {}, faults: 0 };
        result = { status: result.status, body: read.values[0] };
      }

      // 8. Audit success. Note: no token, no credential, no backend secret, no salt is logged.
      audit('allowed', RESOLVED[binding.resolve.mode], binding.grant);
      return { ok: true, result };
    } catch (err) {
      // Any provider/worker/transport failure collapses to the same opaque denial, recorded as
      // the step that failed, under the binding that matched, if one had. A refusal by the token
      // endpoint is recorded by its code; the agent's answer is the same denial.
      audit('denied', failure === 'provider-error' ? providerFailure(err) : failure, matchedGrant);
      return DENIED;
    }
  }
}
