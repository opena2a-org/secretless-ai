/**
 * Decision events: each decision the broker makes on an agent's call, written a second time in
 * the form of the event an OpenTelemetry proposal names `gen_ai.tool.call.decision`.
 *
 * Off unless the operator names a file (`BrokerConfig.decisionEventsFile`). With no file named,
 * no sink is built and nothing here runs. With one, `AuditLogger` hands each record it has
 * written to the sink, which appends at most one line to that file: a JSON object with the
 * event's `name`, the record's `timestamp`, and `attributes`. Nothing is sent anywhere: this
 * module opens no socket, and sending the file's lines to a collector is not part of it.
 *
 * An event is built from the record as written and from nothing else but the upstream's name:
 *
 *   - the decision, `allow` or `deny`, from the record's `result`;
 *   - the reason code, from the record's `reason`: a code from AUDIT_REASONS, or the marker
 *     `unparsed:<length>` the logger writes for any other value;
 *   - the grant, on a `grant` record only: the matched binding's grant, or the grant reference
 *     when it names a configured grant. A reference that names none is not written, and nor is
 *     any value that is not in the form `grant://<name>`;
 *   - the upstream's name, when the matched binding names a label map: the operator's own name
 *     for that upstream in the grant file.
 *
 * So an event carries no credential, token, header, body or field of an answer, and no agent id:
 * none of them is in what it is built from. Every name it is written with comes from
 * ./decision-event-table, and that table decides which reason codes are decisions on a call.
 */

import * as fs from 'fs';
import * as path from 'path';
import type { AuditEntry } from './types';
import { DECISION_EVENT_NAMES, reasonRow } from './decision-event-table';
import { isGrantRef } from '../grant';

/** What the logger's caller knows about a decision that its record does not carry. */
export interface DecisionContext {
  /**
   * The upstream's name as the operator configured it: the label map the matched binding names.
   * The record carries it only on an answer read by label; the event carries it on a refusal too.
   */
  upstream?: string;
}

/** A decision event: the convention's event name, the record's time, and the attributes. */
export interface DecisionEvent {
  /** The record's timestamp (ISO 8601). */
  timestamp: string;
  /** The event's name, from the table. */
  name: string;
  /** The attributes, by the names the table gives them. Every value is a string. */
  attributes: Record<string, string>;
}

/** An upstream's name, by the grammar the grant file holds a label map's name to. */
const UPSTREAM_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;

/**
 * The event for a record the logger wrote, or null when the record is not a decision on an
 * agent's call: its reason code has a row in the table that names no event.
 *
 * A reason with no row at all is still written as an event, so a refusal is reported even when
 * its code is new to the table; the table's test fails until the code has a row.
 */
export function decisionEventFor(record: AuditEntry, context?: DecisionContext): DecisionEvent | null {
  const row = reasonRow(record.reason);
  if (row !== undefined && row.upstream === null) return null;

  const names = DECISION_EVENT_NAMES;
  const attributes: Record<string, string> = {
    [names.decision]: record.result === 'allowed' ? names.allow : names.deny,
    [names.reason]: record.reason,
  };

  if (record.eventType === 'grant') {
    // The matched binding's grant when a binding matched, else the reference as recorded. The
    // record holds a reference that names no configured grant as a marker, which is not a grant
    // reference, so only `grant://<name>` is written.
    const grant = record.policyId !== '' ? record.policyId : record.credentialName;
    if (typeof grant === 'string' && isGrantRef(grant)) attributes[names.grant] = grant;
  }

  const upstream = context?.upstream ?? record.upstream;
  if (typeof upstream === 'string' && UPSTREAM_NAME.test(upstream)) attributes[names.upstream] = upstream;

  return { timestamp: record.timestamp, name: row?.upstream ?? names.event, attributes };
}

/**
 * Throw unless `file` can be opened for appending, creating it (owner-only) and its directory
 * when they do not exist. A start calls this so that a file the operator named and the broker
 * cannot write stops the start, instead of a broker that reports every decision to nowhere.
 */
export function assertDecisionEventsFile(file: string): void {
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.closeSync(fs.openSync(file, 'a', 0o600));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'error';
    throw new Error(
      `Decision events file ${file} cannot be opened for writing (${code}). The broker was not ` +
      `started: a file that was named and cannot be written is not the same as none.\n` +
      `  Fix:    name a file in a directory you can write to, or unset the setting to write no ` +
      `decision events`,
    );
  }
}

/** Appends decision events to the file the operator named, one JSON object per line. */
export class DecisionEventSink {
  constructor(private readonly file: string) {}

  /**
   * Write the event for a record the logger wrote, when the record is a decision on a call.
   * Never throws: the signed record is already written and is the broker's own account of the
   * decision, so a line that cannot be appended here changes no answer.
   */
  record(record: AuditEntry, context?: DecisionContext): void {
    try {
      const event = decisionEventFor(record, context);
      if (event === null) return;
      fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 });
      fs.appendFileSync(this.file, JSON.stringify(event) + '\n', { mode: 0o600 });
    } catch {
      // See above.
    }
  }
}
