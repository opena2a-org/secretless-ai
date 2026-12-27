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
 * An event is built from the record as written and from what the grant file says of the grant
 * the call named, and from nothing else:
 *
 *   - the decision, `allow` or `deny`, from the record's `result`;
 *   - the reason code, from the record's `reason`: a code from AUDIT_REASONS, or the marker
 *     `unparsed:<length>` the logger writes for any other value;
 *   - the grant, when the call named one the grant file configures. A `grant` record holds it;
 *     a record of a refusal made before the grant checks holds none, so the caller says which
 *     grant the call named (`DecisionContext.grant`). A reference that names no configured grant
 *     is not written, and nor is any value that is not in the form `grant://<name>`;
 *   - the upstream's name, when that grant's binding names a label map: the operator's own name
 *     for that upstream in the grant file.
 *
 * The grant and the upstream's name are a property of the call, not of the check that decided
 * it: they are read from the grant reference alone, by `GrantResolver.decisionContext`, so a
 * refusal made before the policy is evaluated carries them like one made after.
 *
 * So an event carries no credential, token, header, body or field of an answer, and no agent id:
 * none of them is in what it is built from. Every name it is written with comes from
 * ./decision-event-table, and that table decides which reason codes are decisions on a call.
 *
 * An event that cannot be appended is not written later. The sink counts it and says so on
 * stderr: once when appending starts to fail, and once, with the count, when it works again or
 * the logger is closed.
 */

import * as fs from 'fs';
import * as path from 'path';
import type { AuditEntry } from './types';
import { DECISION_EVENT_NAMES, reasonRow } from './decision-event-table';
import { isGrantRef } from '../grant';

/** What the logger's caller knows about a decision that its record does not carry. */
export interface DecisionContext {
  /**
   * The grant the call named, as `grant://<name>`, when the grant file configures it. A `grant`
   * record carries it; a record of a call refused before the grant checks does not.
   */
  grant?: string;
  /**
   * The upstream's name as the operator configured it: the label map that grant's binding names.
   * The record carries it only on an answer read by label; the event carries it on a refusal too.
   */
  upstream?: string;
}

/**
 * How a caller hands the logger a decision's context: a function, called only by a logger that
 * writes decision events. A logger that writes none never calls it, so nothing it does runs.
 */
export type DecisionSource = () => DecisionContext | undefined;

/** How many decision events a sink wrote, and how many it built and could not append. */
export interface DecisionEventCounts {
  written: number;
  notWritten: number;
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

  // On a `grant` record: the matched binding's grant when a binding matched, else the reference
  // as recorded. The record holds a reference that names no configured grant as a marker, which
  // is not a grant reference. On any other record, and on a `grant` record that holds none: the
  // grant the caller says the call named. Only `grant://<name>` is written.
  const recorded = record.eventType === 'grant'
    ? [record.policyId, record.credentialName]
    : [];
  const grant = [...recorded, context?.grant].find((g) => typeof g === 'string' && g !== '' && isGrantRef(g));
  if (grant !== undefined) attributes[names.grant] = grant;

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
  private written = 0;
  private notWritten = 0;
  /** Events not written since appending last worked: the run of failures not yet reported. */
  private unreported = 0;

  constructor(private readonly file: string) {}

  /**
   * Write the event for a record the logger wrote, when the record is a decision on a call.
   * Never throws: the signed record is already written and is the broker's own account of the
   * decision, so a line that cannot be appended here changes no answer. It is counted, and said
   * on stderr (see {@link counts}).
   */
  record(record: AuditEntry, source?: DecisionSource): void {
    try {
      const event = decisionEventFor(record, contextFrom(source));
      if (event === null) return;
      fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 });
      fs.appendFileSync(this.file, JSON.stringify(event) + '\n', { mode: 0o600 });
    } catch (err) {
      this.notWritten += 1;
      this.unreported += 1;
      // The first of a run of failures is said when it happens; the rest are in the count.
      if (this.unreported === 1) {
        const code = (err as NodeJS.ErrnoException | null)?.code;
        warn(
          `secretless-ai broker: a decision event could not be appended to ${this.file} ` +
          `(${typeof code === 'string' ? code : 'error'}). The audit log holds its record. ` +
          `Decision events are not written until the file can be appended to, and none is written later.`,
        );
      }
      return;
    }
    this.written += 1;
    this.reportNotWritten('The file can be appended to again.');
  }

  /**
   * How many events this sink appended, and how many it could not. An event that could not be
   * appended is in no file: the record it was made from is in the audit log.
   */
  counts(): DecisionEventCounts {
    return { written: this.written, notWritten: this.notWritten };
  }

  /** Say how many events of a run of failures still open were not written. Writes nothing itself. */
  close(): void {
    this.reportNotWritten('The broker is stopping.');
  }

  private reportNotWritten(why: string): void {
    if (this.unreported === 0) return;
    const n = this.unreported;
    this.unreported = 0;
    warn(
      `secretless-ai broker: ${n} decision ${n === 1 ? 'event was' : 'events were'} not written to ` +
      `${this.file}. ${why} The audit log holds ${n === 1 ? 'its record' : 'their records'}.`,
    );
  }
}

/** The context a caller's source gives, or none when it gives none or throws. */
function contextFrom(source: DecisionSource | undefined): DecisionContext | undefined {
  if (source === undefined) return undefined;
  try {
    return source();
  } catch {
    // The event is still written, with what the record holds.
    return undefined;
  }
}

/** One line on stderr. A stderr that cannot be written to changes no answer either. */
function warn(line: string): void {
  try {
    process.stderr.write(line + '\n');
  } catch {
    // Nothing else to tell it to.
  }
}
