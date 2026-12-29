/**
 * Decision events: the table they are written from, the event a record becomes, and the two
 * `/resolve` decisions a policy rule makes that the grant route does not (a rate limit and a
 * scope check). The grant and proxy decisions are in decision-events.proxy.test.ts.
 *
 * Every value that stands for a credential is made when the test runs.
 */

import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';

const home = vi.hoisted(() => ({ dir: '' }));

// Scope baselines are stored under os.homedir(), resolved when the module loads, so the
// temporary home is created inside the mock factory, as in scope-check.test.ts.
vi.mock('os', async () => {
  const actual = await vi.importActual<typeof import('os')>('os');
  const realFs = await vi.importActual<typeof import('fs')>('fs');
  const realPath = await vi.importActual<typeof import('path')>('path');
  home.dir = realFs.mkdtempSync(realPath.join(actual.tmpdir(), 'decision-events-home-'));
  return { ...actual, homedir: () => home.dir };
});

import { AuditLogger } from './audit';
import { headingsRecording } from '../changelog-record.test-support';
import { BrokerServer } from './server';
import type { CredentialResolver } from './resolver';
import { AUDIT_REASONS, type AuditEntry, type AuditReason, type PolicyConstraints } from './types';
import {
  DECISION_EVENT_NAMES, DECISION_EVENT_TABLE, reasonRow, reasonsWithoutRow,
} from './decision-event-table';
import { DecisionEventSink, decisionEventFor, type DecisionEvent } from './decision-events';
import { parseProxyTarget, proxyGrantRef } from './proxy';
import { saveBaseline } from '../scope';

const N = DECISION_EVENT_NAMES;

/** Every name the table lets an event be written with. */
const TABLE_NAMES = new Set(DECISION_EVENT_TABLE.map((row) => row.upstream).filter((name) => name !== null));

function readEvents(file: string): DecisionEvent[] {
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, 'utf-8')
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => JSON.parse(line) as DecisionEvent);
}

/** An event carries a time, a name and attributes, and every name it uses is a row of the table. */
function expectNamesFromTable(event: DecisionEvent): void {
  expect(Object.keys(event)).toEqual(['timestamp', 'name', 'attributes']);
  expect(TABLE_NAMES.has(event.name)).toBe(true);
  for (const [key, value] of Object.entries(event.attributes)) {
    expect(TABLE_NAMES.has(key), `attribute ${key} is not in the table`).toBe(true);
    expect(typeof value).toBe('string');
  }
  expect(TABLE_NAMES.has(event.attributes[N.decision])).toBe(true);
}

function record(reason: string, over: Partial<AuditEntry> = {}): AuditEntry {
  return {
    timestamp: '2026-12-26T12:00:00.000Z',
    eventType: 'grant',
    agentId: 'did:opena2a:agent:acme/orders-reader',
    credentialName: 'grant://orders-db',
    policyId: '',
    result: 'denied',
    reason,
    latencyMs: 3,
    ...over,
  };
}

afterAll(() => {
  fs.rmSync(home.dir, { recursive: true, force: true });
});

describe('the decision event table', () => {
  it('has one row for every reason code of the broker\'s record', () => {
    expect(reasonsWithoutRow()).toEqual([]);
    expect(reasonsWithoutRow(AUDIT_REASONS)).toEqual([]);

    const rows = DECISION_EVENT_TABLE.filter((row) => row.kind === 'reason');
    expect(rows.map((row) => row.ours).sort()).toEqual([...AUDIT_REASONS].sort());
  });

  it('PLANTED FAULT: a reason code added with no row is named, so the check above fails', () => {
    const planted = ['planted', 'refusal'].join('-');
    const withNewCode = [...AUDIT_REASONS, planted];

    expect(reasonRow(planted)).toBeUndefined();
    expect(reasonsWithoutRow(withNewCode)).toEqual([planted]);
    // The assertion of the test above, on the set with the planted code: it does not hold.
    expect(() => expect(reasonsWithoutRow(withNewCode)).toEqual([])).toThrow();
  });

  it('gives every row its source and the day the name was taken', () => {
    for (const row of DECISION_EVENT_TABLE) {
      expect(row.source.length, `${row.ours} has no source`).toBeGreaterThan(0);
      expect(row.date, `${row.ours} has no date`).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    }
  });

  it('names the event as the proposal does, and names nothing twice', () => {
    expect(N.event).toBe(['gen_ai', 'tool', 'call', 'decision'].join('.'));

    const names = DECISION_EVENT_TABLE.filter((row) => row.kind !== 'reason').map((row) => row.upstream);
    expect(new Set(names).size).toBe(names.length);
    const ours = DECISION_EVENT_TABLE.map((row) => `${row.kind}:${row.ours}`);
    expect(new Set(ours).size).toBe(ours.length);
  });

  it('writes a reason code as the event or as nothing, and says which check decided', () => {
    for (const row of DECISION_EVENT_TABLE.filter((r) => r.kind === 'reason')) {
      if (row.upstream === null) expect(row.decision, row.ours).toBeUndefined();
      else {
        expect(row.upstream, row.ours).toBe(N.event);
        expect(row.decision, row.ours).toBeDefined();
      }
    }
  });

  it('covers a grant, a proxied call, a scope check and a rate limit', () => {
    const kinds = new Set(DECISION_EVENT_TABLE.map((row) => row.decision));
    for (const kind of ['grant', 'proxy', 'scope', 'rate-limit', 'resolve', 'auth', 'scanner']) {
      expect(kinds.has(kind as never), kind).toBe(true);
    }
    expect(reasonRow('rule-rate-limit-exceeded')?.decision).toBe('rate-limit');
    expect(reasonRow('rule-scope-expanded')?.decision).toBe('scope');
    expect(reasonRow('provider-refused-scope')?.decision).toBe('grant');
    expect(reasonRow('proxy-agent-credential-unreadable')?.decision).toBe('proxy');
  });
});

describe('the page docs/use-cases/broker-decision-events.md', () => {
  const page = fs.readFileSync(
    path.resolve(__dirname, '..', '..', 'docs', 'use-cases', 'broker-decision-events.md'),
    'utf-8',
  );

  it('holds the table row for row, in its order, and no other row', () => {
    const cell = (value: string) => `\`${value}\``;
    const rendered = DECISION_EVENT_TABLE.map((row) => `| ${[
      row.upstream === null ? 'no event' : cell(row.upstream),
      cell(row.ours),
      row.kind,
      row.decision ?? '',
      row.source,
      row.date,
    ].join(' | ')} |`);

    const section = page.slice(page.indexOf('\n## The table\n'), page.indexOf('\n## What is not done\n'));
    const rows = section.split('\n').filter((line) => line.startsWith('| ')).slice(1);
    expect(rows).toEqual(rendered);
  });

  it('names the heading of CHANGELOG.md that lists decision events, and does not say that none lists them', () => {
    // The record is found by what it holds, so this passes before and after a release moves it.
    const headings = headingsRecording(['`gen_ai.tool.call.decision`', '`docs/use-cases/broker-decision-events.md`']);
    expect(headings).toHaveLength(1);
    const name = /^## (\[[^\]]+\])/.exec(headings[0])?.[1];
    expect(name, headings[0]).toBeDefined();

    const section = page.slice(page.indexOf('\n## Which version has it\n'), page.indexOf('\n## Turn it on\n'));
    expect(section).toContain(`\`CHANGELOG.md\` lists decision events under \`${name}\``);
    expect(section).not.toMatch(/not listed under any/);
    // No other heading of the file is named there.
    expect(section.match(/`\[[^\]]+\]`/g)).toEqual([`\`${name}\``]);
  });

  it('shows, for a refused call, the event this build writes for that record', () => {
    const shown = page.split('\n').filter((line) => line.startsWith('{"timestamp"'));
    expect(shown).toHaveLength(1);
    const event = JSON.parse(shown[0]) as DecisionEvent;
    expectNamesFromTable(event);

    const built = decisionEventFor(
      record('policy-trust-level-below-minimum', { timestamp: event.timestamp, policyId: 'grant://orders-db' }),
      { upstream: 'orders-api' },
    );
    expect(JSON.stringify(built)).toBe(shown[0]);
  });

  it('quotes the line the broker says when an event cannot be appended, as the sink says it', () => {
    const quoted = 'secretless-ai broker: a decision event could not be appended to';
    expect(page).toContain(`\`${quoted}\``);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'decision-events-page-'));
    const said: string[] = [];
    const write = vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => {
      said.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);
    try {
      // A directory stands where the file is named, so the append fails.
      new DecisionEventSink(dir).record(record('atx-expired'));
    } finally {
      write.mockRestore();
      fs.rmSync(dir, { recursive: true, force: true });
    }
    expect(said).toHaveLength(1);
    expect(said[0].startsWith(`${quoted} ${dir} (`)).toBe(true);
  });

  it('says the name follows a proposal that may change, and names every attribute', () => {
    expect(page).toContain('The proposal may change or be withdrawn');
    for (const row of DECISION_EVENT_TABLE.filter((r) => r.kind === 'attribute')) {
      expect(page.split(`| \`${row.upstream}\` |`).length, String(row.upstream)).toBeGreaterThan(2);
    }
  });
});

describe('the event a record becomes', () => {
  it('is one event for every code that is a decision on a call, and none for the rest', () => {
    for (const code of AUDIT_REASONS) {
      const result = code.startsWith('resolved-') || code === 'rule-allow' ? 'allowed' : 'denied';
      const event = decisionEventFor(record(code, { result }));
      if (reasonRow(code)?.upstream === null) {
        expect(event, code).toBeNull();
        continue;
      }
      expect(event, code).not.toBeNull();
      expectNamesFromTable(event!);
      expect(event!.name).toBe(N.event);
      expect(event!.attributes[N.reason]).toBe(code);
      expect(event!.attributes[N.decision]).toBe(result === 'allowed' ? N.allow : N.deny);
    }
  });

  it('writes no event for the broker starting or stopping, or for a lifecycle note', () => {
    for (const code of ['broker-started', 'broker-stopping', 'aim-unreachable', 'credential-rotated'] as const) {
      expect(decisionEventFor(record(code)), code).toBeNull();
    }
  });

  it('carries the matched binding\'s grant, or the reference when it names a configured grant', () => {
    const matched = decisionEventFor(record('provider-error', { policyId: 'grant://orders-db' }))!;
    expect(matched.attributes[N.grant]).toBe('grant://orders-db');

    const named = decisionEventFor(record('atx-expired'))!;
    expect(named.attributes[N.grant]).toBe('grant://orders-db');
  });

  it('carries no grant for a reference that names none: the record holds a marker, not a name', () => {
    const event = decisionEventFor(record('policy-no-binding', { credentialName: 'unparsed:31' }))!;
    expect(event.attributes).toEqual({ [N.decision]: N.deny, [N.reason]: 'policy-no-binding' });
  });

  it('carries no grant on a /resolve record: its credential name and rule id are not written', () => {
    const event = decisionEventFor(record('rule-deny', {
      eventType: 'resolve', credentialName: 'ORDERS_KEY', policyId: 'deny-prod',
    }))!;
    expect(event.attributes).toEqual({ [N.decision]: N.deny, [N.reason]: 'rule-deny' });
    expect(JSON.stringify(event)).not.toContain('ORDERS_KEY');
    expect(JSON.stringify(event)).not.toContain('deny-prod');
  });

  it('carries the upstream\'s name from the caller on a refusal, and from the record on a read', () => {
    const refused = decisionEventFor(record('downstream-error', { policyId: 'grant://orders-db' }), { upstream: 'orders-api' })!;
    expect(refused.attributes[N.upstream]).toBe('orders-api');

    const read = decisionEventFor(record('resolved-exchange', {
      result: 'allowed', policyId: 'grant://orders-db', upstream: 'orders-api',
      labelCounts: { contact: { served: 0, withheld: 7 } }, unlabelled: 1,
    }))!;
    expect(read.attributes).toEqual({
      [N.decision]: N.allow,
      [N.reason]: 'resolved-exchange',
      [N.grant]: 'grant://orders-db',
      [N.upstream]: 'orders-api',
    });
  });

  it('carries the grant the caller says the call named, on a record that holds none', () => {
    // The records the server writes for a proxied call it refuses before the grant checks.
    for (const [eventType, reason] of [
      ['proxy', 'proxy-agent-credential-unreadable'],
      ['error', 'scanner-unavailable-grant'],
      ['auth', 'auth-refused-socket'],
    ] as const) {
      const bare = record(reason, { eventType, agentId: 'broker', credentialName: '', policyId: '' });
      expect(decisionEventFor(bare)!.attributes, reason).toEqual({ [N.decision]: N.deny, [N.reason]: reason });
      expect(decisionEventFor(bare, { grant: 'grant://orders-db', upstream: 'orders-api' })!.attributes, reason).toEqual({
        [N.decision]: N.deny,
        [N.reason]: reason,
        [N.grant]: 'grant://orders-db',
        [N.upstream]: 'orders-api',
      });
    }
  });

  it('writes no grant from the caller that is not in the form of a grant reference', () => {
    const bare = record('auth-refused-http', { eventType: 'auth', credentialName: '', policyId: '' });
    for (const grant of ['orders-db', 'secret://vault/orders', 'grant://', '', 'Bearer something else']) {
      expect(decisionEventFor(bare, { grant })!.attributes[N.grant], grant).toBeUndefined();
    }
  });

  it('reads the grant of a proxied call from its path alone, as the route reads it', () => {
    for (const url of ['/g/orders-db/orders', '/g/orders-db', '/g/orders-db/orders?a=1', '/g/orders-db?x=/y']) {
      expect(proxyGrantRef(url), url).toBe('grant://orders-db');
      expect(parseProxyTarget(url), url).toMatchObject({ grant: proxyGrantRef(url) });
    }
    // A query the route refuses does not hide the grant the path names.
    expect('error' in parseProxyTarget('/g/orders-db/orders?a=1&a=2')).toBe(true);
    expect(proxyGrantRef('/g/orders-db/orders?a=1&a=2')).toBe('grant://orders-db');
  });

  it('writes no upstream name that is not in the form the grant file holds one to', () => {
    const event = decisionEventFor(record('downstream-error'), { upstream: 'Bearer something else' })!;
    expect(event.attributes[N.upstream]).toBeUndefined();
  });

  it('never carries the agent, the commitment, the token id, a count or the latency', () => {
    const jti = crypto.randomBytes(16).toString('hex');
    const commitment = crypto.randomBytes(32).toString('hex');
    const event = decisionEventFor(record('resolved-exchange', {
      result: 'allowed', policyId: 'grant://orders-db', cgtJti: jti, operationCommitment: commitment,
      replacedValues: 4, latencyMs: 7919,
    }))!;
    const text = JSON.stringify(event);
    for (const absent of ['orders-reader', jti, commitment, '7919', 'replacedValues']) {
      expect(text.includes(absent), absent).toBe(false);
    }
  });

  it('writes a reason the logger replaced with its marker as a refusal, so it is not lost', () => {
    const event = decisionEventFor(record('unparsed:30'))!;
    expect(event.attributes[N.decision]).toBe(N.deny);
    expect(event.attributes[N.reason]).toBe('unparsed:30');
    expect(event.name).toBe(N.event);
  });
});

describe('the setting', () => {
  let dir: string;
  const FIXED = '2026-12-26T12:00:00.000Z';

  /** One record of every code, with a fixed time, through the logger's one write path. */
  function writeEveryCode(logger: AuditLogger): void {
    for (const code of AUDIT_REASONS) {
      logger.log({
        timestamp: FIXED, eventType: 'grant', agentId: 'agent-1', credentialName: 'grant://orders-db',
        policyId: '', result: 'denied', reason: code, latencyMs: 1,
      });
    }
  }

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'decision-events-'));
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('OFF: a logger built without it writes its log, its key pair and nothing else, and opens no socket', () => {
    // Every TCP and pipe connection this process makes, http and https requests among them.
    const connect = vi.spyOn(net.Socket.prototype, 'connect');
    const built = vi.spyOn(DecisionEventSink.prototype, 'record');

    for (const logger of [
      new AuditLogger(path.join(dir, 'audit.log')),
      new AuditLogger(path.join(dir, 'audit.log'), {}),
      new AuditLogger(path.join(dir, 'audit.log'), { decisionEventsFile: '' }),
    ]) writeEveryCode(logger);

    expect(fs.readdirSync(dir).sort()).toEqual(['audit.log', 'audit.log.key', 'audit.log.pub']);
    expect(built).not.toHaveBeenCalled();
    expect(connect).not.toHaveBeenCalled();

    // CONTROL: the spy sees a connection when one is made.
    const probe = net.connect({ path: path.join(dir, 'no-such.sock') });
    probe.on('error', () => undefined);
    probe.destroy();
    expect(connect).toHaveBeenCalledTimes(1);
  });

  it('ON: the signed log is byte for byte the log written with it off, and no socket is opened', () => {
    // Every TCP and pipe connection this process makes, http and https requests among them.
    const connect = vi.spyOn(net.Socket.prototype, 'connect');
    const off = path.join(dir, 'off', 'audit.log');
    const on = path.join(dir, 'on', 'audit.log');
    const events = path.join(dir, 'on', 'events', 'decisions.jsonl');

    writeEveryCode(new AuditLogger(off));
    // The same signing key, so the same records sign to the same bytes.
    fs.mkdirSync(path.dirname(on), { recursive: true });
    fs.copyFileSync(`${off}.key`, `${on}.key`);
    const logger = new AuditLogger(on, { decisionEventsFile: events });
    writeEveryCode(logger);

    expect(fs.readFileSync(on).equals(fs.readFileSync(off))).toBe(true);
    expect(logger.verify()).toEqual({ valid: true, records: AUDIT_REASONS.length });

    const decisions = AUDIT_REASONS.filter((code) => reasonRow(code)?.upstream !== null);
    const written = readEvents(events);
    expect(written.map((e) => e.attributes[N.reason])).toEqual(decisions);
    for (const event of written) {
      expectNamesFromTable(event);
      expect(event.timestamp).toBe(FIXED);
    }
    expect(fs.statSync(events).mode & 0o077).toBe(0);
    expect(connect).not.toHaveBeenCalled();
  });

  it('ON: a file that cannot be appended to changes no record and throws nothing', () => {
    const blocked = path.join(dir, 'a-directory');
    fs.mkdirSync(blocked);
    const logger = new AuditLogger(path.join(dir, 'audit.log'), { decisionEventsFile: blocked });

    const written = logger.logEvent('grant', 'agent-1', 'grant://orders-db', '', 'denied', 'policy-no-binding', 1);

    expect(written.reason).toBe('policy-no-binding');
    expect(logger.verify()).toEqual({ valid: true, records: 1 });
  });

  it('ON: an event that cannot be appended is counted and said on stderr, once when it starts and once with the count when it ends', () => {
    const events = path.join(dir, 'events', 'decisions.jsonl');
    const said: string[] = [];
    vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => {
      said.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);
    const logger = new AuditLogger(path.join(dir, 'audit.log'), { decisionEventsFile: events });
    const refuse = () => logger.logEvent('grant', 'agent-1', 'grant://orders-db', '', 'denied', 'policy-no-binding', 1);

    refuse();
    expect(logger.decisionEventCounts()).toEqual({ written: 1, notWritten: 0 });
    expect(said).toEqual([]);

    // The file's place is taken by a directory: nothing can be appended to it.
    fs.rmSync(events);
    fs.mkdirSync(events);
    refuse();
    refuse();
    refuse();
    expect(logger.decisionEventCounts()).toEqual({ written: 1, notWritten: 3 });
    // One line for the run of failures, not one per record. It names the file and the error's code.
    expect(said).toHaveLength(1);
    expect(said[0]).toContain(events);
    expect(said[0]).toMatch(/EISDIR/);
    expect(said[0]).toContain('audit log');

    // A record that is not a decision on a call is no event, so it is no failure either.
    logger.logEvent('startup', 'broker', '', '', 'allowed', 'broker-started', 0);
    expect(logger.decisionEventCounts()).toEqual({ written: 1, notWritten: 3 });

    fs.rmdirSync(events);
    refuse();
    expect(logger.decisionEventCounts()).toEqual({ written: 2, notWritten: 3 });
    expect(said).toHaveLength(2);
    expect(said[1]).toMatch(/\b3 decision events\b/);
    expect(readEvents(events)).toHaveLength(1);

    // Every record is in the signed log, whatever became of its event.
    expect(logger.verify()).toEqual({ valid: true, records: 6 });
  });

  it('ON: a logger closed while events cannot be appended says how many were not written', () => {
    const blocked = path.join(dir, 'a-directory');
    fs.mkdirSync(blocked);
    const said: string[] = [];
    vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => {
      said.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);
    const logger = new AuditLogger(path.join(dir, 'audit.log'), { decisionEventsFile: blocked });

    logger.logEvent('grant', 'agent-1', 'grant://orders-db', '', 'denied', 'policy-no-binding', 1);
    logger.logEvent('grant', 'agent-1', 'grant://orders-db', '', 'denied', 'atx-expired', 1);
    logger.close();
    logger.close();

    expect(said).toHaveLength(2);
    expect(said[1]).toMatch(/\b2 decision events\b/);
  });

  it('OFF: a logger built without the setting counts nothing and says nothing', () => {
    const write = vi.spyOn(process.stderr, 'write');
    const logger = new AuditLogger(path.join(dir, 'audit.log'));
    logger.logEvent('grant', 'agent-1', 'grant://orders-db', '', 'denied', 'policy-no-binding', 1);
    logger.close();

    expect(logger.decisionEventCounts()).toBeNull();
    expect(write).not.toHaveBeenCalled();
  });

  it('ON: a caller whose context cannot be read still gets its event, from the record alone', () => {
    const events = path.join(dir, 'decisions.jsonl');
    const logger = new AuditLogger(path.join(dir, 'audit.log'), { decisionEventsFile: events });

    logger.logEvent('proxy', 'broker', '', '', 'denied', 'proxy-agent-credential-unreadable', 0, () => {
      throw new Error('no context');
    });

    expect(readEvents(events).map((e) => e.attributes)).toEqual([
      { [N.decision]: N.deny, [N.reason]: 'proxy-agent-credential-unreadable' },
    ]);
    expect(logger.decisionEventCounts()).toEqual({ written: 1, notWritten: 0 });
  });

  it('OFF: a logger built without the setting never calls for a decision\'s context', () => {
    const source = vi.fn(() => ({ grant: 'grant://orders-db' }));
    const logger = new AuditLogger(path.join(dir, 'audit.log'));

    logger.logEvent('proxy', 'broker', '', '', 'denied', 'proxy-agent-credential-unreadable', 0, source);
    logger.log({
      timestamp: FIXED, eventType: 'grant', agentId: 'agent-1', credentialName: 'grant://orders-db',
      policyId: '', result: 'denied', reason: 'atx-expired', latencyMs: 1,
    }, source);

    expect(source).not.toHaveBeenCalled();
    expect(fs.readdirSync(dir).sort()).toEqual(['audit.log', 'audit.log.key', 'audit.log.pub']);
  });

  it('ON: a reason that is not a code is written as the marker, and its text is in no event', () => {
    const events = path.join(dir, 'decisions.jsonl');
    const logger = new AuditLogger(path.join(dir, 'audit.log'), { decisionEventsFile: events });
    const planted = `planted-${crypto.randomBytes(12).toString('hex')}`;

    logger.logEvent('grant', 'agent-1', planted, planted, 'denied', planted as unknown as AuditReason, 1);

    const text = fs.readFileSync(events, 'utf-8');
    expect(text.includes(planted)).toBe(false);
    expect(readEvents(events).map((e) => e.attributes[N.reason])).toEqual([`unparsed:${planted.length}`]);
  });
});

describe('POST /resolve on a broker that writes decision events', () => {
  // Shaped like a Vault token so the scope lookup finds its provider. Its tail is made here, and
  // is the marker searched for in the events.
  const marker = crypto.randomBytes(12).toString('hex');
  const VALUE = ['hvs', marker].join('.');
  const NAME = 'VAULT_CRED';
  const VAULT = 'http://vault.invalid:8200';

  let dir: string;
  let server: BrokerServer | undefined;
  let token: string;
  let eventsFile: string | undefined;
  const vault = vi.fn();

  async function start(constraints: PolicyConstraints, withEvents = true): Promise<void> {
    const policyFile = path.join(dir, 'p.json');
    const tokenFile = path.join(dir, 't');
    eventsFile = path.join(dir, 'decisions.jsonl');
    fs.writeFileSync(policyFile, JSON.stringify({
      rules: [{ id: 'scoped', agentSelector: 'agent-*', credentialSelector: '*', constraints, effect: 'allow' }],
    }));
    server = new BrokerServer(
      {
        socketPath: path.join(dir, 'b.sock'), httpPort: 0, auditLog: path.join(dir, 'a.log'), tokenFile, policyFile,
        ...(withEvents ? { decisionEventsFile: eventsFile } : {}),
      },
      { resolver: { resolve: async () => VALUE } as unknown as CredentialResolver },
    );
    await server.start();
    token = fs.readFileSync(tokenFile, 'utf-8');
  }

  function resolve(headers: Record<string, string> = {}): Promise<{ status: number; text: string }> {
    return new Promise((done, reject) => {
      const req = http.request(
        {
          socketPath: path.join(dir, 'b.sock'), path: '/resolve', method: 'POST',
          headers: { Authorization: `Bearer ${token}`, ...headers },
        },
        (res) => {
          let text = '';
          res.on('data', (chunk) => { text += chunk; });
          res.on('end', () => done({ status: res.statusCode ?? 0, text }));
        },
      );
      req.on('error', reject);
      req.end(JSON.stringify({ agentId: 'agent-1', credentialName: NAME }));
    });
  }

  function auditReasons(): string[] {
    return fs
      .readFileSync(path.join(dir, 'a.log'), 'utf-8')
      .trim()
      .split('\n')
      .map((line) => (JSON.parse(line) as AuditEntry))
      .filter((entry) => entry.eventType === 'resolve')
      .map((entry) => entry.reason);
  }

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'decision-events-resolve-'));
    server = undefined;
    vault.mockReset();
    vi.stubGlobal('fetch', vault);
    vi.stubEnv('VAULT_ADDR', VAULT);
  });

  afterEach(async () => {
    if (server) await server.stop();
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(path.join(home.dir, '.secretless-ai'), { recursive: true, force: true });
  });

  it('RATE LIMIT: the call over the limit is one event, a refusal with the rate limit\'s code', async () => {
    await start({ rateLimit: { maxPerMinute: 1 } });

    expect((await resolve()).status).toBe(200);
    expect(readEvents(eventsFile!)).toHaveLength(1);
    expect((await resolve()).status).toBe(403);

    const events = readEvents(eventsFile!);
    expect(events).toHaveLength(2);
    for (const event of events) expectNamesFromTable(event);
    expect(events[0].attributes).toEqual({ [N.decision]: N.allow, [N.reason]: 'rule-allow' });
    expect(events[1].name).toBe(N.event);
    expect(events[1].attributes).toEqual({ [N.decision]: N.deny, [N.reason]: 'rule-rate-limit-exceeded' });
    expect(auditReasons()).toEqual(['rule-allow', 'rule-rate-limit-exceeded']);
  });

  it('SCOPE: a credential that holds more than its baseline is one event, a refusal with the scope check\'s code', async () => {
    saveBaseline({
      credentialName: NAME, provider: 'vault', permissions: ['secret/data/*:read'], checkedAt: '2026-12-01T00:00:00Z',
    });
    // Vault's answer: the token can also delete on the first probed path.
    vault.mockImplementation(async (_url: string, init: { body: string }) => {
      const { paths } = JSON.parse(init.body) as { paths: string[] };
      const data = Object.fromEntries(paths.map((p, i) => [p, i === 0 ? ['read', 'delete'] : ['deny']]));
      return { ok: true, status: 200, json: async () => ({ data }) };
    });
    await start({ scopeCheck: true });

    const answer = await resolve({ 'X-Planted': marker });
    expect(answer.status).toBe(403);

    const events = readEvents(eventsFile!);
    expect(events).toHaveLength(1);
    expectNamesFromTable(events[0]);
    expect(events[0].name).toBe(N.event);
    expect(events[0].attributes).toEqual({ [N.decision]: N.deny, [N.reason]: 'rule-scope-expanded' });
    expect(auditReasons()).toEqual(['rule-scope-expanded']);

    // The credential's value went to the lookup and is in no event, nor is the planted header.
    expect(vault).toHaveBeenCalledTimes(1);
    expect(fs.readFileSync(eventsFile!, 'utf-8').includes(marker)).toBe(false);
  });

  it('AUTH: a call with no broker token is one event, a refusal by the transport it came in on', async () => {
    await start({});
    token = marker;

    expect((await resolve()).status).toBe(401);

    const events = readEvents(eventsFile!);
    expect(events).toHaveLength(1);
    expectNamesFromTable(events[0]);
    expect(events[0].attributes).toEqual({ [N.decision]: N.deny, [N.reason]: 'auth-refused-socket' });
    expect(fs.readFileSync(eventsFile!, 'utf-8').includes(marker)).toBe(false);
  });

  it('starting and stopping write records and no event', async () => {
    await start({});
    await server!.stop();
    server = undefined;

    expect(readEvents(eventsFile!)).toEqual([]);
  });

  it('OFF: the same refusals write the same records and no events file', async () => {
    await start({ rateLimit: { maxPerMinute: 1 } }, false);

    expect((await resolve()).status).toBe(200);
    expect((await resolve()).status).toBe(403);

    expect(auditReasons()).toEqual(['rule-allow', 'rule-rate-limit-exceeded']);
    expect(fs.existsSync(eventsFile!)).toBe(false);
    expect(fs.readdirSync(dir).filter((name) => name.includes('decisions'))).toEqual([]);
  });
});
