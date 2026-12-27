/**
 * Decision events for a call refused because the duplicate-member scanner did not load.
 *
 * The record of that refusal holds no grant on either route. A proxied call names its grant in
 * its URL, so its event carries the grant and the upstream's name; a `POST /grant` names its
 * grant in a body that is withheld from the parser, so its event carries neither.
 *
 * The scanner is made to fail as in server.audit-record.test.ts: the module is mocked to throw
 * when it loads, and the server is imported afresh.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';

import type { BrokerServer } from './server';
import { parseLabelMap } from './answer-labels';
import { MapProviderRegistry } from './cpi/registry';
import { DECISION_EVENT_NAMES } from './decision-event-table';
import type { DecisionEvent } from './decision-events';
import { GrantPolicy } from './grant-policy';
import { GrantResolver } from './grant-resolver';
import { EphemeralWorker } from './worker';

const N = DECISION_EVENT_NAMES;

function send(
  socketPath: string,
  method: string,
  urlPath: string,
  token: string,
  body?: string,
): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        path: urlPath,
        method,
        agent: false,
        headers: {
          Authorization: `Bearer ${token}`,
          ...(body === undefined ? {} : { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(body)) }),
        },
      },
      (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode ?? 0));
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

describe('decision events when the duplicate-member scanner did not load', () => {
  let dir: string;
  let server: BrokerServer | undefined;
  /** Planted in the body of each call. */
  let marker: string;

  const eventsFile = () => path.join(dir, 'decisions.jsonl');
  const auditFile = () => path.join(dir, 'audit.log');

  /** A resolver over two grants; `orders-labelled` reads its answers with the label map `orders-api`. */
  function grantResolver(): GrantResolver {
    const resolve = { mode: 'exchange', providerId: 'orders-idp', scope: 'orders.read', audience: 'https://api.example.test', ttlSeconds: 300 };
    const match = { trustClass: 'orders:read', minTrustLevel: 3 };
    const policy = new GrantPolicy(
      [
        { grant: 'grant://orders-db', match, resolve },
        { grant: 'grant://orders-labelled', match, resolve, labels: ['public'], labelMap: 'orders-api' },
      ],
      { labelMaps: new Map([['orders-api', parseLabelMap({ version: 1, patterns: [{ path: 'id', label: 'public' }] })]]) },
    );
    return new GrantResolver({
      verifier: { verify: () => ({ valid: false }) },
      policy,
      providers: new MapProviderRegistry(),
      worker: new EphemeralWorker({ deliversSalt: false, call: async () => ({ status: 200, body: {} }) }),
    });
  }

  async function startWithoutScanner(): Promise<{ socketPath: string; token: string }> {
    vi.resetModules();
    vi.doMock('@opena2a/atx-verify', () => {
      throw new Error('the scanner did not load');
    });
    const { BrokerServer: FreshServer } = await import('./server.js');
    const socketPath = path.join(dir, 'b.sock');
    const tokenFile = path.join(dir, 'broker.token');
    const atxFile = path.join(dir, 'agent.atx.json');
    fs.writeFileSync(atxFile, JSON.stringify({ agentId: 'aim_orders_reader' }), { mode: 0o600 });
    server = new FreshServer(
      { socketPath, httpPort: 0, auditLog: auditFile(), tokenFile, decisionEventsFile: eventsFile() },
      { resolver: null, grantResolver: grantResolver(), agentAtxFile: atxFile },
    ) as unknown as BrokerServer;
    await server.start();
    return { socketPath, token: fs.readFileSync(tokenFile, 'utf-8') };
  }

  function events(): Array<Record<string, string>> {
    if (!fs.existsSync(eventsFile())) return [];
    const text = fs.readFileSync(eventsFile(), 'utf-8');
    expect(text.includes(marker), 'the marker is in an event').toBe(false);
    return text
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => (JSON.parse(line) as DecisionEvent).attributes);
  }

  function reasons(): unknown[] {
    return fs
      .readFileSync(auditFile(), 'utf-8')
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((r) => r.result === 'denied')
      .map((r) => [r.reason, r.credentialName, r.policyId]);
  }

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'decision-events-scanner-'));
    marker = crypto.randomBytes(24).toString('hex');
    server = undefined;
  });

  afterEach(async () => {
    if (server) await server.stop();
    vi.doUnmock('@opena2a/atx-verify');
    vi.resetModules();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const refused = { [N.decision]: N.deny, [N.reason]: 'scanner-unavailable-grant' };

  it('PROXIED CALL with a body: the event names the grant of the URL, and its upstream', async () => {
    const { socketPath, token } = await startWithoutScanner();

    expect(await send(socketPath, 'POST', '/g/orders-labelled/orders', token, JSON.stringify({ note: marker }))).toBe(503);
    expect(await send(socketPath, 'POST', '/g/orders-db/orders', token, JSON.stringify({ note: marker }))).toBe(503);
    expect(await send(socketPath, 'POST', `/g/${marker}/orders`, token, JSON.stringify({ note: marker }))).toBe(503);

    expect(events()).toEqual([
      { ...refused, [N.grant]: 'grant://orders-labelled', [N.upstream]: 'orders-api' },
      { ...refused, [N.grant]: 'grant://orders-db' },
      refused,
    ]);
    // The records are the ones written with the setting off: no grant in any of them.
    expect(reasons()).toEqual(Array(3).fill(['scanner-unavailable-grant', '', '']));
  });

  it('PROXIED CALL with no body: the agent credential cannot be read without the scanner, and the event names the grant', async () => {
    const { socketPath, token } = await startWithoutScanner();

    expect(await send(socketPath, 'GET', '/g/orders-labelled/orders', token)).toBe(503);

    expect(events()).toEqual([{ ...refused, [N.grant]: 'grant://orders-labelled', [N.upstream]: 'orders-api' }]);
  });

  it('POST /grant: the body that names the grant is withheld from the parser, so the event names none', async () => {
    const { socketPath, token } = await startWithoutScanner();
    const body = JSON.stringify({ agentId: 'aim_orders_reader', atx: {}, grant: 'grant://orders-labelled', operation: { method: 'GET', path: `/${marker}` } });

    expect(await send(socketPath, 'POST', '/grant', token, body)).toBe(503);

    expect(events()).toEqual([refused]);
  });
});
