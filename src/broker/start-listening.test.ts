import { describe, it, expect, afterEach } from 'vitest';
import * as net from 'net';
import { startListening } from './start-listening.test-support';

/**
 * startListening is what every test here awaits to start a server. A wait
 * that cannot reject holds a test for its whole 60 s limit where a bind is
 * refused, one test after another. These tests hold the helper's three
 * outcomes, each inside 2 s: it listens, the system refuses the address, the
 * port is held.
 */

/** Long enough for any outcome of a bind, far below a test's time limit. */
const BOUND_MS = 2_000;

/** An address of the documentation range (RFC 5737): no interface of this machine has it. */
const NOT_OURS = '192.0.2.1';

const servers: net.Server[] = [];

function server(): net.Server {
  const made = net.createServer();
  servers.push(made);
  return made;
}

afterEach(async () => {
  for (const made of servers.splice(0)) {
    if (made.listening) await new Promise<void>((resolve) => { made.close(() => resolve()); });
  }
});

type Outcome =
  | { kind: 'listening'; address: net.AddressInfo }
  | { kind: 'rejected'; error: unknown }
  | { kind: 'waiting' };

/** What startListening came to within BOUND_MS. */
async function outcomeOf(started: Promise<net.AddressInfo>): Promise<Outcome> {
  let timer: NodeJS.Timeout | undefined;
  const waiting = new Promise<Outcome>((resolve) => {
    timer = setTimeout(() => resolve({ kind: 'waiting' }), BOUND_MS);
  });
  try {
    return await Promise.race([
      started.then(
        (address): Outcome => ({ kind: 'listening', address }),
        (error: unknown): Outcome => ({ kind: 'rejected', error }),
      ),
      waiting,
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** The listeners a server holds for the two events the helper waits on. */
function listeners(of: net.Server): { error: number; listening: number } {
  return { error: of.listenerCount('error'), listening: of.listenerCount('listening') };
}

describe('startListening', () => {
  it('rejects inside 2 s with the system\'s own error for an address this machine does not have', async () => {
    const refused = server();
    const raised: Error[] = [];
    // Without a listener of its own a server throws its `error` out of the event loop.
    refused.on('error', (err) => { raised.push(err); });
    const before = listeners(refused);

    const outcome = await outcomeOf(startListening(refused, 0, NOT_OURS));

    expect(outcome.kind, `still waiting after ${BOUND_MS} ms for a listen on ${NOT_OURS}`).toBe('rejected');
    const { error } = outcome as { error: NodeJS.ErrnoException };
    expect(error).toBeInstanceOf(Error);
    // The object the server raised: its code and its message are the system's.
    expect(raised).toHaveLength(1);
    expect(error).toBe(raised[0]);
    expect(error.code).toMatch(/^E[A-Z]+$/);
    expect(error.syscall).toBe('listen');
    expect(error.message).toContain(`listen ${error.code}`);
    expect(refused.listening).toBe(false);
    expect(listeners(refused)).toEqual(before);
  });

  it('rejects with EADDRINUSE for a port another server holds', async () => {
    const holder = server();
    const { port } = await startListening(holder);
    const second = server();
    const before = listeners(second);

    const outcome = await outcomeOf(startListening(second, port));

    expect(outcome.kind, `still waiting after ${BOUND_MS} ms for a listen on the held port ${port}`).toBe('rejected');
    const { error } = outcome as { error: NodeJS.ErrnoException };
    expect(error.code).toBe('EADDRINUSE');
    expect(error.message).toContain('listen EADDRINUSE');
    expect(error.message).toContain(`127.0.0.1:${port}`);
    expect(second.listening).toBe(false);
    expect(listeners(second)).toEqual(before);
    expect(holder.listening).toBe(true);
  });

  it('resolves with the bound address on 127.0.0.1 port 0, and the server can be closed', async () => {
    const started = server();
    const before = listeners(started);

    const outcome = await outcomeOf(startListening(started));

    // A refused loopback fails here with the system's words, not with "expected 'rejected'".
    if (outcome.kind === 'rejected') throw outcome.error;
    expect(outcome.kind, `still waiting after ${BOUND_MS} ms for a listen on 127.0.0.1`).toBe('listening');
    const { address } = outcome as { address: net.AddressInfo };
    expect(address.address).toBe('127.0.0.1');
    expect(address.port).toBeGreaterThan(0);
    expect(started.address()).toEqual(address);
    expect(started.listening).toBe(true);
    expect(listeners(started)).toEqual(before);

    const closed = await new Promise<Error | undefined>((resolve) => { started.close(resolve); });
    expect(closed).toBeUndefined();
    expect(started.listening).toBe(false);
  });

  it('rejects, and leaves no listener, for a server that already listens', async () => {
    const started = server();
    await startListening(started);
    const before = listeners(started);

    const outcome = await outcomeOf(startListening(started));

    expect(outcome.kind).toBe('rejected');
    expect((outcome as { error: NodeJS.ErrnoException }).error.code).toBe('ERR_SERVER_ALREADY_LISTEN');
    expect(listeners(started)).toEqual(before);
  });
});
