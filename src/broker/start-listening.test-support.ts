import type * as net from 'net';

/**
 * Start `server` on a port of the loopback interface and wait for it.
 *
 * Resolves with the bound address once the server listens. Rejects with the
 * error the server raises when it raises `error` first: the system's own
 * error, the same object, so a test that awaits this fails at once with the
 * system's words ("listen EPERM: operation not permitted 127.0.0.1") where
 * a bind is refused. A promise that only resolves from the listen callback
 * never settles there, and the test waits out its whole time limit.
 *
 * Both of its listeners are off the server by the time the promise settles.
 * src/listen-waits.test.ts fails a test file that starts a listen itself.
 */
export function startListening(server: net.Server, port = 0, host = '127.0.0.1'): Promise<net.AddressInfo> {
  return new Promise((resolve, reject) => {
    const onError = (err: Error): void => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = (): void => {
      server.off('error', onError);
      resolve(server.address() as net.AddressInfo);
    };
    server.once('error', onError);
    server.once('listening', onListening);
    try {
      server.listen(port, host);
    } catch (err) {
      // A listen refused before it starts, as on a server already listening.
      server.off('error', onError);
      server.off('listening', onListening);
      reject(err);
    }
  });
}
