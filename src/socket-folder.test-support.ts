import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * A temporary folder for a test that listens on a Unix socket below it.
 *
 * A socket path has a limit: on macOS 104 bytes under a libuv before 1.53.0.
 * A test that makes its folder under os.tmpdir() passes it when TMPDIR is
 * long, and a test that makes it under /tmp instead fails where a run may
 * write only in its own folder. So the folder is made under os.tmpdir(), and
 * under /tmp only when the socket would not fit below os.tmpdir().
 *
 * This is the one test file that names /tmp as a place to write:
 * src/fixed-tmp.test.ts fails any other.
 *
 * It loads nothing of the product, so it can be used inside vi.hoisted, where
 * HOME is set before a module that reads it loads:
 *
 *     // @ts-expect-error TS1309: tsc reads this file as CommonJS; vitest runs it as a module.
 *     const testHome = await vi.hoisted(async () => {
 *       const { makeSocketFolder } = await import('../socket-folder.test-support.js');
 *
 * Under a 57-byte TMPDIR and the 104-byte limit a HOME may be 77 bytes, so
 * its name, the six characters mkdtemp adds among them, may be 19. Keep
 * prefixes short.
 */

/** What mkdtemp adds to a prefix, for measuring a name before it is made. */
const MADE = 'XXXXXX';

/** The bytes `broker.sock` adds below a HOME: `/.secretless-ai/broker.sock`. */
export const HOME_SOCKET_BYTES = Buffer.byteLength('/.secretless-ai/broker.sock');

/** The bytes the socket of `broker try` adds below its TMPDIR, in the folder src/broker/try.ts makes there. */
export const TRY_SOCKET_BYTES = Buffer.byteLength(`/secretless-broker-try-${MADE}/broker.sock`);

/**
 * The longest socket path the running Node listens on, as socketPathMaxBytes
 * of src/broker/daemon.ts gives it, or Infinity where none is recorded. It is
 * written again here because daemon.ts reads HOME when it loads.
 * src/socket-folder.test.ts holds the two equal.
 */
export function socketPathLimit(
  platform: NodeJS.Platform = process.platform,
  uvVersion: string = process.versions.uv,
): number {
  if (platform === 'linux') return 108;
  if (platform !== 'darwin') return Infinity;
  const [major = 0, minor = 0] = uvVersion.split('.').map((part) => parseInt(part, 10) || 0);
  return major > 1 || (major === 1 && minor >= 53) ? 253 : 104;
}

/**
 * The folder to make `<prefix>XXXXXX` in, for a socket whose path is `below`
 * bytes longer than that folder's: os.tmpdir(), or /tmp when the socket would
 * pass `limit` there. Nothing is made.
 */
export function temporaryRoot(prefix: string, below: number, limit: number = socketPathLimit()): string {
  const own = os.tmpdir();
  if (process.platform === 'win32') return own;
  const socketBytes = (root: string): number => Buffer.byteLength(path.join(root, `${prefix}${MADE}`)) + below;
  const root = [own, '/tmp'].find((candidate) => socketBytes(candidate) <= limit);
  if (root !== undefined) return root;
  throw new Error(
    `No temporary folder can hold the test's socket: its path would be ${socketBytes(own)} bytes under ${own} ` +
    `and ${socketBytes('/tmp')} bytes under /tmp, and the limit is ${limit} bytes.`,
  );
}

/** Makes a new folder in the folder `temporaryRoot` gives, and returns its path. */
export function makeSocketFolder(prefix: string, below: number, limit?: number): string {
  return fs.mkdtempSync(path.join(temporaryRoot(prefix, below, limit), prefix));
}
