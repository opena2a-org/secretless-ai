import { afterEach, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { socketPathMaxBytes } from './broker/daemon';
import { HOME_SOCKET_BYTES, TRY_SOCKET_BYTES, makeSocketFolder, socketPathLimit, temporaryRoot } from './socket-folder.test-support';

/**
 * src/socket-folder.test-support.ts chooses where a test that listens on a
 * Unix socket makes its folder: under os.tmpdir(), and under /tmp only when
 * the socket would not fit there.
 */

const savedTmp = process.env.TMPDIR;
afterEach(() => {
  if (savedTmp === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = savedTmp;
});

/** Sets TMPDIR to a path of `bytes` bytes, which is not made. */
function tmpdirOf(bytes: number): string {
  const dir = `/${'t'.repeat(bytes - 1)}`;
  process.env.TMPDIR = dir;
  return dir;
}

describe('the folder of a test that listens on a Unix socket', () => {
  it.each([
    ['darwin', '1.52.1'], ['darwin', '1.53.0'], ['darwin', '2.0.0'], ['darwin', ''], ['linux', '1.52.1'], ['win32', '1.53.0'],
  ] as const)('the limit on %s under libuv "%s" is the one the broker checks', (platform, uvVersion) => {
    expect(socketPathLimit(platform, uvVersion)).toBe(socketPathMaxBytes(platform, uvVersion) ?? Infinity);
  });

  it('by default the limit is that of the running Node', () => {
    expect(socketPathLimit()).toBe(socketPathMaxBytes() ?? Infinity);
  });

  it('the bytes of `broker try` are those of the folder and socket src/broker/try.ts makes', () => {
    const source = fs.readFileSync(path.join(__dirname, 'broker', 'try.ts'), 'utf-8');
    const prefix = /mkdtempSync\(path\.join\(tmpRoot, '([^']+)'\)\)/.exec(source)?.[1];
    expect(prefix).toBeDefined();
    expect(source).toContain("path.join(made, 'broker.sock')");
    expect(TRY_SOCKET_BYTES).toBe(Buffer.byteLength(`/${prefix}XXXXXX/broker.sock`));
  });

  it.skipIf(process.platform === 'win32')('is under os.tmpdir() up to the limit, and under /tmp one byte past it', () => {
    const nameBytes = Buffer.byteLength('/sl-XXXXXX');
    const longest = 104 - HOME_SOCKET_BYTES - nameBytes;
    const fits = tmpdirOf(longest);
    expect(temporaryRoot('sl-', HOME_SOCKET_BYTES, 104)).toBe(fits);
    tmpdirOf(longest + 1);
    expect(temporaryRoot('sl-', HOME_SOCKET_BYTES, 104)).toBe('/tmp');
  });

  it.skipIf(process.platform === 'win32')('a HOME of 77 bytes under a 57-byte TMPDIR stays there at the 104-byte limit', () => {
    const dir = tmpdirOf(57);
    expect(temporaryRoot('thirteenchars', HOME_SOCKET_BYTES, 104)).toBe(dir);
    expect(temporaryRoot('fourteen-chars', HOME_SOCKET_BYTES, 104)).toBe('/tmp');
  });

  it.skipIf(process.platform === 'win32')('fails in one sentence with both lengths and the limit when neither folder can hold the socket', () => {
    const dir = tmpdirOf(57);
    expect(() => temporaryRoot('p-', 100, 104)).toThrow(
      `No temporary folder can hold the test's socket: its path would be 166 bytes under ${dir} ` +
      'and 113 bytes under /tmp, and the limit is 104 bytes.',
    );
  });

  it('makes a new folder there, with the prefix in its name', () => {
    const made = makeSocketFolder('sf-', 0);
    try {
      expect(path.dirname(made)).toBe(os.tmpdir());
      expect(path.basename(made)).toMatch(/^sf-.{6}$/);
      expect(fs.readdirSync(made)).toEqual([]);
    } finally {
      fs.rmSync(made, { recursive: true, force: true });
    }
  });
});
