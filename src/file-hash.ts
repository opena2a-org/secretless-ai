/**
 * The SHA-256 of a file's bytes, and the reads and writes of the small files
 * Secretless keeps beside the store. `mcp-wrapper.ts` imports this module, so
 * it stays a leaf.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

/** An error's code, for a line that says why a file was not read. */
export function fileErrorCode(err: unknown): string {
  const code = (err as NodeJS.ErrnoException | null | undefined)?.code;
  return typeof code === 'string' && /^[A-Z][A-Z0-9_]{1,31}$/.test(code) ? code : 'unknown error';
}

/** `sha256:` and the digest in lowercase hex, or why the file was not read. */
export type FileHash = { sha256: string } | { error: string };

/**
 * Hash a regular file, a chunk at a time. Opened without blocking, so a FIFO
 * at the path is `not a regular file` rather than a read that never ends.
 */
export function hashFile(file: string): FileHash {
  let fd: number;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
  } catch (err) {
    return { error: fileErrorCode(err) };
  }
  try {
    if (!fs.fstatSync(fd).isFile()) return { error: 'not a regular file' };
    const hash = crypto.createHash('sha256');
    const chunk = Buffer.allocUnsafe(1024 * 1024);
    for (;;) {
      const read = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (read === 0) return { sha256: `sha256:${hash.digest('hex')}` };
      hash.update(chunk.subarray(0, read));
    }
  } catch (err) {
    return { error: fileErrorCode(err) };
  } finally {
    fs.closeSync(fd);
  }
}

/** What a state file held: its text, nothing (absent), or why it was not read. */
export type StateFileRead = { state: 'present'; text: string } | { state: 'absent' } | { state: 'unusable'; why: string };

/** Read a regular file of at most `limit` bytes. */
export function readStateFile(file: string, limit: number): StateFileRead {
  let fd: number;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
  } catch (err) {
    const code = fileErrorCode(err);
    return code === 'ENOENT' ? { state: 'absent' } : { state: 'unusable', why: `it could not be read (${code})` };
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) return { state: 'unusable', why: 'it is not a regular file' };
    if (stat.size > limit) return { state: 'unusable', why: `it is larger than ${limit} bytes` };
    return { state: 'present', text: fs.readFileSync(fd, 'utf-8') };
  } catch (err) {
    return { state: 'unusable', why: `it could not be read (${fileErrorCode(err)})` };
  } finally {
    fs.closeSync(fd);
  }
}

/** Write a file only its owner can read, whole or not at all: a new file beside it, then a rename. */
export function writeStateFile(file: string, text: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const next = `${file}.${process.pid}.tmp`;
  fs.rmSync(next, { force: true });
  try {
    fs.writeFileSync(next, text, { flag: 'wx', mode: 0o600 });
    fs.renameSync(next, file);
  } catch (err) {
    fs.rmSync(next, { force: true });
    throw err;
  }
}
