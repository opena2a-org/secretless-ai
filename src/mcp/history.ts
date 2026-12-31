/**
 * The record of which MCP server was handed which secrets, and when: one JSON
 * line for each start, in `mcp-history.jsonl` in the secretless home, on this
 * machine only.
 *
 * A line holds the names of the secrets and nothing made from a value: not
 * the value, its length or a hash of it. The hashes in it are of program
 * files.
 *
 * The file is kept to HISTORY_MAX_BYTES. The line that would pass it moves
 * the file to `mcp-history.1.jsonl`, over the one there, and starts a new one,
 * so the two hold the most recent starts.
 */

import * as fs from 'fs';
import * as path from 'path';
import type { ProgramFile, ProgramPackage } from './program';
import { readStateFile } from '../file-hash';

export const HISTORY_FILE = 'mcp-history.jsonl';
export const HISTORY_OLDER_FILE = 'mcp-history.1.jsonl';
export const HISTORY_MAX_BYTES = 1024 * 1024;

/** A lock older than this was left by a process that ended while it held it. */
const LOCK_STALE_MS = 10_000;

export interface HandOver {
  schema: 1;
  /** ISO 8601, UTC. */
  time: string;
  /** The config file the server was started from. */
  config: string;
  /** For a server kept for one project in ~/.claude.json: the project's path. */
  project?: string;
  client: string;
  /** The server's name in that config. */
  server: string;
  /** The names of the secrets handed over, sorted. */
  secrets: string[];
  /** The executable started, then each other program file its command names. */
  program: ProgramFile[];
  /** The packages its command names with an exact version. */
  packages: ProgramPackage[];
  pin: 'pinned' | 'unpinned' | 'unpinnable';
  /** Why it could not be pinned. */
  unpinnable?: string;
}

/**
 * Append one hand-over. Throws where it could not be written: the wrapper
 * then hands nothing over, so a hand-over without a line does not happen.
 */
export function recordHandOver(dataDir: string, record: HandOver): void {
  const file = path.join(dataDir, HISTORY_FILE);
  const line = `${JSON.stringify(record)}\n`;
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  rotate(dataDir, file, Buffer.byteLength(line));
  // One write to a file opened for appending: lines of servers started at the
  // same moment do not mix.
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | (fs.constants.O_NONBLOCK ?? 0), 0o600);
  try {
    if (!fs.fstatSync(fd).isFile()) throw new Error('it is not a regular file');
    fs.writeSync(fd, line);
  } finally {
    fs.closeSync(fd);
  }
}

/** Whether the file would pass its bound with `adding` more bytes. */
function isFull(file: string, adding: number): boolean {
  try {
    const { size } = fs.statSync(file);
    return size > 0 && size + adding > HISTORY_MAX_BYTES;
  } catch {
    return false;
  }
}

/**
 * Move a full file aside. One process does it at a time, and looks again once
 * it holds the lock: a second rename would replace the older file with the
 * new, nearly empty one. A process that finds the lock taken appends without
 * rotating, so the file can pass its bound by the lines written meanwhile.
 */
function rotate(dataDir: string, file: string, adding: number): void {
  if (!isFull(file, adding)) return;
  const lock = path.join(dataDir, 'mcp-history.lock');
  try {
    if (Date.now() - fs.statSync(lock).mtimeMs > LOCK_STALE_MS) fs.rmSync(lock, { force: true });
  } catch {
    // No lock is held.
  }
  let fd: number;
  try {
    fd = fs.openSync(lock, 'wx', 0o600);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') return;
    throw err;
  }
  try {
    if (isFull(file, adding)) fs.renameSync(file, path.join(dataDir, HISTORY_OLDER_FILE));
  } finally {
    fs.closeSync(fd);
    fs.rmSync(lock, { force: true });
  }
}

export interface History {
  /** Oldest first. */
  records: HandOver[];
  /** Lines that are not a record. */
  unreadLines: number;
  /** Files that could not be read, with why. */
  unreadFiles: Array<{ file: string; why: string }>;
}

function isHandOver(value: unknown): value is HandOver {
  const record = value as Partial<HandOver> | null;
  const text = (v: unknown) => typeof v === 'string';
  return !!record && typeof record === 'object' && record.schema === 1
    && [record.time, record.config, record.client, record.server, record.pin].every(text)
    && Array.isArray(record.secrets) && record.secrets.every(text)
    && Array.isArray(record.program) && record.program.every((f) => text(f?.path) && text(f?.sha256))
    && Array.isArray(record.packages) && record.packages.every((p) => text(p?.name) && text(p?.version));
}

export function readHistory(dataDir: string): History {
  const history: History = { records: [], unreadLines: 0, unreadFiles: [] };
  for (const name of [HISTORY_OLDER_FILE, HISTORY_FILE]) {
    const file = path.join(dataDir, name);
    const read = readStateFile(file, HISTORY_MAX_BYTES * 8);
    if (read.state === 'unusable') history.unreadFiles.push({ file, why: read.why });
    if (read.state !== 'present') continue;
    for (const line of read.text.split('\n')) {
      if (line === '') continue;
      try {
        const record: unknown = JSON.parse(line);
        if (isHandOver(record)) history.records.push(record);
        else history.unreadLines++;
      } catch {
        history.unreadLines++;
      }
    }
  }
  return history;
}
