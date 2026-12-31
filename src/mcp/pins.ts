/**
 * The program each protected server is pinned to, in `mcp-pins.json` in the
 * secretless home.
 *
 * protect-mcp writes a pin for each entry it protected that has none, and
 * `mcp-pin` replaces one. checkStart compares the pin with the program the
 * command names now, before a secret is read, so the wrapper and mcp-status
 * decide with one function. A server with no pin starts as before.
 *
 * A pin tells that a program file changed. It does not hold off a process
 * that runs as the same user, which can write this file too.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { readStateFile, writeStateFile } from '../file-hash';
import { resolveMcpProgram } from './program';
import type { McpProgram, ProgramFile, ProgramPackage } from './program';
import { listedName } from '../secret-value';

export const PINS_FILE = 'mcp-pins.json';

/** The most bytes of the pins file read. */
const PINS_READ_LIMIT = 4 * 1024 * 1024;

/** The config entry a pin is for: as its binding names it. */
export interface PinnedEntry {
  file: string;
  projectKey?: string;
  server: string;
}

export interface McpPin extends PinnedEntry {
  files: ProgramFile[];
  packages: ProgramPackage[];
  /** ISO 8601, UTC. */
  pinnedAt: string;
}

/** Thrown when the pins file is there and cannot be used. Its message names the file and why. */
export class PinsFileError extends Error {
  constructor(file: string, why: string) {
    super(`${listedName(file)} holds the pinned programs, and ${why}`);
    this.name = 'PinsFileError';
  }
}

/** The secretless home the wrapper and the commands use. */
export function secretlessHome(home: string = os.homedir()): string {
  return path.join(home, '.secretless-ai');
}

/** A config's path with its directory resolved, so an entry has one key however the directory was reached. */
function configPath(file: string): string {
  try {
    return path.join(fs.realpathSync(path.dirname(file)), path.basename(file));
  } catch {
    return path.resolve(file);
  }
}

function pinKey(entry: PinnedEntry): string {
  return JSON.stringify([configPath(entry.file), entry.projectKey ?? null, entry.server]);
}

function isPin(value: unknown): value is McpPin {
  const pin = value as Partial<McpPin> | null;
  const text = (v: unknown) => typeof v === 'string';
  return !!pin && typeof pin === 'object' && text(pin.file) && text(pin.server) && text(pin.pinnedAt)
    && (pin.projectKey === undefined || text(pin.projectKey))
    && Array.isArray(pin.files) && pin.files.every((f) => text(f?.path) && text(f?.sha256))
    && Array.isArray(pin.packages) && pin.packages.every((p) => text(p?.name) && text(p?.version))
    && pin.files.length + pin.packages.length > 0;
}

/** Every pin, by its entry. Throws PinsFileError where the file is there and cannot be read whole. */
function readPins(dataDir: string): Map<string, McpPin> {
  const file = path.join(dataDir, PINS_FILE);
  const read = readStateFile(file, PINS_READ_LIMIT);
  if (read.state === 'absent') return new Map();
  if (read.state === 'unusable') throw new PinsFileError(file, read.why);
  let pins: unknown;
  try {
    const parsed = JSON.parse(read.text) as { schema?: unknown; pins?: unknown } | null;
    pins = parsed?.schema === 1 ? parsed.pins : undefined;
  } catch {
    pins = undefined;
  }
  if (!Array.isArray(pins) || !pins.every(isPin)) throw new PinsFileError(file, 'it does not hold a list of pins');
  return new Map(pins.map((pin) => [pinKey(pin), pin]));
}

function writePins(dataDir: string, pins: Map<string, McpPin>): void {
  writeStateFile(path.join(dataDir, PINS_FILE), `${JSON.stringify({ schema: 1, pins: [...pins.values()] }, null, 2)}\n`);
}

/** One line for what was pinned: each file, then each package. */
export function programLines(program: Pick<McpProgram, 'files' | 'packages'>): string[] {
  return [
    ...program.files.map((file) => `${listedName(file.path)} ${file.sha256}`),
    ...program.packages.map((pkg) => `${pkg.name}@${pkg.version}`),
  ];
}

/** What differs between a pin and the program the command names now, a line each. Empty when nothing does. */
function pinDifferences(pin: McpPin, now: McpProgram): string[] {
  if (now.unpinnable !== undefined) {
    return [...programLines(pin).map((line) => `pinned: ${line}`), `now: ${now.unpinnable}`];
  }
  const before = programLines(pin);
  const after = programLines(now);
  const lines: string[] = [];
  for (let i = 0; i < Math.max(before.length, after.length); i++) {
    if (before[i] === after[i]) continue;
    lines.push(`pinned: ${before[i] ?? 'nothing'}`, `now: ${after[i] ?? 'nothing'}`);
  }
  return lines;
}

export type PinCheck =
  /** The program is the pinned one. */
  | { pin: 'pinned'; program: McpProgram }
  /** It can be pinned and is not. */
  | { pin: 'unpinned'; program: McpProgram }
  /** The command leaves the program open: `program.unpinnable` says how. */
  | { pin: 'unpinnable'; program: McpProgram; why: string }
  /** It is not the pinned one. `differences` holds paths, hashes, package names and versions. */
  | { pin: 'changed'; program: McpProgram; differences: string[] };

/** The child command of a wrapped entry, and the environment its wrapper has. */
export interface PinnedCommand {
  command: string;
  args: readonly string[];
  env: NodeJS.ProcessEnv;
  /** The directory a relative path is read from, for an entry that belongs to a project. */
  baseDir?: string;
}

/** Compare an entry's program with its pin. Throws PinsFileError. */
export function checkPin(dataDir: string, entry: PinnedEntry, command: PinnedCommand): PinCheck {
  const pin = readPins(dataDir).get(pinKey(entry));
  const program = resolveMcpProgram(command.command, command.args, command);
  if (pin !== undefined) {
    const differences = pinDifferences(pin, program);
    return differences.length === 0 ? { pin: 'pinned', program } : { pin: 'changed', program, differences };
  }
  return program.unpinnable === undefined
    ? { pin: 'unpinned', program }
    : { pin: 'unpinnable', program, why: program.unpinnable };
}

/**
 * Pin an entry to the program its command names now. `replace` says what
 * happens to a pin that differs: 'never' leaves it, 'always' is `mcp-pin`,
 * after the user looked, and 'new-command' is protect-mcp binding an entry
 * again after its command changed: the pin moves to the program the new
 * command names, unless a file of the old pin is still named and its content
 * changed, which a changed command must not hide.
 *
 * The check returned is of the pin that stood before.
 */
export function pinEntry(
  dataDir: string,
  entry: PinnedEntry,
  command: PinnedCommand,
  replace: 'never' | 'new-command' | 'always',
): PinCheck & { written: boolean } {
  const check = checkPin(dataDir, entry, command);
  if (check.pin === 'pinned' || check.program.unpinnable !== undefined) {
    // A new command that cannot be pinned leaves no pin that would stop it.
    if (check.pin === 'changed' && replace === 'new-command') {
      removePins(dataDir, (pin) => pinKey(pin) === pinKey(entry));
      return { pin: 'unpinnable', program: check.program, why: check.program.unpinnable!, written: false };
    }
    return { ...check, written: false };
  }
  const pins = readPins(dataDir);
  const held = pins.get(pinKey(entry));
  if (held !== undefined && replace !== 'always') {
    const sameFileChanged = held.files.some((old) => check.program.files.some((file) => file.path === old.path && file.sha256 !== old.sha256));
    if (replace === 'never' || sameFileChanged) return { ...check, written: false };
  }
  pins.set(pinKey(entry), {
    file: configPath(entry.file),
    ...(entry.projectKey === undefined ? {} : { projectKey: entry.projectKey }),
    server: entry.server,
    files: check.program.files,
    packages: check.program.packages,
    pinnedAt: new Date().toISOString(),
  });
  writePins(dataDir, pins);
  return { ...check, written: true };
}

/** Remove each pin `matches` names. Throws PinsFileError. */
export function removePins(dataDir: string, matches: (pin: McpPin) => boolean): void {
  const pins = readPins(dataDir);
  const kept = new Map([...pins].filter(([, pin]) => !matches(pin)));
  if (kept.size !== pins.size) writePins(dataDir, kept);
}

/** Whether a pin is for an entry of the config `file`. */
export function pinIsIn(pin: McpPin, file: string): boolean {
  return pin.file === configPath(file);
}
