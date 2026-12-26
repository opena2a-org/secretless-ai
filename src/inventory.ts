/**
 * The skills and instruction files the assistants in assistants.ts load for
 * one project and one home directory: each file's path, hash, and whether it
 * changed since the last listing.
 *
 * Files are read to hash them and for nothing else: no content is kept,
 * printed or sent. The hashes of the listing are written to
 * `instruction-files.json` in the secretless home, which the next listing is
 * compared with.
 */

import * as fs from 'fs';
import * as path from 'path';
import { assistants } from './assistants';
import type { AssistantFiles, AssistantId, FileScope } from './assistants';
import { fileErrorCode, hashFile, readStateFile, writeStateFile } from './file-hash';

export const INVENTORY_FILE = 'instruction-files.json';

/** The most bytes of the last listing read, and the most projects kept in it. */
const STATE_READ_LIMIT = 32 * 1024 * 1024;
const PROJECTS_KEPT = 200;

/** The most files listed, and how far below a location a file is looked for. */
export const INVENTORY_MAX_FILES = 5000;
const MAX_DEPTH = 8;

export type InventoryKind = 'skill' | 'instructions';

/**
 * Against the last listing: 'new' was not in it, 'removed' was and is gone.
 * 'not-compared': the last listing could not be read. 'unreadable': the file
 * is there and could not be hashed.
 */
export type InventoryChange = 'new' | 'changed' | 'unchanged' | 'removed' | 'not-compared' | 'unreadable';

export interface InventoryItem {
  path: string;
  /** Null for a file last seen in an earlier listing. */
  kind: InventoryKind | null;
  scope: FileScope;
  /** The assistants that load it. */
  assistants: AssistantId[];
  /** Null for a file that is gone or could not be read. */
  sha256: string | null;
  change: InventoryChange;
  /** Why the file could not be read. */
  reason?: string;
}

export interface Inventory {
  schema: 1;
  project: string;
  home: string;
  /** When this project was last listed, or null when it was not. */
  lastListed: string | null;
  files: InventoryItem[];
  /** What was not listed, or not recorded, and why. A listing with one of these is not whole. */
  problems: string[];
}

interface Listed {
  listedAt: string;
  files: Record<string, string>;
}

interface InventoryState {
  schema: 1;
  home: Listed | null;
  projects: Record<string, Listed>;
}

class Walk {
  readonly items = new Map<string, InventoryItem>();
  readonly problems: string[] = [];
  private full = false;

  add(file: string, kind: InventoryKind, scope: FileScope, assistant: AssistantId): void {
    const known = this.items.get(file);
    if (known) {
      if (!known.assistants.includes(assistant)) known.assistants.push(assistant);
      return;
    }
    if (this.items.size >= INVENTORY_MAX_FILES) {
      if (!this.full) this.problems.push(`more than ${INVENTORY_MAX_FILES} files were found, and the rest are not listed`);
      this.full = true;
      return;
    }
    const hash = hashFile(file);
    this.items.set(file, {
      path: file,
      kind,
      scope,
      assistants: [assistant],
      ...('sha256' in hash
        ? { sha256: hash.sha256, change: 'new' as const }
        : { sha256: null, change: 'unreadable' as const, reason: hash.error }),
    });
  }

  /** What is at `at`, through links: a skill is often a link to a shared copy. */
  private kindOf(at: string): 'file' | 'directory' | 'absent' {
    try {
      const stat = fs.statSync(at);
      return stat.isDirectory() ? 'directory' : stat.isFile() ? 'file' : 'absent';
    } catch (err) {
      const code = fileErrorCode(err);
      if (code !== 'ENOENT' && code !== 'ENOTDIR') this.problem(`${at} could not be read (${code})`);
      return 'absent';
    }
  }

  private problem(line: string): void {
    if (!this.problems.includes(line)) this.problems.push(line);
  }

  private names(dir: string): string[] {
    try {
      return fs.readdirSync(dir).sort();
    } catch (err) {
      this.problem(`${dir} could not be read (${fileErrorCode(err)})`);
      return [];
    }
  }

  /** Every file under `dir`. `above` holds the resolved directories on the way, so a link to one of them ends there. */
  private *under(dir: string, depth = 0, above: readonly string[] = []): Generator<string> {
    if (this.full) return;
    if (depth > MAX_DEPTH) {
      this.problem(`${dir} is more than ${MAX_DEPTH} directories down, and was not listed`);
      return;
    }
    let real: string;
    try {
      real = fs.realpathSync(dir);
    } catch {
      return;
    }
    if (above.includes(real)) return;
    for (const name of this.names(dir)) {
      if (name === '.git') continue;
      const at = path.join(dir, name);
      const kind = this.kindOf(at);
      if (kind === 'file') yield at;
      else if (kind === 'directory') yield* this.under(at, depth + 1, [...above, real]);
    }
  }

  /** The files of one location below `dir`. */
  look(dir: string, files: AssistantFiles, kind: InventoryKind, assistant: AssistantId): void {
    const at = path.join(dir, ...files.path.split('/'));
    const there = this.kindOf(at);
    if (files.form === 'file') {
      if (there === 'file') this.add(at, kind, files.scope, assistant);
      return;
    }
    if (there !== 'directory') return;
    if (files.form === 'tree') {
      for (const file of this.under(at)) {
        if (files.suffixes?.some((suffix) => file.endsWith(suffix))) this.add(file, kind, files.scope, assistant);
      }
      return;
    }
    for (const name of this.names(at)) {
      const skill = path.join(at, name);
      if (this.kindOf(path.join(skill, 'SKILL.md')) !== 'file') continue;
      for (const file of this.under(skill)) this.add(file, kind, files.scope, assistant);
    }
  }
}

/** The project directory, then the directories above it that a location is also looked for in. */
function directories(project: string, upward: AssistantFiles['upward']): string[] {
  if (upward === undefined) return [project];
  const all: string[] = [];
  for (let dir = project; ; dir = path.dirname(dir)) {
    all.push(dir);
    if (upward === 'repository' && fs.existsSync(path.join(dir, '.git'))) return all;
    if (path.dirname(dir) === dir) return upward === 'root' ? all : [project];
  }
}

function isListed(value: unknown): value is Listed {
  const listed = value as Partial<Listed> | null;
  return !!listed && typeof listed === 'object' && typeof listed.listedAt === 'string'
    && !!listed.files && typeof listed.files === 'object' && Object.values(listed.files).every((hash) => typeof hash === 'string');
}

/** The last listing, or why it could not be read. */
function readState(file: string): InventoryState | { why: string } {
  const read = readStateFile(file, STATE_READ_LIMIT);
  if (read.state === 'absent') return { schema: 1, home: null, projects: {} };
  if (read.state === 'unusable') return { why: read.why };
  try {
    const state = JSON.parse(read.text) as InventoryState | null;
    if (state?.schema === 1 && (state.home === null || isListed(state.home))
      && !!state.projects && typeof state.projects === 'object' && Object.values(state.projects).every(isListed)) return state;
  } catch {
    // Said below.
  }
  return { why: 'it does not hold a listing' };
}

/** Compare the files of one scope with the last listing of it, and add the ones that are gone. */
function compare(items: Map<string, InventoryItem>, scope: FileScope, last: Listed | null | undefined): void {
  for (const item of items.values()) {
    if (item.scope !== scope || item.sha256 === null) continue;
    const before = last && Object.prototype.hasOwnProperty.call(last.files, item.path) ? last.files[item.path] : undefined;
    item.change = before === undefined ? 'new' : before === item.sha256 ? 'unchanged' : 'changed';
  }
  for (const file of Object.keys(last?.files ?? {})) {
    if (!items.has(file)) items.set(file, { path: file, kind: null, scope, assistants: [], sha256: null, change: 'removed' });
  }
}

/** List the files, compare them with the last listing, and record this one in `dataDir`. */
export function takeInventory(options: { project: string; home: string; dataDir: string }): Inventory {
  const { project, home, dataDir } = options;
  const walk = new Walk();
  for (const assistant of assistants()) {
    for (const [kind, locations] of [['skill', assistant.skills], ['instructions', assistant.instructions]] as const) {
      for (const location of locations) {
        for (const dir of location.scope === 'home' ? [home] : directories(project, location.upward)) {
          walk.look(dir, location, kind, assistant.id);
        }
      }
    }
  }

  const stateFile = path.join(dataDir, INVENTORY_FILE);
  const state = readState(stateFile);
  const { items, problems } = walk;
  let lastListed: string | null = null;
  if ('why' in state) {
    // Left as it is: writing over it would hide what it held.
    problems.push(`the last listing, ${stateFile}, was not compared: ${state.why}. Remove it to start a new one`);
    for (const item of items.values()) if (item.sha256 !== null) item.change = 'not-compared';
  } else {
    lastListed = Object.prototype.hasOwnProperty.call(state.projects, project) ? state.projects[project].listedAt : null;
    // A listing that is not whole does not say that a file is gone.
    const whole = problems.length === 0;
    compare(items, 'home', state.home);
    compare(items, 'project', lastListed === null ? null : state.projects[project]);
    if (!whole) for (const [file, item] of items) if (item.change === 'removed') items.delete(file);
    try {
      record(stateFile, state, project, items, whole);
    } catch (err) {
      problems.push(`this listing could not be recorded in ${stateFile} (${fileErrorCode(err)}), so the next one is compared with an earlier one`);
    }
  }
  const files = [...items.values()].sort((a, b) => (a.scope === b.scope ? (a.path < b.path ? -1 : 1) : a.scope === 'project' ? -1 : 1));
  return { schema: 1, project, home, lastListed, files, problems };
}

/** Write this listing over the last one of the project and the home. Files that could not be read keep their last hash. */
function record(stateFile: string, state: InventoryState, project: string, items: Map<string, InventoryItem>, whole: boolean): void {
  const listedAt = new Date().toISOString();
  const of = (scope: FileScope, last: Listed | null | undefined): Listed => {
    const files: Record<string, string> = {};
    for (const [file, hash] of Object.entries(last?.files ?? {})) {
      if (!whole || items.get(file)?.change === 'unreadable') files[file] = hash;
    }
    for (const item of items.values()) if (item.scope === scope && item.sha256 !== null) files[item.path] = item.sha256;
    return { listedAt, files };
  };
  const last = Object.prototype.hasOwnProperty.call(state.projects, project) ? state.projects[project] : null;
  const projects = Object.entries({ ...state.projects, [project]: of('project', last) })
    .sort(([, a], [, b]) => (a.listedAt < b.listedAt ? 1 : -1))
    .slice(0, PROJECTS_KEPT);
  writeStateFile(stateFile, `${JSON.stringify({ schema: 1, home: of('home', state.home), projects: Object.fromEntries(projects) })}\n`);
}
