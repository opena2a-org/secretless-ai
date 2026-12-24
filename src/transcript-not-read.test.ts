import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runClean } from './commands/transcript';
import { pathOperand } from './commands/core';
import { SecretStore } from './secret-store';
import { LocalBackend } from './backends/local';

// `clean` counted a transcript it could not open as read, passed over a
// directory it could not list and a symbolic link it does not follow without a
// word, and printed "Transcripts are clean" at exit 0 over each of them.

// A mode of 000 keeps nobody out on Windows or for root.
const modesHold = process.platform !== 'win32' && process.getuid?.() !== 0;

describe('clean lists each transcript it could not read and exits 1', () => {
  let home: string;
  let projects: string;
  let project: string;
  let readable: string;
  let out: string[];
  let err: string[];
  let locked: string[];
  const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };

  const cleanLine = JSON.stringify({ role: 'user', content: 'hello' }) + '\n';

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'clean-not-read-'));
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    projects = path.join(home, '.claude', 'projects');
    project = path.join(projects, 'p');
    fs.mkdirSync(project, { recursive: true });
    readable = path.join(project, 'readable.jsonl');
    fs.writeFileSync(readable, cleanLine);
    out = [];
    err = [];
    locked = [];
    vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => { out.push(args.join(' ')); });
    vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => { err.push(args.join(' ')); });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    for (const p of locked) fs.chmodSync(p, 0o700);
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(home, { recursive: true, force: true });
  });

  const lock = (p: string, mode = 0o000): void => {
    fs.chmodSync(p, mode);
    locked.push(p);
  };
  const clean = (...args: string[]): Promise<number> => runClean(args, { now: () => 0 });
  const text = (): string => out.join('\n');
  const shown = (p: string): string => '~' + p.slice(home.length).split(path.sep).join('/');
  /** The two lines an unread path gets: the path with its reason, and a command. */
  const listed = (p: string, reason: string): string =>
    `    ${shown(p)}  ${reason}\n      Verify: ls -ld ${pathOperand(p)}`;

  it.skipIf(!modesHold)('a file that cannot be read is listed and not counted as read', async () => {
    const file = path.join(project, 'locked.jsonl');
    fs.writeFileSync(file, cleanLine);
    lock(file);
    expect(await clean()).toBe(1);
    expect(text()).toContain('Not read: 1 path, so not known to be clean:');
    expect(text()).toContain(listed(file, 'not read (EACCES)'));
    expect(text()).toContain('Scanned: 1 files');
    expect(text()).toContain('No credentials found in the files that were read.');
    expect(text()).not.toContain('Transcripts are clean');
    expect(text()).not.toContain(shown(readable));
  });

  it.skipIf(!modesHold)('a directory that cannot be read is listed', async () => {
    const dir = path.join(projects, 'locked-dir');
    fs.mkdirSync(dir);
    lock(dir);
    expect(await clean()).toBe(1);
    expect(text()).toContain(listed(dir, 'not read (EACCES)'));
    expect(text()).toContain('Scanned: 1 files');
    expect(text()).not.toContain('Transcripts are clean');
  });

  it('a symbolic link to a directory is listed as not followed', async () => {
    const elsewhere = path.join(home, 'elsewhere');
    fs.mkdirSync(elsewhere);
    fs.writeFileSync(path.join(elsewhere, 'other.jsonl'), cleanLine);
    const link = path.join(projects, 'linked');
    fs.symlinkSync(elsewhere, link, process.platform === 'win32' ? 'junction' : 'dir');
    expect(await clean()).toBe(1);
    expect(text()).toContain(listed(link, 'not followed (symbolic link)'));
    expect(text()).toContain('Scanned: 1 files');
    expect(text()).not.toContain('Transcripts are clean');
    expect(text()).not.toContain('other.jsonl');
  });

  it.skipIf(process.platform === 'win32')('a symbolic link to a transcript file is listed as not followed', async () => {
    const target = path.join(home, 'target.jsonl');
    fs.writeFileSync(target, cleanLine);
    const link = path.join(project, 'linked.jsonl');
    fs.symlinkSync(target, link);
    expect(await clean('--last')).toBe(1);
    expect(text()).toContain(listed(link, 'not followed (symbolic link)'));
    expect(text()).not.toContain('Transcripts are clean');
  });

  it.skipIf(!modesHold)('a file whose directory can be listed but not entered is listed', async () => {
    lock(project, 0o400);
    expect(await clean()).toBe(1);
    expect(text()).toContain('Scanned: 0 files — nothing to report.');
    expect(text()).toContain(listed(readable, 'not read (EACCES)'));
  });

  it.skipIf(!modesHold)('--path naming the one file that cannot be read claims nothing about it', async () => {
    lock(readable);
    expect(await clean('--path', readable)).toBe(1);
    expect(text()).toContain('Scanned: 0 files in 0.0s\n  No transcript was read.');
    expect(text()).toContain(listed(readable, 'not read (EACCES)'));
    expect(text()).not.toContain('Transcripts are clean');
  });

  it.skipIf(!modesHold)('a default directory that cannot be reached is listed', async () => {
    lock(path.join(home, '.claude'));
    expect(await clean()).toBe(1);
    expect(text()).toContain('Scanned: 0 files — nothing to report.');
    expect(text()).toContain(listed(projects, 'not read (EACCES)'));
  });

  it.skipIf(!modesHold)('every unread path is listed, under the findings and the lines not read', async () => {
    // Made at run time, for a secret-named variable.
    const value = ['fixture', crypto.randomBytes(8).toString('hex')].join('');
    fs.writeFileSync(readable, [
      JSON.stringify({ content: `export SERVICE_API_KEY=${value}` }),
      JSON.stringify({ content: 'x'.repeat(60_000) }),
    ].join('\n') + '\n');
    const files = Array.from({ length: 12 }, (_, i) => path.join(project, `locked-${i}.jsonl`));
    for (const file of files) {
      fs.writeFileSync(file, cleanLine);
      lock(file);
    }
    const code = await runClean([], {
      now: () => 0,
      createStore: () => new SecretStore({
        backend: new LocalBackend({ storeDir: path.join(home, 'store'), key: 'test-key' }),
        annotationsPath: path.join(home, 'annotations.json'),
      }),
    });
    expect(code).toBe(1);
    expect(text()).toContain('  Scanned:  1 files in 0.0s\n  Found:    1 credential(s) in 1 file(s)\n  Redacted: 1\n');
    expect(text()).toContain('Not read: 1 line longer than');
    expect(text()).toContain('Not read: 12 paths, so not known to be clean:');
    for (const file of files) expect(text()).toContain(listed(file, 'not read (EACCES)'));
    expect(text()).not.toContain(value);
    expect(fs.readFileSync(readable, 'utf-8')).not.toContain(value);
  });

  it('CONTROL: with every transcript readable the output is what it was', async () => {
    expect(await clean()).toBe(0);
    expect(out).toEqual([
      '\n  Scanning Claude Code transcripts...\n',
      '  Scanned: 1 files in 0.0s',
      '  No credentials found. Transcripts are clean.\n',
    ]);
    expect(err).toEqual([]);
  });

  it('CONTROL: no transcript directory at all is still 0 files at exit 0', async () => {
    fs.rmSync(path.join(home, '.claude'), { recursive: true });
    expect(await clean()).toBe(0);
    expect(out).toEqual([
      '\n  Scanning Claude Code transcripts...\n',
      '  Scanned: 0 files — nothing to report.\n',
    ]);
    expect(err).toEqual([]);
  });
});
