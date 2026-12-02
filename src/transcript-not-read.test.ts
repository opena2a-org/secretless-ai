import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runClean } from './commands/transcript';
import { runStatus, runVerify } from './commands/core';
import { verify } from './verify';
import { status } from './status';
import { cleanTranscripts } from './transcript';

// A transcript file or directory that could not be read, and a symbolic link,
// which is never followed, were skipped without a word: `clean` printed
// "Transcripts are clean" at exit 0, `verify` PASS and `status` the
// "Transcripts clean" row over them, each counting the file as read. Each now
// lists them as not read, with the reason and a Verify command, and `clean`
// and `verify` exit 1.

// Not readable by an owner that bypasses file modes.
const ownerHonoursModes = process.platform !== 'win32' && process.getuid?.() !== 0;
const itModes = ownerHonoursModes ? it : it.skip;
const itLinks = process.platform !== 'win32' ? it : it.skip;

describe('transcript paths that were not read', () => {
  let root: string;
  let projects: string;
  let out: string[];
  const locked: string[] = [];
  const saved = {
    HOME: process.env.HOME,
    USERPROFILE: process.env.USERPROFILE,
    CLAUDE_CONFIG_DIR: process.env.CLAUDE_CONFIG_DIR,
    OPENAI_API_KEY: process.env.OPENAI_API_KEY,
  };

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-transcript-not-read-'));
    process.env.HOME = path.join(root, 'home');
    process.env.USERPROFILE = process.env.HOME;
    process.env.CLAUDE_CONFIG_DIR = path.join(root, 'config');
    // An env var set, so `verify` would pass on what it read.
    process.env.OPENAI_API_KEY = 'set-for-the-test';
    projects = path.join(root, 'config', 'projects', 'p');
    fs.mkdirSync(projects, { recursive: true });
    fs.mkdirSync(path.join(root, 'home'), { recursive: true });
    fs.mkdirSync(path.join(root, 'project'), { recursive: true });
    fs.writeFileSync(path.join(projects, 'ok.jsonl'), '{}\n');
    out = [];
    vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => { out.push(args.join(' ')); });
    vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => { out.push(args.join(' ')); });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    for (const p of locked.splice(0)) fs.chmodSync(p, 0o700);
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(root, { recursive: true, force: true });
  });

  const text = (): string => out.join('\n');
  const lock = (p: string): void => { fs.chmodSync(p, 0o000); locked.push(p); };
  const lockedFile = (): string => {
    const file = path.join(projects, 'locked.jsonl');
    fs.writeFileSync(file, '{}\n');
    lock(file);
    return file;
  };

  itModes('clean --path lists an unreadable transcript, does not count it, and exits 1', async () => {
    const file = lockedFile();
    const code = await runClean(['--dry-run', '--path', projects]);
    expect(code).toBe(1);
    expect(text()).toContain('Scanned: 1 files');
    expect(text()).toContain('Not read: 1 transcript path, so not known to be clean:');
    expect(text()).toContain(`    ${file}: could not be read (EACCES)`);
    expect(text()).toContain(`Verify:   ls -ld ${file}`);
    expect(text()).not.toContain('Transcripts are clean');
    expect(text()).not.toContain('Scanned: 2 files');
  });

  itModes('clean --path of an unreadable transcript file reads nothing and exits 1', async () => {
    const file = lockedFile();
    const code = await runClean(['--dry-run', '--path', file]);
    expect(code).toBe(1);
    expect(text()).toContain('Scanned: 0 files — no transcript was read.');
    expect(text()).toContain(`${file}: could not be read (EACCES)`);
    expect(text()).not.toContain('nothing to report');
  });

  itModes('clean lists a directory it could not list', async () => {
    const dir = path.join(root, 'config', 'projects', 'q');
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, 'hidden.jsonl'), '{}\n');
    lock(dir);
    const code = await runClean(['--dry-run']);
    expect(code).toBe(1);
    expect(text()).toContain(`${dir}: could not be read (EACCES)`);
    expect(text()).not.toContain('Transcripts are clean');
  });

  itLinks('clean lists a symbolic link as not followed', async () => {
    const outside = path.join(root, 'outside');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'elsewhere.jsonl'), '{}\n');
    fs.symlinkSync(outside, path.join(projects, 'linked-dir'));
    fs.symlinkSync(path.join(outside, 'elsewhere.jsonl'), path.join(projects, 'linked.jsonl'));
    // A link to a file that is not a transcript is not one to list.
    fs.writeFileSync(path.join(outside, 'notes.txt'), 'x\n');
    fs.symlinkSync(path.join(outside, 'notes.txt'), path.join(projects, 'notes.txt'));

    const result = cleanTranscripts({ dryRun: true });
    expect(result.filesScanned).toBe(1);
    expect(result.notRead.map((e) => [path.basename(e.path), e.reason]).sort()).toEqual([
      ['linked-dir', 'symbolic link, not followed'],
      ['linked.jsonl', 'symbolic link, not followed'],
    ]);

    const code = await runClean(['--dry-run']);
    expect(code).toBe(1);
    expect(text()).toContain(`${path.join(projects, 'linked.jsonl')}: symbolic link, not followed`);
    expect(text()).not.toContain('Transcripts are clean');
  });

  it('clean still says clean, at exit 0, when every transcript was read', async () => {
    const code = await runClean(['--dry-run']);
    expect(code).toBe(0);
    expect(text()).toContain('No credentials found. Transcripts are clean.');
    expect(text()).not.toContain('Not read:');
  });

  itModes('verify lists an unreadable transcript, does not count it as read, and is no pass', () => {
    const file = lockedFile();
    const result = verify(path.join(root, 'project'));
    expect(result.transcriptsRead).toBe(1);
    expect(result.transcriptsNotRead).toEqual([expect.objectContaining({ path: file, reason: 'could not be read (EACCES)' })]);
    expect(result.passed).toBe(false);

    const code = runVerify(path.join(root, 'project'));
    expect(code).toBe(1);
    expect(text()).toContain('Not read: 1 transcript path, so not known to be clean:');
    expect(text()).toContain(`${file}: could not be read (EACCES)`);
    expect(text()).toContain(`Verify:   ls -ld ${file}`);
    expect(text()).toContain('NOT CHECKED');
    expect(text()).not.toContain('PASS');
  });

  itModes('status lists an unreadable transcript and prints no "Transcripts clean" row', async () => {
    const file = lockedFile();
    const s = await status(path.join(root, 'project'));
    expect(s.transcriptProtection.transcriptFilesScanned).toBe(1);
    expect(s.transcriptProtection.transcriptsNotRead).toEqual([expect.objectContaining({ path: file })]);

    await runStatus(path.join(root, 'project'));
    expect(text()).toContain('1 transcript path not read, so not known to be clean');
    expect(text()).toContain(`${file}: could not be read (EACCES)`);
    expect(text()).toContain(`ls -ld ${file}`);
    expect(text()).not.toContain('Transcripts clean');
  });
});
