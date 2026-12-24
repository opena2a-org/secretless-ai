import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { pathOperand } from './commands/core';
import { CREDENTIAL_PATTERNS } from './patterns';

/**
 * `verify` and `status` counted a transcript they could not open as read, and
 * passed over a directory they could not list and a symbolic link they do not
 * follow. `verify` then printed PASS at exit 0, and `status` printed
 * `Transcripts clean`, over files nobody read. `clean` lists each of them
 * (transcript-not-read.test.ts); these hold the other two commands to the same
 * list.
 *
 * Spawns the built entry point (`dist/cli.js`), so the assertions are on what a
 * user sees. `npm test` builds first.
 */

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');

// A mode of 000 keeps nobody out on Windows or for root. The symbolic link
// cases hold everywhere a link can be made.
const modesHold = process.platform !== 'win32' && process.getuid?.() !== 0;
const linksHold = process.platform !== 'win32';

describe('verify and status report a transcript that could not be read', () => {
  let home: string;
  let projectDir: string;
  let transcripts: string;
  let readable: string;
  let locked: string[];

  const cleanLine = JSON.stringify({ role: 'user', content: 'hello' }) + '\n';

  beforeEach(() => {
    home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'verify-not-read-')));
    projectDir = path.join(home, 'work');
    transcripts = path.join(home, '.claude', 'projects', 'p');
    fs.mkdirSync(projectDir);
    fs.mkdirSync(transcripts, { recursive: true });
    readable = path.join(transcripts, 'readable.jsonl');
    fs.writeFileSync(readable, cleanLine);
    locked = [];
  });

  afterEach(() => {
    for (const p of locked) fs.chmodSync(p, 0o700);
    fs.rmSync(home, { recursive: true, force: true });
  });

  function run(...args: string[]): { code: number | null; out: string; err: string } {
    const env: NodeJS.ProcessEnv = { ...process.env };
    // Only the key set below is set, whatever the shell running the suite holds.
    for (const pattern of CREDENTIAL_PATTERNS) delete env[pattern.envPrefix];
    for (const name of ['CLAUDE_CONFIG_DIR', 'SECRETLESS_CLI_PREFIX', 'FORCE_COLOR']) delete env[name];
    const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
      encoding: 'utf-8',
      cwd: projectDir,
      env: {
        ...env,
        HOME: home,
        USERPROFILE: home,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        SECRETLESS_OS_KEYCHAIN: 'off',
        // Made at run time: `verify` passes only when a known key is set.
        ANTHROPIC_API_KEY: ['fixture', crypto.randomBytes(8).toString('hex')].join(''),
      },
    });
    return { code: res.status, out: res.stdout, err: res.stderr };
  }

  /** A transcript whose mode keeps it from being read. */
  function lockedFile(name = 'locked.jsonl'): string {
    const file = path.join(transcripts, name);
    fs.writeFileSync(file, cleanLine);
    fs.chmodSync(file, 0o000);
    locked.push(file);
    return file;
  }

  /** A transcript that is a symbolic link, which is not followed. */
  function linkedFile(): string {
    const target = path.join(home, 'target.jsonl');
    fs.writeFileSync(target, cleanLine);
    const link = path.join(transcripts, 'linked.jsonl');
    fs.symlinkSync(target, link);
    return link;
  }

  /** The block `clean` prints for one unread path. */
  const block = (p: string, reason: string): string => [
    '  Not read: 1 path, so not known to be clean:',
    `    ~${p.slice(home.length)}  ${reason}`,
    `      Verify: ls -ld ${pathOperand(p)}`,
    '',
  ].join('\n');

  const cases = [
    { name: 'a file that cannot be opened', holds: modesHold, make: () => lockedFile(), state: 'not read', reason: 'EACCES' },
    { name: 'a symbolic link', holds: linksHold, make: () => linkedFile(), state: 'not followed', reason: 'symbolic link' },
  ];

  for (const { name, holds, make, state, reason } of cases) {
    it.skipIf(!holds)(`verify names ${name} as clean does, does not pass, and exits 1`, () => {
      const file = make();
      const { code, out } = run('verify');
      const expected = block(file, `${state} (${reason})`);
      expect(out).toContain(expected);
      expect(run('clean', '--dry-run').out).toContain(expected);
      expect(out).toContain('files read: 1 recent transcript\n');
      expect(out).toContain('  NOT CHECKED No credentials found in what was read, but 1 transcript path was not read, so this is not a pass.\n');
      expect(out).not.toContain('PASS');
      expect(out).not.toContain('No credentials found in AI context or transcripts');
      expect(code).toBe(1);
    });

    it.skipIf(!holds)(`status counts ${name} and does not call the transcripts clean`, () => {
      const before = run('status');
      const file = make();
      const { code, out } = run('status');
      expect(out).toMatch(/⚠ 1 transcript path was not read, so not known to be clean +→ secretless-ai clean --dry-run\n/);
      expect(out).toContain('✓ No credentials in the 1 recent transcript that was read');
      expect(out).not.toContain('Transcripts clean');
      expect(before.code).toBe(0);
      expect(code).toBe(before.code);

      const json = run('status', '--json');
      expect(json.code).toBe(0);
      expect(JSON.parse(json.out).transcriptProtection).toMatchObject({
        transcriptFilesScanned: 1,
        transcriptSecretsFound: 0,
        transcriptsNotRead: [{ path: file, state, reason }],
      });
    });
  }

  it.skipIf(!modesHold)('with no transcript read at all, neither command says there was none or that it was clean', () => {
    fs.rmSync(readable);
    const files = [lockedFile('a.jsonl'), lockedFile('b.jsonl')];
    const verify = run('verify');
    expect(verify.code).toBe(1);
    expect(verify.out).toContain('files read: none\n');
    expect(verify.out).toContain('  Not read: 2 paths, so not known to be clean:\n');
    for (const file of files) expect(verify.out).toContain(`ls -ld ${pathOperand(file)}\n`);
    expect(verify.out).toContain('2 transcript paths were not read');

    const status = run('status');
    expect(status.code).toBe(0);
    expect(status.out).toContain('⚠ 2 transcript paths were not read, so not known to be clean');
    expect(status.out).not.toContain('No credentials in the');
    expect(status.out).not.toContain('Transcripts clean');
  });

  it.skipIf(!linksHold)('status still says it read only a sample when it also met an unread path', () => {
    for (let i = 0; i < 5; i++) fs.writeFileSync(path.join(transcripts, `more-${i}.jsonl`), cleanLine);
    linkedFile();
    const { out } = run('status');
    expect(out).toContain('✓ No credentials in the 3 recent transcripts that were read (6 found; the rest were not read)');
    expect(out).toContain('⚠ 1 transcript path was not read, so not known to be clean');
  });

  it.skipIf(!linksHold)('a credential in the transcript that was read is still the finding, beside the unread path', () => {
    const value = ['fixture', crypto.randomBytes(8).toString('hex')].join('');
    fs.writeFileSync(readable, JSON.stringify({ content: `export SERVICE_API_KEY=${value}` }) + '\n');
    const file = linkedFile();
    const verify = run('verify');
    expect(verify.code).toBe(1);
    expect(verify.out).toContain('FAIL Credentials found in AI context or transcripts.');
    expect(verify.out).toContain(block(file, 'not followed (symbolic link)'));
    expect(verify.out).not.toContain(value);

    const status = run('status');
    expect(status.code).toBe(0);
    expect(status.out).toContain('⚠ 1 credential in the 1 recent transcript that was read');
    expect(status.out).toContain('⚠ 1 transcript path was not read, so not known to be clean');
  });

  it('verify takes no --json, so the text is its only report', () => {
    const { code, out } = run('verify', '--json');
    expect(code).toBe(2);
    expect(out).toBe('');
  });

  it('CONTROL: with every transcript readable, verify and status print and exit as before', () => {
    const verify = run('verify');
    expect(verify.code).toBe(0);
    expect(verify.err).toBe('');
    expect(verify.out).toContain('files read: 1 recent transcript\n');
    expect(verify.out).toMatch(new RegExp([
      '  AI context: clean \\(no credentials found\\)',
      '',
      '  PASS Secrets accessible via env vars, hidden from AI context \\(source files: run secretless-ai scan\\)\\.',
      '',
      '$',
    ].join('\n')));
    expect(verify.out).not.toMatch(/not read/i);

    const status = run('status');
    expect(status.code).toBe(0);
    expect(status.out).toContain('✓ Transcripts clean (1 file scanned)\n');
    expect(status.out).not.toMatch(/not read/i);

    const json = run('status', '--json');
    expect(json.code).toBe(0);
    const tp = JSON.parse(json.out).transcriptProtection;
    expect(tp).toMatchObject({ transcriptFiles: 1, transcriptFilesScanned: 1, transcriptSecretsFound: 0 });
    expect(tp).not.toHaveProperty('transcriptsNotRead');
  });

  it('CONTROL: with no transcript at all, verify still says none was found', () => {
    fs.rmSync(path.join(home, '.claude'), { recursive: true });
    const verify = run('verify');
    expect(verify.code).toBe(0);
    expect(verify.out).toContain('files read: none (no AI context file or transcript found)\n');
    expect(run('status').out).not.toContain('ranscripts clean');
  });
});
