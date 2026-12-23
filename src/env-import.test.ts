import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { parseEnvFile, importEnvFile, detectEnvFiles } from './env-import';
import { runImport } from './commands/env-run';
import { LocalBackend } from './backends/local';
import { SecretStore } from './secret-store';

// `import --detect` makes its own store. The one it gets here is an encrypted
// file in a temporary directory, so no test writes to the machine's store.
const detectStore = vi.hoisted(() => ({ dir: '' }));

vi.mock('./backends/factory', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./backends/factory')>();
  const local = await vi.importActual<typeof import('./backends/local')>('./backends/local');
  return {
    ...actual,
    createBackend: () => new local.LocalBackend({ storeDir: detectStore.dir, key: 'env-import-test' }),
  };
});

describe('parseEnvFile', () => {
  it('parses basic KEY=VALUE pairs', () => {
    const entries = parseEnvFile('FOO=bar\nBAZ=qux');
    expect(entries).toEqual([
      { name: 'FOO', value: 'bar' },
      { name: 'BAZ', value: 'qux' },
    ]);
  });

  it('handles double-quoted values', () => {
    const entries = parseEnvFile('KEY="hello world"');
    expect(entries).toEqual([{ name: 'KEY', value: 'hello world' }]);
  });

  it('handles single-quoted values', () => {
    const entries = parseEnvFile("KEY='hello world'");
    expect(entries).toEqual([{ name: 'KEY', value: 'hello world' }]);
  });

  it('strips export prefix', () => {
    const entries = parseEnvFile('export MY_VAR=value');
    expect(entries).toEqual([{ name: 'MY_VAR', value: 'value' }]);
  });

  it('skips comments and blank lines', () => {
    const content = `
# This is a comment
KEY1=val1

# Another comment
KEY2=val2
`;
    const entries = parseEnvFile(content);
    expect(entries).toEqual([
      { name: 'KEY1', value: 'val1' },
      { name: 'KEY2', value: 'val2' },
    ]);
  });

  it('handles values with = signs', () => {
    const entries = parseEnvFile('DATABASE_URL=postgres://user:pass@host/db?ssl=true');
    expect(entries).toEqual([{
      name: 'DATABASE_URL',
      value: 'postgres://user:pass@host/db?ssl=true',
    }]);
  });

  it('handles empty values', () => {
    const entries = parseEnvFile('EMPTY=');
    expect(entries).toEqual([{ name: 'EMPTY', value: '' }]);
  });

  it('strips inline comments for unquoted values', () => {
    const entries = parseEnvFile('KEY=value # this is a comment');
    expect(entries).toEqual([{ name: 'KEY', value: 'value' }]);
  });

  it('skips lines without = sign', () => {
    const entries = parseEnvFile('NOT_A_PAIR\nKEY=val');
    expect(entries).toEqual([{ name: 'KEY', value: 'val' }]);
  });
});

describe('importEnvFile', () => {
  let tmpDir: string;
  let backend: LocalBackend;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-import-test-'));
    backend = new LocalBackend({ storeDir: tmpDir, key: 'test-key' });
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('imports secrets from .env file', async () => {
    const envPath = path.join(tmpDir, '.env');
    fs.writeFileSync(envPath, 'API_KEY=secret123\nDB_URL=postgres://localhost/db\n');

    const result = await importEnvFile(envPath, { backend });
    expect(result.imported).toBe(2);
    expect(result.entries).toEqual(['API_KEY', 'DB_URL']);

    const store = new SecretStore({ backend });
    expect(await store.getSecret('API_KEY')).toBe('secret123');
    expect(await store.getSecret('DB_URL')).toBe('postgres://localhost/db');
  });

  it('skips invalid secret names', async () => {
    const envPath = path.join(tmpDir, '.env');
    fs.writeFileSync(envPath, 'VALID_KEY=ok\nINVALID KEY=bad\n');

    const result = await importEnvFile(envPath, { backend });
    expect(result.imported).toBe(1);
    expect(result.skipped).toBe(1);
  });
});

describe('detectEnvFiles', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-detect-test-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('finds existing .env files', () => {
    fs.writeFileSync(path.join(tmpDir, '.env'), 'KEY=val');
    fs.writeFileSync(path.join(tmpDir, '.env.local'), 'KEY=val');

    const found = detectEnvFiles(tmpDir);
    expect(found).toHaveLength(2);
    expect(found[0]).toBe(path.join(tmpDir, '.env'));
    expect(found[1]).toBe(path.join(tmpDir, '.env.local'));
  });

  it('returns empty array when no .env files exist', () => {
    const found = detectEnvFiles(tmpDir);
    expect(found).toEqual([]);
  });
});

describe('import --detect next step for the plain-text file', () => {
  let projectDir: string;
  let storeDir: string;

  beforeEach(() => {
    projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-detect-step-'));
    storeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-detect-store-'));
    detectStore.dir = storeDir;
    vi.spyOn(process, 'cwd').mockReturnValue(projectDir);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(projectDir, { recursive: true, force: true });
    fs.rmSync(storeDir, { recursive: true, force: true });
  });

  /** What `import --detect` prints in `projectDir`, one printed line per entry. */
  async function detectOutput(): Promise<string[]> {
    const lines: string[] = [];
    const print = (...args: unknown[]): void => { lines.push(...args.map(String).join(' ').split('\n')); };
    vi.spyOn(console, 'log').mockImplementation(print);
    vi.spyOn(console, 'error').mockImplementation(print);
    expect(await runImport(['--detect'])).toBe(0);
    return lines;
  }

  const step = (lines: string[]): string[] => lines.filter((line) => /next step|plain text/i.test(line));

  it('names the file, says its values are still in plain text and gives the run command', async () => {
    fs.writeFileSync(path.join(projectDir, '.env'), 'GREETING=marmalade\n');

    const lines = await detectOutput();
    expect(lines).toContain('  .env: 1 imported');
    expect(step(lines)).toEqual(['  Next step: .env still holds the imported values in plain text.']);
    const at = lines.indexOf(step(lines)[0]);
    expect(at).toBeGreaterThan(lines.indexOf('  Total: 1 secret(s) imported.'));
    expect(lines[at + 1]).toContain('delete the imported lines from .env');
    expect(lines[at + 2]).toMatch(/ run -- <command>$/);
    // The value is stored, left in the file, and not printed.
    expect(lines.join('\n')).not.toContain('marmalade');
    expect(fs.readFileSync(path.join(projectDir, '.env'), 'utf-8')).toBe('GREETING=marmalade\n');
    expect(await new SecretStore().getSecret('GREETING')).toBe('marmalade');
  });

  it('prints no such step when the file holds no importable entry', async () => {
    fs.writeFileSync(path.join(projectDir, '.env'), '# nothing to import\n\n');

    const lines = await detectOutput();
    expect(lines).toContain('  .env: 0 imported');
    expect(lines).toContain('  Total: 0 secret(s) imported.');
    expect(step(lines)).toEqual([]);
    expect(lines.join('\n')).not.toContain('run --');
  });

  it('names only the files an entry was imported from', async () => {
    fs.writeFileSync(path.join(projectDir, '.env'), '# nothing to import\n');
    fs.writeFileSync(path.join(projectDir, '.env.local'), 'GREETING=marmalade\n');
    fs.writeFileSync(path.join(projectDir, '.env.staging'), 'FAREWELL=custard\n');

    const lines = await detectOutput();
    expect(step(lines)).toEqual(['  Next step: .env.local and .env.staging still hold the imported values in plain text.']);
    expect(lines[lines.indexOf(step(lines)[0]) + 1]).toContain('delete the imported lines from each file');
    expect(lines.join('\n')).not.toMatch(/marmalade|custard/);
  });
});
