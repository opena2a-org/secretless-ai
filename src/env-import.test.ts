import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { parseEnvFile, importEnvFile, detectEnvFiles } from './env-import';
import { LocalBackend } from './backends/local';
import { SecretStore } from './secret-store';
import { runImport } from './commands/env-run';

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

describe('import --detect and placeholder values', () => {
  let root: string;
  let project: string;
  let originalHome: string | undefined;
  let output: string[];

  beforeEach(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-detect-placeholder-')));
    project = path.join(root, 'project');
    fs.mkdirSync(project);
    // The store the command writes to: the encrypted file under a HOME of its own.
    originalHome = process.env.HOME;
    process.env.HOME = path.join(root, 'home');
    const configDir = path.join(root, 'home', '.secretless-ai');
    fs.mkdirSync(configDir, { recursive: true });
    fs.writeFileSync(path.join(configDir, 'config.json'), JSON.stringify({ backend: 'local' }));
    vi.spyOn(process, 'cwd').mockReturnValue(project);
    output = [];
    const line = (...args: unknown[]): void => { output.push(args.map(String).join(' ')); };
    vi.spyOn(console, 'log').mockImplementation(line);
    vi.spyOn(console, 'error').mockImplementation(line);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    if (originalHome === undefined) delete process.env.HOME;
    else process.env.HOME = originalHome;
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('skips an entry whose value is a placeholder, names it, and imports the other', async () => {
    fs.writeFileSync(path.join(project, '.env'), 'MAPS_SETTING=PLACEHOLDER_KEY\nHARBOR_NAME=lantern\n');

    expect(await runImport(['--detect'])).toBe(0);

    const store = new SecretStore();
    expect(await store.getSecret('HARBOR_NAME')).toBe('lantern');
    expect(await store.getSecret('MAPS_SETTING')).toBeUndefined();
    expect(await store.listSecrets()).toEqual(['HARBOR_NAME']);

    const text = output.join('\n');
    expect(text).toContain('.env: 1 imported');
    expect(text).toContain('MAPS_SETTING: skipped — placeholder value');
    expect(text).toContain('Total: 1 secret(s) imported.');
    // A skipped entry is named; neither value is printed.
    expect(text).not.toContain('PLACEHOLDER_KEY');
    expect(text).not.toContain('lantern');
    expect(text).not.toContain('HARBOR_NAME');
  });

  it('skips the placeholders a template file holds, in every file found', async () => {
    fs.writeFileSync(path.join(project, '.env'), 'STORE_ADDRESS=your-database-connection-string\n');
    fs.writeFileSync(path.join(project, '.env.local'), 'MODEL_ACCESS=your_openai_api_key\nHARBOR_NAME=lantern\n');

    expect(await runImport(['--detect'])).toBe(0);

    const store = new SecretStore();
    expect(await store.listSecrets()).toEqual(['HARBOR_NAME']);
    const text = output.join('\n');
    expect(text).toContain('.env: 0 imported');
    expect(text).toContain('STORE_ADDRESS: skipped — placeholder value');
    expect(text).toContain('.env.local: 1 imported');
    expect(text).toContain('MODEL_ACCESS: skipped — placeholder value');
    expect(text).not.toContain('your');
  });

  it('import <file> stores every entry, as before', async () => {
    const file = path.join(project, 'team.env');
    fs.writeFileSync(file, 'MAPS_SETTING=PLACEHOLDER_KEY\nHARBOR_NAME=lantern\n');

    expect(await runImport([file])).toBe(0);

    const store = new SecretStore();
    expect(await store.getSecret('MAPS_SETTING')).toBe('PLACEHOLDER_KEY');
    expect(await store.getSecret('HARBOR_NAME')).toBe('lantern');
    expect(output.join('\n')).not.toContain('skipped');
  });
});
