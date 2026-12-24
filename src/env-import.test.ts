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

  // A value no file's entry can be stored with: an escape character in it.
  const unstorable = ['cus', 'tard'].join(String.fromCharCode(27));
  /** The lines of the step, from `Next step:` to the blank line that ends it. */
  const wholeStep = (lines: string[]): string[] => {
    const from = lines.findIndex((line) => line.startsWith('  Next step:'));
    if (from === -1) return [];
    const blank = lines.indexOf('', from);
    return lines.slice(from, blank === -1 ? lines.length : blank);
  };

  it('says to keep the line whose value a later file replaced in the store', async () => {
    fs.writeFileSync(path.join(projectDir, '.env'), 'GREETING=marmalade\nCOLOUR=teal\n');
    fs.writeFileSync(path.join(projectDir, '.env.production'), 'GREETING=custard\n');

    const lines = await detectOutput();
    // One value per name: the later file's.
    expect(await new SecretStore().getSecret('GREETING')).toBe('custard');
    expect(wholeStep(lines)).toEqual([
      '  Next step: .env and .env.production still hold the imported values in plain text.',
      '  These lines hold values that are not in the store. Keep them:',
      '    .env: GREETING (the store holds the value from .env.production)',
      '  Start the app with the stored secrets, and once it runs, delete the other imported lines from each file:',
      expect.stringMatching(/ run -- <command>$/),
      expect.stringMatching(/^  To store a kept value too, give it a name of its own: .* secret set <NAME>$/),
    ]);
    expect(lines.join('\n')).not.toMatch(/marmalade|custard|teal/);
  });

  it('says to delete the lines of every file when a shared name has the same value in each', async () => {
    fs.writeFileSync(path.join(projectDir, '.env'), 'GREETING=marmalade\n');
    fs.writeFileSync(path.join(projectDir, '.env.local'), 'GREETING=marmalade\n');

    const lines = await detectOutput();
    expect(wholeStep(lines)).toEqual([
      '  Next step: .env and .env.local still hold the imported values in plain text.',
      '  Start the app with the stored secrets, and once it runs, delete the imported lines from each file:',
      expect.stringMatching(/ run -- <command>$/),
    ]);
  });

  it('says to keep the lines of a name one file gives two values', async () => {
    fs.writeFileSync(path.join(projectDir, '.env'), 'GREETING=marmalade\nGREETING=custard\n');

    const lines = await detectOutput();
    expect(await new SecretStore().getSecret('GREETING')).toBe('custard');
    expect(wholeStep(lines).slice(0, 4)).toEqual([
      '  Next step: .env still holds the imported values in plain text.',
      '  These lines hold values that are not in the store. Keep them:',
      '    .env: GREETING (.env has it more than once, and the store holds the last value)',
      '  Start the app with the stored secrets, and once it runs, delete the other imported lines from .env:',
    ]);
  });

  it('names a file that stopped at an entry after storing earlier ones, and says which lines to keep', async () => {
    fs.writeFileSync(path.join(projectDir, '.env'), `GREETING=marmalade\nFAREWELL=${unstorable}\nCOLOUR=teal\n`);
    fs.writeFileSync(path.join(projectDir, '.env.local'), 'SHAPE=oval\n');

    const lines = await detectOutput();
    // The entry before the refused one is in the store; the ones from it on are not.
    const store = new SecretStore();
    expect(await store.getSecret('GREETING')).toBe('marmalade');
    expect(await store.getSecret('FAREWELL')).toBeUndefined();
    expect(await store.getSecret('COLOUR')).toBeUndefined();
    expect(lines).toContain('  .env: 1 imported before the error');
    expect(lines).toContain('  Total: 2 secret(s) imported.');
    expect(wholeStep(lines).slice(0, 4)).toEqual([
      '  Next step: .env and .env.local still hold the imported values in plain text.',
      '  These lines hold values that are not in the store. Keep them:',
      '    .env: FAREWELL and every entry after it (the import of .env stopped there)',
      '  Start the app with the stored secrets, and once it runs, delete the other imported lines from each file:',
    ]);
    expect(lines.join('\n')).not.toMatch(/marmalade|tard|teal|oval/);
  });

  it('`import <file>` that stops part-way says what was stored and which lines to keep', async () => {
    const file = path.join(projectDir, '.env');
    fs.writeFileSync(file, `GREETING=marmalade\nFAREWELL=${unstorable}\nCOLOUR=teal\n`);

    const lines: string[] = [];
    const print = (...args: unknown[]): void => { lines.push(...args.map(String).join(' ').split('\n')); };
    vi.spyOn(console, 'log').mockImplementation(print);
    vi.spyOn(console, 'error').mockImplementation(print);
    expect(await runImport([file])).toBe(1);

    expect(await new SecretStore().getSecret('GREETING')).toBe('marmalade');
    expect(lines).toContain('  Stored from .env before the error: GREETING');
    expect(lines).toContain('  Not stored: FAREWELL and every entry after it. Keep those lines in .env.');
    expect(lines.join('\n')).not.toMatch(/marmalade|tard|teal/);
  });

  it('skips an entry whose whole value is a placeholder and imports the rest', async () => {
    const stored = {
      GREETING: 'teal',
      CHORE: 'mytodolist',
      CLOTH: 'a sample of linen',
      LETTERS: 'maxxxed',
      LESSON: 'for example marmalade',
      // 24 characters, three of them distinct.
      FRUIT: 'banana'.repeat(4),
    };
    fs.writeFileSync(path.join(projectDir, '.env'), [
      'UNSET=PLACEHOLDER_KEY',
      ...Object.entries(stored).map(([name, value]) => `${name}=${value}`),
    ].join('\n') + '\n');

    const lines = await detectOutput();
    const store = new SecretStore();
    expect(await store.getSecret('UNSET')).toBeUndefined();
    for (const [name, value] of Object.entries(stored)) {
      expect(await store.getSecret(name), name).toBe(value);
    }
    expect(lines).toContain('  .env: 6 imported');
    expect(lines.filter((line) => line.includes('skipped'))).toEqual(['    UNSET: skipped as a placeholder']);
    for (const value of ['PLACEHOLDER_KEY', ...Object.values(stored)]) {
      expect(lines.join('\n')).not.toContain(value);
    }
  });

  it('skips each placeholder form in either case, and stores a value that only resembles one', async () => {
    const placeholders = [
      'PLACEHOLDER_KEY', 'placeholder', 'Changeme', 'CHANGE_ME', 'replace_me', 'TODO',
      'your_name_here', 'YOUR_FAVOURITE_COLOUR_HERE', '<colour>', '"<your colour>"', 'xxx', 'XXXXXX',
    ];
    const kept = [
      'xx', 'xxxy', 'changeme2', 'todo later', 'your_here', 'put your_name_here', '<teal> or <plum>', '<>', 'sample', 'example',
    ];
    fs.writeFileSync(path.join(projectDir, '.env'), [
      ...placeholders.map((value, i) => `SKIP_${i}=${value}`),
      ...kept.map((value, i) => `KEEP_${i}=${value}`),
    ].join('\n') + '\n');

    const lines = await detectOutput();
    expect(lines.filter((line) => line.includes('skipped')))
      .toEqual(placeholders.map((_, i) => `    SKIP_${i}: skipped as a placeholder`));
    const store = new SecretStore();
    for (const [i, value] of kept.entries()) expect(await store.getSecret(`KEEP_${i}`), value).toBe(value);
    expect(await store.listSecrets()).toHaveLength(kept.length);
  });

  it('a placeholder in a later file does not replace the value from an earlier one', async () => {
    fs.writeFileSync(path.join(projectDir, '.env'), 'GREETING=marmalade\n');
    fs.writeFileSync(path.join(projectDir, '.env.local'), 'GREETING=changeme\n');

    const lines = await detectOutput();
    expect(await new SecretStore().getSecret('GREETING')).toBe('marmalade');
    expect(lines).toContain('    GREETING: skipped as a placeholder');
    expect(step(lines)).toEqual(['  Next step: .env still holds the imported values in plain text.']);
  });

  it('names a skipped placeholder of a file that then stops at an error', async () => {
    fs.writeFileSync(path.join(projectDir, '.env'), `UNSET=changeme\nFAREWELL=${unstorable}\n`);

    const lines = await detectOutput();
    expect(lines).toContain('    UNSET: skipped as a placeholder');
    expect(lines).toContain('  Total: 0 secret(s) imported.');
  });

  it('`import <file>` stores a placeholder as it is', async () => {
    const file = path.join(projectDir, '.env');
    fs.writeFileSync(file, 'UNSET=changeme\n');

    vi.spyOn(console, 'log').mockImplementation(() => {});
    expect(await runImport([file])).toBe(0);
    expect(await new SecretStore().getSecret('UNSET')).toBe('changeme');
  });

  it('prints no step for a file whose first entry is refused', async () => {
    fs.writeFileSync(path.join(projectDir, '.env'), `FAREWELL=${unstorable}\nGREETING=marmalade\n`);

    const lines = await detectOutput();
    expect(lines).toContain('  Total: 0 secret(s) imported.');
    expect(wholeStep(lines)).toEqual([]);
    expect(await new SecretStore().getSecret('GREETING')).toBeUndefined();
  });
});

describe('importEnvFile stopped part-way', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-import-partial-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('throws an error that carries what was stored before it and the entry it stopped at', async () => {
    const backend = new LocalBackend({ storeDir: path.join(tmpDir, 'store'), key: 'env-import-test' });
    const envPath = path.join(tmpDir, '.env');
    const refused = ['cus', 'tard'].join(String.fromCharCode(27));
    fs.writeFileSync(envPath, `GREETING=marmalade\nFAREWELL=${refused}\nCOLOUR=teal\n`);

    const failure = await importEnvFile(envPath, { backend }).catch((err: unknown) => err);
    expect(failure).toBeInstanceOf(Error);
    expect(failure).toMatchObject({
      partial: { imported: 1, skipped: 0, entries: ['GREETING'] },
      stoppedAt: 'FAREWELL',
    });
    // The message is the store's own, and holds no value.
    expect((failure as Error).message).toContain('FAREWELL');
    expect((failure as Error).message).not.toMatch(/marmalade|tard/);
    expect(await new SecretStore({ backend }).getSecret('GREETING')).toBe('marmalade');
  });

  it('throws the store\'s own error when nothing was stored before it', async () => {
    const backend = new LocalBackend({ storeDir: path.join(tmpDir, 'store'), key: 'env-import-test' });
    const envPath = path.join(tmpDir, '.env');
    fs.writeFileSync(envPath, `FAREWELL=${['cus', 'tard'].join(String.fromCharCode(27))}\n`);

    const failure = await importEnvFile(envPath, { backend }).catch((err: unknown) => err);
    expect(failure).toBeInstanceOf(Error);
    expect(failure).not.toHaveProperty('partial');
  });
});
