import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runImport } from './commands/env-run';
import { importEnvFile, isPlaceholderValue } from './env-import';
import { LocalBackend } from './backends/local';
import { SecretStore } from './secret-store';
import { CLI } from './commands/utils';

/**
 * #410: `import --detect` stored `PLACEHOLDER_KEY` from a fresh project's .env
 * and ended at the total, with nothing said about the plaintext the .env
 * files still hold. It now skips a placeholder value, naming it, and ends with
 * the next step for the files it imported from.
 */

let root: string;
let project: string;
let originalHome: string | undefined;

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'import-detect-')));
  project = path.join(root, 'project');
  fs.mkdirSync(project);
  const config = path.join(root, 'home', '.secretless-ai');
  fs.mkdirSync(config, { recursive: true });
  fs.writeFileSync(path.join(config, 'config.json'), JSON.stringify({ backend: 'local' }));
  originalHome = process.env.HOME;
  process.env.HOME = path.join(root, 'home');
  vi.spyOn(process, 'cwd').mockReturnValue(project);
});

afterEach(() => {
  vi.restoreAllMocks();
  process.env.HOME = originalHome;
  fs.rmSync(root, { recursive: true, force: true });
});

async function detect(): Promise<{ code: number; out: string }> {
  const lines: string[] = [];
  const push = (...a: unknown[]): void => { lines.push(a.map(String).join(' ')); };
  vi.spyOn(console, 'log').mockImplementation(push);
  vi.spyOn(console, 'error').mockImplementation(push);
  const code = await runImport(['--detect']);
  return { code, out: lines.join('\n') };
}

describe('isPlaceholderValue', () => {
  it('names the placeholder forms and leaves a real-looking value', () => {
    for (const v of ['placeholder', 'your_api_key_here', 'change_me', 'AKIAIOSFODNN7EXAMPLE', 'x'.repeat(24)]) {
      expect(isPlaceholderValue(v), v).toBe(true);
    }
    for (const v of ['k3Rw9Lq2Vb4Qz1Mx8Tn', 'stored-value', '']) {
      expect(isPlaceholderValue(v), v).toBe(false);
    }
  });
});

describe('importEnvFile with skipPlaceholders', () => {
  it('stores the real value and returns the placeholder names unstored', async () => {
    const backend = new LocalBackend({ storeDir: path.join(root, 'store'), key: 'test-key' });
    const file = path.join(root, 'team.env');
    fs.writeFileSync(file, 'PLACEHOLDER_KEY=placeholder\nAPI_KEY=k3Rw9Lq2Vb4Qz1Mx8Tn\nTOKEN=your_token_here\n');

    const result = await importEnvFile(file, { backend, skipPlaceholders: true });
    expect(result.entries).toEqual(['API_KEY']);
    expect(result.placeholders).toEqual(['PLACEHOLDER_KEY', 'TOKEN']);
    const store = new SecretStore({ backend });
    expect(await store.getSecret('PLACEHOLDER_KEY')).toBeUndefined();
  });

  it('without it, a placeholder is stored as before (an explicit `import <file>`)', async () => {
    const backend = new LocalBackend({ storeDir: path.join(root, 'store'), key: 'test-key' });
    const file = path.join(root, 'team.env');
    fs.writeFileSync(file, 'PLACEHOLDER_KEY=placeholder\n');

    const result = await importEnvFile(file, { backend });
    expect(result.entries).toEqual(['PLACEHOLDER_KEY']);
    expect(result.placeholders).toEqual([]);
  });
});

describe('import --detect (#410)', () => {
  it('skips a placeholder, names it, and ends with the plaintext next step', async () => {
    fs.writeFileSync(path.join(project, '.env'), 'PLACEHOLDER_KEY=placeholder\nAPI_KEY=k3Rw9Lq2Vb4Qz1Mx8Tn\n');
    fs.writeFileSync(path.join(project, '.env.local'), 'TOKEN=your_token_here\n');

    const { code, out } = await detect();
    expect(code).toBe(0);
    expect(out).toContain('.env: 1 imported');
    expect(out).toContain('(1 skipped — placeholder values: PLACEHOLDER_KEY)');
    expect(out).toContain('.env.local: 0 imported');
    expect(out).toContain('(1 skipped — placeholder values: TOKEN)');
    expect(out).toContain('Total: 1 secret(s) imported.');
    expect(out).toContain(`A skipped name that holds a real secret:  ${CLI} secret set NAME`);
    // Only .env had a value stored, so only .env is named as holding one.
    expect(out).toContain('Next: the imported values are still in plaintext in .env.');
    expect(out).toContain(`${CLI} run -- <command>`);
  });

  it('gives no plaintext next step when nothing was imported', async () => {
    fs.writeFileSync(path.join(project, '.env'), 'PLACEHOLDER_KEY=placeholder\n');

    const { code, out } = await detect();
    expect(code).toBe(0);
    expect(out).toContain('Total: 0 secret(s) imported.');
    expect(out).not.toContain('still in plaintext');
  });
});
