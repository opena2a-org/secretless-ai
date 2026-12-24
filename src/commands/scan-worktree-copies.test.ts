import { describe, it, expect, vi, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runScan } from './core';

// #410: a tree holding linked git worktrees under `.worktrees/` reports a
// finding in a config file once in the main tree and once more in each
// checkout. Every one of them stays in the report; `scan --json` says which
// are copies, and of what.

// Made at run time, so this file holds no value a credential pattern matches.
const MADE_UP = ['sk-ant-api03-', 'aB3kP9xQ2mZvW7nY4tL6rJ8sH1cF5gD0eAbCdEfGhIjKlMnOpQr'].join('');
const OTHER = ['sk-ant-api03-', 'aB3kZ7wT5nYvR2mX9qL4pJ6sH8cF1gD3eAbCdEfGhIjKlMnOpQr'].join('');
const ENV = `ANTHROPIC_API_KEY=${MADE_UP}\n`;

interface Finding { file: string; line: number; patternId: string; duplicateOf?: string }
interface Doc { findings: Finding[]; summary: { total: number; critical: number; high: number; distinct?: number } }

const made: string[] = [];

function tree(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'scan-worktree-copies-'));
  made.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

async function scanned(dir: string, options?: Parameters<typeof runScan>[1]): Promise<{ doc: Doc; text: string; code: number }> {
  const lines: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); });
  const code = await runScan(dir, { json: true, ...options });
  vi.restoreAllMocks();
  const text = lines.join('\n');
  return { doc: JSON.parse(text) as Doc, text, code };
}

const byFile = (doc: Doc) => Object.fromEntries(doc.findings.map(f => [f.file.split(path.sep).join('/'), f]));

describe('scan --json marks a worktree copy of a finding and drops none (#410)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    while (made.length) fs.rmSync(made.pop()!, { recursive: true, force: true });
  });

  it('reports all three findings, names the main path on the two copies, and still counts three', async () => {
    const dir = tree({
      '.env': ENV,
      '.worktrees/one/.env': ENV,
      '.worktrees/two/.env': ENV,
    });
    const { doc, code } = await scanned(dir);

    const found = byFile(doc);
    expect(Object.keys(found).sort()).toEqual(['.env', '.worktrees/one/.env', '.worktrees/two/.env']);
    expect(doc.findings).toHaveLength(3);
    expect(found['.worktrees/one/.env'].duplicateOf).toBe('.env');
    expect(found['.worktrees/two/.env'].duplicateOf).toBe('.env');
    expect(found['.env']).not.toHaveProperty('duplicateOf');

    expect(doc.summary.total).toBe(3);
    expect(doc.summary.critical + doc.summary.high).toBe(3);
    expect(doc.summary.distinct).toBe(1);
    expect(code).toBe(1);
  });

  it('reports the main tree the same with and without the copies', async () => {
    // One directory for both scans: a finding's fix names its absolute path.
    const dir = tree({ '.env': ENV });
    const alone = await scanned(dir);
    for (const name of ['one', 'two']) {
      fs.mkdirSync(path.join(dir, '.worktrees', name), { recursive: true });
      fs.writeFileSync(path.join(dir, '.worktrees', name, '.env'), ENV);
    }
    const withCopies = await scanned(dir);

    expect(alone.doc.findings).toHaveLength(1);
    expect(withCopies.doc.findings.filter(f => f.file === '.env')).toEqual(alone.doc.findings);
    expect(withCopies.doc.findings).toHaveLength(3);
    expect(alone.doc.summary.distinct).toBe(1);
    expect(withCopies.doc.summary.distinct).toBe(1);
    expect(alone.code).toBe(withCopies.code);
  });

  it('does not mark a finding that is only in a worktree', async () => {
    const dir = tree({
      'src/app.ts': 'export const x = 1;\n',
      '.worktrees/one/.env': ENV,
      '.worktrees/two/.env': ENV,
    });
    const { doc, code } = await scanned(dir);

    expect(doc.findings).toHaveLength(2);
    for (const f of doc.findings) expect(f).not.toHaveProperty('duplicateOf');
    expect(doc.summary.total).toBe(2);
    expect(doc.summary.distinct).toBe(2);
    expect(code).toBe(1);
  });

  it('does not mark a worktree file that differs from the main one', async () => {
    const dir = tree({
      '.env': ENV,
      '.worktrees/one/.env': `ANTHROPIC_API_KEY=${OTHER}\n`,
      '.worktrees/two/.env': `# local\n${ENV}`,
    });
    const { doc } = await scanned(dir);

    expect(doc.findings).toHaveLength(3);
    for (const f of doc.findings) expect(f).not.toHaveProperty('duplicateOf');
    expect(doc.summary.total).toBe(3);
    expect(doc.summary.distinct).toBe(3);
  });

  it('names the main path of a copy in a worktree directory below the root', async () => {
    const dir = tree({
      'packages/api/.env': ENV,
      'packages/api/.worktrees/one/.env': ENV,
    });
    const { doc } = await scanned(dir);

    const found = byFile(doc);
    expect(doc.findings).toHaveLength(2);
    expect(found['packages/api/.worktrees/one/.env'].duplicateOf?.split(path.sep).join('/')).toBe('packages/api/.env');
    expect(found['packages/api/.env']).not.toHaveProperty('duplicateOf');
    expect(doc.summary.distinct).toBe(1);
  });

  it('names the reported path when the main file is found through a link', async () => {
    const dir = tree({ 'scripts/env.sh': ENV, '.worktrees/one/.env': ENV });
    fs.symlinkSync(path.join('scripts', 'env.sh'), path.join(dir, '.env'));
    const { doc } = await scanned(dir);

    const found = byFile(doc);
    expect(Object.keys(found).sort()).toEqual(['.worktrees/one/.env', 'scripts/env.sh']);
    expect(found['.worktrees/one/.env'].duplicateOf).toBe(found['scripts/env.sh'].file);
    expect(doc.summary.distinct).toBe(1);
  });

  it('does not mark a finding as a copy of itself when the main file links into a worktree', async () => {
    const dir = tree({ '.worktrees/one/.env': ENV });
    fs.symlinkSync(path.join('.worktrees', 'one', '.env'), path.join(dir, '.env'));
    const { doc } = await scanned(dir);

    expect(doc.findings).toHaveLength(1);
    expect(doc.findings[0]).not.toHaveProperty('duplicateOf');
    expect(doc.summary.distinct).toBe(1);
  });

  it('gives --format sarif the same results as before, with the summary --json prints', async () => {
    const dir = tree({ '.env': ENV, '.worktrees/one/.env': ENV });
    const json = await scanned(dir);
    const { text, code } = await scanned(dir, { json: false, format: 'sarif' });

    const sarif = JSON.parse(text) as { runs: Array<{ results: unknown[]; properties: { summary: Record<string, unknown> } }> };
    expect(sarif.runs[0].results).toHaveLength(2);
    expect(text).not.toContain('duplicateOf');
    expect(sarif.runs[0].properties.summary).toEqual(json.doc.summary);
    expect(sarif.runs[0].properties.summary).toMatchObject({ total: 2, distinct: 1 });
    expect(code).toBe(1);
  });
});
