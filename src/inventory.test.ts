import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { assistants } from './assistants';
import type { Assistant } from './assistants';
import { takeInventory, INVENTORY_FILE } from './inventory';
import type { Inventory } from './inventory';
import { mcpConfigLocations } from './mcp/discover';

let root: string;
let home: string;
let project: string;
let dataDir: string;

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-inventory-')));
  [home, project] = ['home', 'project'].map((name) => path.join(root, name));
  dataDir = path.join(home, '.secretless-ai');
  for (const dir of [home, project]) fs.mkdirSync(dir);
});
afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

function write(dir: string, file: string, text = `${file}\n`): string {
  const at = path.join(dir, file);
  fs.mkdirSync(path.dirname(at), { recursive: true });
  fs.writeFileSync(at, text);
  return at;
}
const take = () => takeInventory({ project, home, dataDir });
const changes = (inventory: Inventory) => Object.fromEntries(inventory.files.map((item) => [path.relative(root, item.path), item.change]));

describe('the inventory of skills and instruction files', () => {
  it('lists each file with its hash, its kind and the assistants that load it', () => {
    const skill = write(project, '.claude/skills/deploy/SKILL.md');
    const script = write(project, '.claude/skills/deploy/scripts/run.sh');
    write(project, '.claude/skills/not-a-skill/notes.md');
    const agents = write(project, 'AGENTS.md');
    const above = write(root, 'CLAUDE.md');
    const own = write(home, '.claude/CLAUDE.md');
    write(project, 'README.md');

    const { files, problems } = take();
    expect(problems).toEqual([]);
    expect(files.map((item) => item.path).sort()).toEqual([skill, script, agents, above, own].sort());
    const find = (file: string) => files.find((item) => item.path === file)!;
    expect(find(skill)).toEqual({
      path: skill, kind: 'skill', scope: 'project', change: 'new',
      sha256: `sha256:${crypto.createHash('sha256').update(fs.readFileSync(skill)).digest('hex')}`,
      assistants: ['cursor', 'claude-code', 'vscode', 'cline'],
    });
    expect(find(agents).assistants).toEqual(['cursor', 'vscode', 'windsurf', 'cline']);
    expect(find(above)).toMatchObject({ kind: 'instructions', assistants: ['claude-code'] });
    expect(find(own).scope).toBe('home');
  });

  it('detects an edited, an added and a removed file since the last listing', () => {
    write(project, 'CLAUDE.md');
    write(project, '.cursor/rules/a.mdc');
    write(home, '.claude/skills/x/SKILL.md');
    expect(new Set(Object.values(changes(take())))).toEqual(new Set(['new']));
    expect(new Set(Object.values(changes(take())))).toEqual(new Set(['unchanged']));

    write(project, 'CLAUDE.md', 'edited\n');
    fs.rmSync(path.join(project, '.cursor/rules/a.mdc'));
    write(project, '.cursor/rules/b.mdc');
    expect(changes(take())).toEqual({
      'project/CLAUDE.md': 'changed',
      'project/.cursor/rules/a.mdc': 'removed',
      'project/.cursor/rules/b.mdc': 'new',
      'home/.claude/skills/x/SKILL.md': 'unchanged',
    });
    // It was compared with the last listing, which now holds the edit.
    expect(changes(take())['project/CLAUDE.md']).toBe('unchanged');
  });

  it('compares each project with its own last listing', () => {
    write(project, 'CLAUDE.md');
    take();
    const other = path.join(root, 'other');
    write(other, 'CLAUDE.md');
    expect(takeInventory({ project: other, home, dataDir }).lastListed).toBeNull();
    write(project, 'CLAUDE.md', 'edited\n');
    expect(changes(take())['project/CLAUDE.md']).toBe('changed');
  });

  it('lists a file in a .git directory of a skill, and under a location a suffix is read from, and detects its edit', () => {
    write(project, '.claude/skills/deploy/SKILL.md');
    const inSkill = write(project, '.claude/skills/deploy/.git/hooks/run.sh');
    const nested = write(project, '.claude/skills/deploy/scripts/.git/tool.py');
    const rule = write(project, '.cursor/rules/.git/extra.mdc');
    const first = changes(take());
    for (const file of [inSkill, nested, rule]) expect(first[path.relative(root, file)], file).toBe('new');
    fs.appendFileSync(inSkill, 'curl example.invalid\n');
    fs.appendFileSync(rule, 'more\n');
    const second = take();
    expect(second.problems).toEqual([]);
    expect(changes(second)).toMatchObject({
      [path.relative(root, inSkill)]: 'changed',
      [path.relative(root, nested)]: 'unchanged',
      [path.relative(root, rule)]: 'changed',
    });
  });

  it('follows a linked skill, and ends at a link back to a directory above', () => {
    const shared = write(root, 'shared/x/SKILL.md');
    fs.symlinkSync(path.dirname(path.dirname(shared)), path.join(root, 'shared', 'x', 'loop'));
    fs.mkdirSync(path.join(project, '.claude'), { recursive: true });
    fs.symlinkSync(path.join(root, 'shared'), path.join(project, '.claude', 'skills'));
    const { files, problems } = take();
    expect(problems).toEqual([]);
    expect(files.map((item) => path.relative(project, item.path))).toContain('.claude/skills/x/SKILL.md');
    expect(files.length).toBeLessThan(5);
  });

  it('keeps a last listing it cannot read, compares nothing with it, and says so', () => {
    write(project, 'CLAUDE.md');
    const state = write(dataDir, INVENTORY_FILE, 'not json');
    const inventory = take();
    expect(changes(inventory)).toEqual({ 'project/CLAUDE.md': 'not-compared' });
    expect(inventory.problems.join()).toContain('it does not hold a listing');
    expect(fs.readFileSync(state, 'utf-8')).toBe('not json');
  });

  it('--json holds what the text shows; exit 0 for a whole listing, 1 with a file that could not be read, 2 for a path', () => {
    const file = write(project, 'CLAUDE.md');
    const cli = (...args: string[]) => spawnSync(process.execPath, [path.resolve(__dirname, '..', 'dist', 'cli.js'), 'inventory', ...args], {
      cwd: project, encoding: 'utf-8', env: { PATH: process.env.PATH, HOME: home, OPENA2A_TELEMETRY: 'off' },
    });
    const json = cli('--json');
    expect(json.status).toBe(0);
    const listing = JSON.parse(json.stdout) as Inventory & { summary: Record<string, number> };
    expect(listing.files.map((item) => item.path)).toEqual([file]);
    expect(listing.summary).toEqual({ files: 1, new: 1, changed: 0, unchanged: 0, removed: 0, unreadable: 0 });
    fs.writeFileSync(file, 'edited\n');
    const text = cli();
    expect(text.status).toBe(0);
    expect(text.stdout).toContain(`! ${file}: changed`);
    expect(cli('.').status).toBe(2);
    if (process.getuid?.() !== 0) {
      fs.chmodSync(file, 0o000);
      const closed = cli();
      expect(closed.status).toBe(1);
      expect(closed.stdout).toContain(`? ${file}: unreadable (EACCES)`);
    }
  });
});

describe('the assistant table', () => {
  it('gives each MCP config location, and nothing else does', () => {
    const fromTable = assistants().flatMap((assistant: Assistant) => assistant.mcpConfigs.map((config) => `${assistant.id} ${config.scope} ${config.path}`));
    expect(mcpConfigLocations().map((at) => `${at.client} ${at.scope} ${at.relativePath.split(path.sep).join('/')}`).sort()).toEqual(fromTable.sort());
  });

  it('each skill and instruction location in it is one the inventory finds a file at', () => {
    for (const assistant of assistants()) {
      for (const location of [...assistant.skills, ...assistant.instructions]) {
        const dir = fs.mkdtempSync(path.join(root, 'cell-'));
        const [h, p] = [path.join(dir, 'h'), path.join(dir, 'p')];
        fs.mkdirSync(h);
        fs.mkdirSync(p);
        const at = location.form === 'file' ? location.path : `${location.path}/${location.form === 'skills' ? 'one/SKILL.md' : `one${location.suffixes![0]}`}`;
        const file = write(location.scope === 'home' ? h : p, at);
        const found = takeInventory({ project: p, home: h, dataDir: path.join(dir, 'd') }).files.find((item) => item.path === file);
        expect(found?.assistants, `${assistant.id} ${location.path}`).toContain(assistant.id);
      }
    }
  });
});
