import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { init } from './init';

// The file-path guard classifies a path by its name. For a plain path it now
// does so with shell matching alone; every other path still goes through
// basename, tr and grep. A plain path is one that is not empty, holds no line
// break and no capital letter, does not start with a dash and does not end in
// a slash. The two routes must refuse the same paths.
//
// The line break is the case a whole-name match gets wrong. grep reads a name
// a line at a time, so `server.key<line break>x` is refused: its first line
// ends in .key. A match on the whole name sees a name that ends in x and lets
// it through. A tool is never given such a name directly, because candidate
// paths are split at line breaks, but a link can point at one, and the guard
// judges a link by the path it resolves to. The first test below holds that.

interface Verdict { status: number | null; decision: string; reason: string }

function decide(hook: string, cwd: string, filePath: string, tool = 'Read'): Verdict {
  const r = spawnSync('bash', [hook], {
    input: JSON.stringify({ tool_name: tool, tool_input: { file_path: filePath } }),
    env: { PATH: process.env.PATH, HOME: cwd },
    cwd,
    encoding: 'utf-8',
    timeout: 60_000,
  });
  const out = (r.stdout ?? '').trim();
  if (!out) return { status: r.status, decision: 'allow', reason: '' };
  const hso = JSON.parse(out).hookSpecificOutput;
  return { status: r.status, decision: String(hso.permissionDecision), reason: String(hso.permissionDecisionReason) };
}

describe('guard hook file-path rules, plain paths and the rest', () => {
  let dir = '';
  let hook = '';

  beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-guard-plain-path-'));
    init(dir);
    hook = path.join(dir, '.claude', 'hooks', 'secretless-guard.sh');
    fs.mkdirSync(path.join(dir, 'store'));
    fs.writeFileSync(path.join(dir, 'store', 'server.key\nx'), 'placeholder\n');
    fs.symlinkSync(path.join('store', 'server.key\nx'), path.join(dir, 'notes-link'));
    fs.writeFileSync(path.join(dir, 'store', 'Server.KEY'), 'placeholder\n');
    fs.symlinkSync(path.join('store', 'Server.KEY'), path.join(dir, 'capital-link'));
    fs.writeFileSync(path.join(dir, 'notes.txt'), 'placeholder\n');
    fs.symlinkSync('notes.txt', path.join(dir, 'plain-link'));
  });

  afterAll(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('refuses a link to a file whose name holds a secret extension before a line break', () => {
    for (const tool of ['Read', 'Edit']) {
      const v = decide(hook, dir, 'notes-link', tool);
      expect(v.status).toBe(0);
      expect(v.decision).toBe('deny');
      expect(v.reason).toBe(
        "Secretless: blocked access to secret file matching pattern 'secret file extension' at the path this one resolves to",
      );
    }
  });

  it('refuses a link to a secret file named in capitals, and allows a link to a plain file', () => {
    const capital = decide(hook, dir, 'capital-link');
    expect(capital.decision).toBe('deny');
    expect(capital.reason).toBe(
      "Secretless: blocked access to secret file matching pattern 'secret file extension' at the path this one resolves to",
    );
    expect(decide(hook, dir, 'plain-link')).toEqual({ status: 0, decision: 'allow', reason: '' });
  });

  it('gives a name the same verdict in small letters and in capitals', () => {
    const cases: Array<[string, string, string]> = [
      ['store/server.key', 'store/Server.KEY', "Secretless: blocked access to secret file matching pattern 'secret file extension'"],
      ['deploy/prod.env', 'deploy/PROD.ENV', "Secretless: blocked access to secret file matching pattern 'secret file extension'"],
      ['infra/terraform.tfstate', 'infra/Terraform.TFSTATE', "Secretless: blocked access to secret file matching pattern 'secret file extension'"],
      ['.env.local', '.ENV.local', "Secretless: blocked access to secret file matching pattern '.env'"],
      ['home/.npmrc', 'home/.NPMRC', "Secretless: blocked access to secret file matching pattern '.npmrc'"],
      ['secrets/readme.md', 'Secrets/readme.md', "Secretless: blocked access to secret file matching pattern 'secret path'"],
    ];
    for (const [small, capitals, reason] of cases) {
      for (const name of [small, capitals]) {
        const v = decide(hook, dir, name);
        expect(v.status, name).toBe(0);
        expect(v.decision, name).toBe('deny');
        expect(v.reason, name).toBe(reason);
      }
    }
  });

  it('allows a template and an ordinary file, in small letters and in capitals', () => {
    for (const name of ['.env.example', '.ENV.Example', 'config/server.key.sample', 'src/app.ts', 'src/App.ts', 'docs/keys.md', 'store/']) {
      expect(decide(hook, dir, name), name).toEqual({ status: 0, decision: 'allow', reason: '' });
    }
  });
});
