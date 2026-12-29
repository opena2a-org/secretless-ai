import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync, execSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { init, secretFileRuleParts } from './init';
import { SECRET_FILE_PATTERNS } from './patterns';

// SECRET_FILE_PATTERNS is the list of files an AI tool must never read. The
// guard hook refuses them on two paths: the file tools (Read, Grep, Glob,
// Edit, Write), by the path they are given, and a Bash command, by a reader
// followed by the name. Both are generated from the list
// (secretFileRuleParts in src/init.ts). The Bash rule used to carry six
// extensions of its own, so `cat ~/.aws/credentials` printed a file Read was
// refused.
//
// This file holds the two paths together, entry by entry:
//   - every entry lands in one of the shapes the hook's rules are made from;
//   - the hook init writes refuses a Read of the entry's sample path and a
//     `cat` of it, with python3 and without;
//   - fixtures/guard-corpus.txt holds the line `cat <sample>` for the entry,
//     and fixtures/guard-verdicts.txt records it refused on both engines.
// An entry added to the list with no corpus line fails the last one.
const CORPUS = path.join(__dirname, 'fixtures', 'guard-corpus.txt');
const SNAPSHOT = path.join(__dirname, 'fixtures', 'guard-verdicts.txt');
const SEP = ' | ';

// A path the entry matches: `*` written as `sample`, and a file in a folder.
function samplePath(entry: string): string {
  const named = entry.replace(/\*/g, 'sample');
  return named.endsWith('/') ? named + 'sample.txt' : named;
}

const hasPython3 = (() => {
  try { execSync('command -v python3', { stdio: 'ignore' }); return true; } catch { return false; }
})();

// What the hook answers: allow, or deny.
function verdict(hook: string, payload: unknown, env: NodeJS.ProcessEnv, cwd: string): string {
  const out = execFileSync(execSync('command -v bash', { encoding: 'utf-8' }).trim(), [hook], {
    input: JSON.stringify(payload), env, cwd, encoding: 'utf-8',
  });
  if (!out.trim()) return 'allow';
  return String(JSON.parse(out).hookSpecificOutput.permissionDecision);
}

function reason(hook: string, payload: unknown, env: NodeJS.ProcessEnv, cwd: string): string {
  const out = execFileSync(execSync('command -v bash', { encoding: 'utf-8' }).trim(), [hook], {
    input: JSON.stringify(payload), env, cwd, encoding: 'utf-8',
  });
  return out.trim() ? String(JSON.parse(out).hookSpecificOutput.permissionDecisionReason) : '';
}

describe('SECRET_FILE_PATTERNS on the file path and the shell path of the guard hook', () => {
  let dir = '';
  let bin = '';
  let hook = '';
  let engines: Array<{ name: string; env: NodeJS.ProcessEnv }> = [];

  beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-guard-list-'));
    init(dir);
    hook = path.join(dir, '.claude', 'hooks', 'secretless-guard.sh');
    // The programs the hook calls, and no python3.
    bin = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-guard-list-nopy-'));
    for (const tool of ['bash', 'cat', 'cut', 'grep', 'head', 'sed', 'sort', 'tr', 'basename', 'readlink']) {
      fs.symlinkSync(execSync(`command -v ${tool}`, { encoding: 'utf-8' }).trim(), path.join(bin, tool));
    }
    engines = [{ name: 'without python3', env: { PATH: bin, HOME: dir } }];
    if (hasPython3) engines.unshift({ name: 'with python3', env: { PATH: process.env.PATH, HOME: dir } });
  });

  afterAll(() => {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(bin, { recursive: true, force: true });
  });

  it('every entry lands in a shape the rules are made from', () => {
    const parts = secretFileRuleParts();
    for (const entry of SECRET_FILE_PATTERNS) {
      const ext = /^\*\.([A-Za-z0-9]+)$/.exec(entry);
      const fragment = entry.replace(/\*+$/, '');
      const held = ext
        ? parts.extensions.includes(ext[1])
        : parts.dotfileNames.includes(entry)
          || parts.pathFragments.includes(fragment)
          || parts.storeFragments.includes(fragment);
      expect(held, `${entry} is in no list of secretFileRuleParts()`).toBe(true);
    }
  });

  it('a Read and a cat of each entry are both refused, by both engines', { timeout: 120_000 }, () => {
    const differing: string[] = [];
    for (const entry of SECRET_FILE_PATTERNS) {
      const sample = samplePath(entry);
      for (const engine of engines) {
        const read = verdict(hook, { tool_name: 'Read', tool_input: { file_path: sample } }, engine.env, dir);
        const shell = verdict(hook, { tool_name: 'Bash', tool_input: { command: `cat ${sample}` } }, engine.env, dir);
        if (read !== 'deny' || shell !== 'deny') {
          differing.push(`${entry} (${engine.name}): Read ${sample} is ${read}, cat ${sample} is ${shell}`);
        }
      }
    }
    expect(differing.join('\n')).toBe('');
  });

  it('a public key and known_hosts get one verdict on both paths', { timeout: 60_000 }, () => {
    for (const file of ['~/.ssh/id_ed25519.pub', '~/.ssh/known_hosts', '/home/u/.ssh/id_rsa.pub']) {
      for (const engine of engines) {
        const read = verdict(hook, { tool_name: 'Read', tool_input: { file_path: file } }, engine.env, dir);
        const shell = verdict(hook, { tool_name: 'Bash', tool_input: { command: `cat ${file}` } }, engine.env, dir);
        expect(shell, `cat ${file} and a Read of it must agree (${engine.name})`).toBe(read);
      }
    }
  });

  it('the refusal of a newly covered file is the message for a secret file, with its safe path', () => {
    for (const engine of engines) {
      const dotenv = reason(hook, { tool_name: 'Bash', tool_input: { command: 'cat .env' } }, engine.env, dir);
      const aws = reason(hook, { tool_name: 'Bash', tool_input: { command: 'cat .aws/credentials' } }, engine.env, dir);
      expect(dotenv).toContain('Secretless: blocked command that reads secret files.');
      expect(dotenv).toContain('Safe path: ');
      expect(aws).toBe(
        dotenv.replace('`cat .env`', '`cat .aws/credentials`').replace('name `.env`', 'name `.aws/credentials`'),
      );
    }
  });

  it('the corpus holds a refused cat of every entry', () => {
    const corpus = new Set(fs.readFileSync(CORPUS, 'utf-8').split('\n'));
    const recorded = new Map<string, [string, string]>();
    for (const line of fs.readFileSync(SNAPSHOT, 'utf-8').split('\n')) {
      if (line === '' || line.startsWith('#')) continue;
      const a = line.indexOf(SEP);
      const b = line.indexOf(SEP, a + SEP.length);
      recorded.set(line.slice(b + SEP.length), [line.slice(0, a), line.slice(a + SEP.length, b)]);
    }
    const missing: string[] = [];
    for (const entry of SECRET_FILE_PATTERNS) {
      const line = `cat ${samplePath(entry)}`;
      const was = recorded.get(line);
      if (!corpus.has(line)) {
        missing.push(`${entry}: fixtures/guard-corpus.txt has no line "${line}"`);
      } else if (!was || !was[0].startsWith('deny: ') || !was[1].startsWith('deny: ')) {
        missing.push(`${entry}: "${line}" is not recorded as refused by both engines (${was ? was.join(SEP) : 'no verdict'})`);
      }
    }
    expect(
      missing.join('\n'),
      'every entry of SECRET_FILE_PATTERNS needs a refused line in the guard corpus: add the line, then record its verdict as src/guard-verdict-snapshot.test.ts describes',
    ).toBe('');
  });
});
