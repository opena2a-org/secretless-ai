/**
 * What three commands reported before a pattern was added after the shared
 * catalog (#135), they still report when a token of an added format is part
 * of the value.
 *
 * `clean` and `watch` mark a stored secret exposed when its value, assigned to
 * a secret-named variable, holds such a token. `scan-history` and
 * `clean-history` mask the whole value a command holds when such a token is
 * part of it. `scan --min-confidence` keeps the finding of a value in an MCP
 * server's env when a part of the value has the Azure key shape.
 *
 * The commands are the built entry point (`dist/cli.js`), run in a sandbox
 * with its own home, so no file of this machine is read. `watch` is a service,
 * so its test calls the function it runs for each transcript. Every
 * credential-shaped value is built at run time from parts.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { spawnSync } from 'child_process';
import { ADDED_PATTERNS, SHARED_PATTERNS } from './patterns';
import { processFile } from './watch';
import { SecretStore } from './secret-store';
import { LocalBackend } from './backends/local';
import { CLI_PATH, type Sandbox, type Run, leaksRun, literalValue, makeSandbox, removeSandbox, runCli, seeded, server, write } from './mcp-env-secret.test-support';

let sb: Sandbox;
beforeEach(() => {
  sb = makeSandbox();
});
afterEach(() => {
  removeSandbox(sb);
});

const DIGITS = '1234567890';
const AZURE_NAME = ['Account', 'Key'].join('');

/** A token of each added format that no pattern of the shared catalog matches. */
const TOKENS: Record<string, string> = {
  'azure-open': `${AZURE_NAME}=${seeded(1, 86)}==`,
  'slack-open': `${['xo', 'xp'].join('')}-${seeded(2, 11, DIGITS)}-${seeded(3, 12, DIGITS)}-${seeded(4, 13, DIGITS)}-${seeded(5, 32)}`,
  'github-user-to-server': `${['gh', 'u_'].join('')}${seeded(6, 36)}`,
  'square-access-token': `${['EA', 'AA'].join('')}${seeded(7, 60)}`,
};
const IDS = Object.keys(TOKENS);

/** Ten characters before the token: with the token cut down, fewer than a command pattern's 20 are left. */
const before = (id: string) => seeded(100 + IDS.indexOf(id), 10);
/** A value a token is part of. */
const around = (id: string) => `${before(id)}:${TOKENS[id]}:${seeded(200 + IDS.indexOf(id), 10)}`;

/** The built CLI with `input` on its stdin. */
function runWithInput(args: string[], input: string): Run {
  const r = spawnSync(path.join(sb.bin, 'node'), [CLI_PATH, ...args], { cwd: sb.project, env: sb.env, encoding: 'utf-8', input, timeout: 120_000 });
  return { code: r.status, stdout: r.stdout ?? '', out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
}

/** A transcript of one message under `root`, as it is written by the client. */
function transcript(root: string, text: string): string {
  return write(root, path.join('projects', 'p1', 'session.jsonl'), `${JSON.stringify({ uuid: 'u1', message: { content: [{ type: 'text', text }] } })}\n`);
}

it('each token is one an added pattern matches and the shared catalog does not', () => {
  expect(IDS.slice().sort()).toEqual(ADDED_PATTERNS.map((p) => p.id).sort());
  for (const id of IDS) {
    for (const value of [TOKENS[id], around(id)]) {
      expect(ADDED_PATTERNS.filter((p) => p.regex.test(value)).map((p) => p.id)).toEqual([id]);
      expect(SHARED_PATTERNS.filter((p) => p.regex.test(value)).map((p) => p.id)).toEqual([]);
    }
  }
});

describe('a stored secret whose value holds a token of an added format is marked exposed (#135)', () => {
  for (const id of IDS) {
    it(`${id}: clean marks the secret, and secret list --needs-rotation lists it`, () => {
      const value = around(id);
      expect(runWithInput(['secret', 'set', 'SERVICE_TOKEN', '--no-shell-hook'], `${value}\n`).code).toBe(0);
      const file = transcript(path.join(sb.home, '.claude'), `the environment held SERVICE_TOKEN=${value} when it ran`);

      const run = runCli(sb, ['clean']);
      expect(run.out).toMatch(/Stored secrets among the redacted values: 1/);
      expect(run.out).toMatch(/SERVICE_TOKEN {2}marked exposed \(transcript .*session\.jsonl line 1 \(found by clean\)\)/);
      expect(run.code).toBe(0);
      expect(leaksRun(run.out, [value])).toBe(false);
      expect(leaksRun(fs.readFileSync(file, 'utf-8'), [value])).toBe(false);

      const listed = runCli(sb, ['secret', 'list', '--needs-rotation', '--json']);
      expect((JSON.parse(listed.stdout) as { secrets: Array<{ name: string }> }).secrets.map((s) => s.name)).toEqual(['SERVICE_TOKEN']);
      expect(listed.code).toBe(1);
      expect(leaksRun(listed.out, [value])).toBe(false);
    });

    it(`${id}: watch marks the secret when it redacts the transcript`, async () => {
      const value = around(id);
      const store = () => new SecretStore({
        backend: new LocalBackend({ storeDir: path.join(sb.root, 'store'), key: 'test-key' }),
        annotationsPath: path.join(sb.root, 'secret-annotations.json'),
      });
      await store().setSecret('SERVICE_TOKEN', value);
      const file = transcript(sb.root, `the environment held SERVICE_TOKEN=${value} when it ran`);
      const logPath = path.join(sb.root, 'watch.log');
      const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
      try {
        await processFile(file, logPath, store);
      } finally {
        stderr.mockRestore();
      }
      const log = fs.readFileSync(logPath, 'utf-8');
      expect(log).toMatch(/Stored secret SERVICE_TOKEN marked exposed/);
      expect(leaksRun(log, [value])).toBe(false);
      expect(leaksRun(fs.readFileSync(file, 'utf-8'), [value])).toBe(false);
      expect(store().getAnnotation('SERVICE_TOKEN')?.meta.exposedWhere).toMatch(/\(found by watch\)$/);
    });
  }
});

describe('a value in a command is masked whole when a token of an added format is part of it (#135)', () => {
  /** A history line for each command pattern that reads a value of 20 characters or more. */
  const COMMANDS: Record<string, (value: string) => string> = {
    'cmd-export': (value) => `export SERVICE_TOKEN=${value}`,
    'cmd-api-key': (value) => `deploy --api-key ${value} --region eu`,
    'cmd-bearer': (value) => `curl -H "Authorization: Bearer ${value}" https://service.invalid/v1`,
  };

  for (const id of IDS) {
    const value = `${before(id)}:${TOKENS[id]}`;
    const lines = Object.values(COMMANDS).map((line) => line(value));

    it(`${id}: scan-history prints no part of the value`, () => {
      write(sb.home, '.bash_history', `${lines.join('\n')}\n`);
      const run = runCli(sb, ['scan-history']);
      expect(run.code).toBe(1);
      expect(leaksRun(run.out, [value])).toBe(false);
      expect(run.out).toContain('[Secret in export REDACTED]');

      const json = runCli(sb, ['scan', '--history', '--json']);
      const findings = (JSON.parse(json.stdout) as { findings: Array<{ line: number; preview: string }> }).findings;
      expect(findings.map((f) => f.line)).toEqual([1, 2, 3]);
      expect(json.code).toBe(1);
      expect(leaksRun(json.out, [value])).toBe(false);
    });

    it(`${id}: clean-history leaves no part of the value in the file`, () => {
      const file = write(sb.home, '.bash_history', `${lines.join('\n')}\n`);
      const run = runCli(sb, ['clean-history']);
      expect(run.code).toBe(0);
      expect(leaksRun(run.out, [value])).toBe(false);
      const cleaned = fs.readFileSync(file, 'utf-8');
      expect(leaksRun(cleaned, [value])).toBe(false);
      for (const commandId of Object.keys(COMMANDS)) expect(cleaned).toContain(`[REDACTED:${commandId}]`);
      // A second scan finds nothing left to report.
      expect(runCli(sb, ['scan-history']).code).toBe(0);
    });
  }
});

describe('a value in an MCP server env keeps its finding under --min-confidence when part of it has the Azure key shape (#135)', () => {
  const FLOOR = '0.6';
  /** A run with the Azure key shape that is no placeholder and is scored low: one repeated character. */
  const padding = `${AZURE_NAME}=${'A'.repeat(200)}=`;
  const config = (value: string) => `${JSON.stringify({ mcpServers: { svc: server({ SERVICE_TOKEN: value }) } }, null, 2)}\n`;

  /** The findings `scan --json` lists, and its exit code. */
  function findingsOf(args: string[]): { code: number | null; out: string; findings: Array<{ patternId: string; confidence: number }> } {
    const run = runCli(sb, ['scan', ...args, '--json']);
    return { code: run.code, out: run.out, findings: (JSON.parse(run.stdout) as { findings: Array<{ patternId: string; confidence: number }> }).findings };
  }

  it('the padding is matched by the added Azure pattern alone', () => {
    expect(ADDED_PATTERNS.filter((p) => p.regex.test(padding)).map((p) => p.id)).toEqual(['azure-open']);
    expect(SHARED_PATTERNS.filter((p) => p.regex.test(padding)).map((p) => p.id)).toEqual([]);
  });

  for (const target of ['a directory', 'a named file']) {
    const at = target === 'a directory' ? [] : ['.mcp.json'];

    it(`scan of ${target}: a long literal is reported with and without the padding`, () => {
      const literal = literalValue(300, 1500);
      write(sb.project, '.mcp.json', config(literal));
      const plain = findingsOf([...at, '--min-confidence', FLOOR]);
      expect(plain.findings.map((f) => f.patternId)).toEqual(['mcp-env-secret']);
      expect(plain.code).toBe(1);

      const value = `${literal};${padding}`;
      write(sb.project, '.mcp.json', config(value));
      const padded = findingsOf([...at, '--min-confidence', FLOOR]);
      expect(padded.findings).toHaveLength(1);
      expect(padded.findings[0].confidence).toBeGreaterThanOrEqual(Number(FLOOR));
      expect(padded.code).toBe(1);
      expect(leaksRun(padded.out, [value])).toBe(false);

      // With no floor the finding scores no lower than the value's own score.
      const noFloor = findingsOf(at);
      expect(noFloor.findings).toHaveLength(1);
      expect(noFloor.findings[0].confidence).toBeGreaterThanOrEqual(Number(FLOOR));
      expect(noFloor.code).toBe(1);

      const text = runCli(sb, ['scan', ...at, '--min-confidence', FLOOR]);
      expect(text.out).toContain('.mcp.json:');
      expect(text.code).toBe(1);
      expect(leaksRun(text.out, [value])).toBe(false);
    });
  }

  it('a key of the Azure shape with a real spread of characters is still reported as an Azure key', () => {
    write(sb.project, '.mcp.json', config(`${literalValue(400, 40)};${TOKENS['azure-open']}`));
    const found = findingsOf(['--min-confidence', FLOOR]);
    expect(found.findings.map((f) => f.patternId)).toEqual(['azure-open']);
    expect(found.code).toBe(1);
  });
});
