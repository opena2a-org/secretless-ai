/**
 * A key of the shared catalog in an MCP server's env is reported as it was
 * before a pattern was added after the catalog (#135), also when it is written
 * with a JSON escape and a token of an added format stands in the same value.
 *
 * The credential patterns read the line as it is written, where an escape
 * (`\u0067`, `\/`) keeps a shared pattern from matching, and the env rule
 * reads the decoded value. An added pattern can match the token on the written
 * line. The key is still the env rule's finding, with the name and the
 * confidence it has without the token, and the token is a finding of its own.
 *
 * Spawns the built entry point (`dist/cli.js`) in a sandbox with its own home,
 * so no file of this machine is read. Every credential-shaped value is built
 * at run time from parts.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { ADDED_PATTERNS, SHARED_PATTERNS } from './patterns';
import { readMcpEnv } from './mcp/env-secrets';
import { type Sandbox, type Run, git, githubToken, leaksRun, makeSandbox, removeSandbox, runCli, seeded, server, write } from './mcp-env-secret.test-support';

let sb: Sandbox;
beforeEach(() => {
  sb = makeSandbox();
});
afterEach(() => {
  removeSandbox(sb);
});

const DIGITS = '1234567890';
const WORD = ['exam', 'ple'].join('');

/** A token of each added format that no pattern of the shared catalog matches. */
const TOKENS: Record<string, string> = {
  'azure-open': `${['Account', 'Key'].join('')}=${seeded(1, 86)}==`,
  'slack-open': `${['xo', 'xp'].join('')}-${seeded(2, 11, DIGITS)}-${seeded(3, 12, DIGITS)}-${seeded(4, 13, DIGITS)}-${seeded(5, 32)}`,
  'github-user-to-server': `${['gh', 'u_'].join('')}${seeded(6, 36)}`,
  'square-access-token': `${['EA', 'AA'].join('')}${seeded(7, 60)}`,
};
const ADDED_NAME = (id: string) => ADDED_PATTERNS.find((p) => p.id === id)!.name;

/** A key of the shared catalog, and the same key as a JSON string may write it. */
interface SharedKey {
  id: string;
  name: string;
  key: string;
  /** The key with one character as a JSON escape: the same value once decoded. */
  written: string;
  /** The parts of the key no output may hold a run of: not its scheme, which a pattern's id spells. */
  secret: string[];
}

const token = githubToken(31);
const password = seeded(33, 24);
const connection = `${['post', 'gres'].join('')}://${seeded(32, 8)}:${password}@db.internal.invalid:5432/app`;
const KEYS: SharedKey[] = [
  { id: 'github-pat', name: 'GitHub Token', key: token, written: `\\u0067${token.slice(1)}`, secret: [token] },
  { id: 'postgres', name: 'PostgreSQL Connection String', key: connection, written: connection.replace('://', ':\\/\\/'), secret: [password] },
];

/** A config of one server, one member to a line, with `key` written as `written` in the file. */
function config(value: string, shared: SharedKey): string {
  const text = `${JSON.stringify({ mcpServers: { svc: server({ SERVICE_TOKEN: value }) } }, null, 2)}\n`;
  expect(text.split(shared.key)).toHaveLength(2);
  return text.replace(shared.key, () => shared.written);
}

interface Finding {
  patternId: string;
  line: number;
  severity: string;
  confidence: number;
  confidenceTier: string;
}

/** The findings `scan --json` lists, and its exit code. */
function findingsOf(args: string[]): { code: number | null; out: string; findings: Finding[] } {
  const run = runCli(sb, ['scan', ...args, '--json']);
  const findings = (JSON.parse(run.stdout) as { findings: Finding[] }).findings.map(
    ({ patternId, line, severity, confidence, confidenceTier }) => ({ patternId, line, severity, confidence, confidenceTier }),
  );
  return { code: run.code, out: run.out, findings };
}

function staged(content: string): Run {
  expect(git(sb, ['init', '-q']).code).toBe(0);
  write(sb.project, '.mcp.json', content);
  expect(git(sb, ['add', '.mcp.json']).code).toBe(0);
  return runCli(sb, ['scan-staged']);
}

it('each fixture is what it is named: the written key decodes to the key, and only the decoded value holds it', () => {
  expect(Object.keys(TOKENS).sort()).toEqual(ADDED_PATTERNS.map((p) => p.id).sort());
  for (const shared of KEYS) {
    expect(SHARED_PATTERNS.filter((p) => p.regex.test(shared.key)).map((p) => p.id)).toEqual([shared.id]);
    expect(SHARED_PATTERNS.find((p) => p.id === shared.id)!.name).toBe(shared.name);
    for (const [id, added] of Object.entries(TOKENS)) {
      const value = `${shared.key} ${added}`;
      const text = config(value, shared);
      // The file is the same config: the env value decodes to the key and the token.
      expect(readMcpEnv(text).map((v) => v.value)).toEqual([value]);
      // On the line as written, the token's pattern matches and no shared pattern does.
      const line = text.split('\n').find((l) => l.includes(added))!;
      expect(SHARED_PATTERNS.filter((p) => p.regex.test(line)).map((p) => p.id)).toEqual([]);
      expect(ADDED_PATTERNS.filter((p) => p.regex.test(line)).map((p) => p.id)).toEqual([id]);
    }
  }
});

describe('a shared-catalog key written with a JSON escape keeps its finding beside a token of an added format (#135)', () => {
  for (const shared of KEYS) {
    for (const [id, added] of Object.entries(TOKENS)) {
      const value = `${shared.key} ${added}`;

      it(`${shared.id} and ${id}: scan lists the key as it does without the token, and the token, in a directory and as a named file`, () => {
        for (const target of ['.', '.mcp.json']) {
          write(sb.project, '.mcp.json', config(shared.key, shared));
          const alone = findingsOf([target]);
          expect(alone.findings.map((f) => f.patternId), target).toEqual([shared.id]);
          expect(alone.code, target).toBe(1);

          write(sb.project, '.mcp.json', config(value, shared));
          const both = findingsOf([target]);
          expect(both.findings.map((f) => f.patternId).sort(), target).toEqual([shared.id, id].sort());
          // The key's finding is the one it is without the token: line, severity, confidence and tier.
          expect(both.findings.find((f) => f.patternId === shared.id), target).toEqual(alone.findings[0]);
          expect(both.code, target).toBe(1);
          expect(leaksRun(both.out, [...shared.secret, added]), target).toBe(false);

          const text = runCli(sb, ['scan', target]);
          expect(text.out, target).toContain(shared.name);
          expect(text.out, target).toContain(ADDED_NAME(id));
          expect(text.code, target).toBe(1);
          expect(leaksRun(text.out, [...shared.secret, added]), target).toBe(false);
        }
      });

      it(`${shared.id} and ${id}: scan-staged and verify name the key and the token`, () => {
        const committed = staged(config(value, shared));
        expect(committed.out).toContain(shared.name);
        expect(committed.out).toContain(ADDED_NAME(id));
        expect(committed.code).toBe(1);
        expect(leaksRun(committed.out, [...shared.secret, added])).toBe(false);

        const verified = runCli(sb, ['verify']);
        expect(verified.out).toContain(shared.name);
        expect(verified.out).toContain(ADDED_NAME(id));
        expect(verified.code).toBe(1);
        expect(leaksRun(verified.out, [...shared.secret, added])).toBe(false);
      });
    }
  }

  it('scan --show-placeholders lists a placeholder key written with an escape beside the token', () => {
    const shared = KEYS[0];
    const placeholder = `${shared.key.slice(0, 4)}${WORD}${seeded(41, 29)}`;
    const written: SharedKey = { ...shared, key: placeholder, written: `\\u0067${placeholder.slice(1)}`, secret: [placeholder] };
    const added = TOKENS['github-user-to-server'];
    for (const target of ['.', '.mcp.json']) {
      write(sb.project, '.mcp.json', config(placeholder, written));
      const alone = findingsOf([target, '--show-placeholders']);
      expect(alone.findings.map((f) => f.patternId), target).toEqual([shared.id]);

      write(sb.project, '.mcp.json', config(`${placeholder} ${added}`, written));
      const both = findingsOf([target, '--show-placeholders']);
      expect(both.findings.map((f) => f.patternId).sort(), target).toEqual([shared.id, 'github-user-to-server'].sort());
      expect(both.findings.find((f) => f.patternId === shared.id), target).toEqual(alone.findings[0]);
      expect(both.code, target).toBe(1);
      expect(leaksRun(both.out, [placeholder, added]), target).toBe(false);
    }
  });
});
