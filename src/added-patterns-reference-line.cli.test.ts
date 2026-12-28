/**
 * On a line that holds a `${NAME}` reference, the shared catalog is run only
 * when the line holds a prefix of one of its own patterns, as before a pattern
 * was added after the catalog (#135). A `ghu_` or `EAAA` token on such a line
 * is a finding of its own and does not make the shared catalog read the line.
 *
 * In a project MCP config this decides what the env rule reports. A value
 * with a `${NAME}` reference, a 44-character Azure key and a key of the
 * shared catalog written with a JSON escape holds no prefix of the shared
 * catalog on its line, so the env rule reports the value under the first
 * shared pattern that matches it once decoded. With a `ghu_` or `EAAA` token
 * added to the value, that finding is still listed, as it is without the
 * token, and the token is listed beside it.
 *
 * Spawns the built entry point (`dist/cli.js`) in a sandbox with its own home,
 * so no file of this machine is read. Every credential-shaped value is built
 * at run time from parts.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { ADDED_PATTERNS, CREDENTIAL_PREFIX_QUICK_CHECK, SHARED_PATTERNS, SHARED_PREFIX_QUICK_CHECK } from './patterns';
import { readMcpEnv, vendorMatchOf } from './mcp/env-secrets';
import { type Sandbox, type Run, git, githubToken, leaksRun, makeSandbox, removeSandbox, runCli, seeded, server, write } from './mcp-env-secret.test-support';

let sb: Sandbox;
beforeEach(() => {
  sb = makeSandbox();
});
afterEach(() => {
  removeSandbox(sb);
});

const UPPER_DIGITS = 'ABCDEFGHJKLMNPQRSTUVWYZ23456789';
const REFERENCE = ['$', '{NAME}'].join('');

/** The first value from `seed` up that holds no prefix of the shared catalog's quick check (`AAAA` is one). */
function clearOfSharedPrefix(seed: number, make: (seed: number) => string): string {
  for (let s = seed; ; s++) {
    const value = make(s);
    if (!SHARED_PREFIX_QUICK_CHECK.test(value)) return value;
  }
}

/** The tokens of an added format whose prefix the quick check of every pattern knows and the shared catalog's does not. */
const TOKENS: Record<string, string> = {
  'github-user-to-server': clearOfSharedPrefix(6, (s) => `${['gh', 'u_'].join('')}${seeded(s, 36)}`),
  'square-access-token': clearOfSharedPrefix(7, (s) => `${['EA', 'AA'].join('')}${seeded(s, 60)}`),
};
const nameOf = (id: string) => [...SHARED_PATTERNS, ...ADDED_PATTERNS].find((p) => p.id === id)!.name;

/** A 44-character key the shared `azure` pattern matches, which has no prefix in a quick check. */
const azureKey = `${['Account', 'Key'].join('')}=${seeded(51, 43)}=`;

/** A key of the shared catalog, and the same key as a JSON string may write it. */
interface SharedKey {
  id: string;
  key: string;
  /** The key with its first character as a JSON escape: the same value once decoded. */
  written: string;
  /** The pattern the value is reported under without a token: the first of the shared catalog that matches it decoded. */
  reportedAs: string;
}

const awsKey = `${['AK', 'IA'].join('')}${seeded(52, 16, UPPER_DIGITS)}`;
const pat = githubToken(53);
const KEYS: SharedKey[] = [
  // Before `azure` in the catalog: the value is reported under the key's pattern.
  { id: 'aws-access', key: awsKey, written: `\\u0041${awsKey.slice(1)}`, reportedAs: 'aws-access' },
  // After `azure` in the catalog: the value is reported as the Azure key.
  { id: 'github-pat', key: pat, written: `\\u0067${pat.slice(1)}`, reportedAs: 'azure' },
];

/** The env value: the reference, then `added` when given, the Azure key and the shared key. */
const valueOf = (shared: SharedKey, added?: string) => [REFERENCE, ...(added === undefined ? [] : [added]), azureKey, shared.key].join(' ');

/** A config of one server, one member to a line, with the shared key written with its escape in the file. */
function config(shared: SharedKey, added?: string): string {
  const text = `${JSON.stringify({ mcpServers: { svc: server({ SERVICE_TOKEN: valueOf(shared, added) }) } }, null, 2)}\n`;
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

it('each fixture is what it is named: only the token gives the line a prefix, and only the decoded value holds the shared key', () => {
  expect(SHARED_PATTERNS.filter((p) => p.regex.test(azureKey)).map((p) => p.id)).toEqual(['azure']);
  expect(azureKey.slice(azureKey.indexOf('=') + 1)).toHaveLength(44);
  for (const shared of KEYS) {
    expect(SHARED_PATTERNS.filter((p) => p.regex.test(shared.key)).map((p) => p.id)).toEqual([shared.id]);
    // What the env rule reads without a token: the decoded value, by the shared catalog.
    expect(vendorMatchOf(valueOf(shared), false, SHARED_PATTERNS)?.pattern.id).toBe(shared.reportedAs);

    const alone = config(shared);
    const aloneLine = alone.split('\n').find((l) => l.includes(azureKey))!;
    expect(/\$\{[A-Z_]+\}/.test(aloneLine)).toBe(true);
    expect(CREDENTIAL_PREFIX_QUICK_CHECK.test(aloneLine)).toBe(false);

    for (const [id, added] of Object.entries(TOKENS)) {
      const text = config(shared, added);
      // The file is the same config: the env value decodes to the reference, the token and both keys.
      expect(readMcpEnv(text).map((v) => v.value)).toEqual([valueOf(shared, added)]);
      const line = text.split('\n').find((l) => l.includes(added))!;
      expect(/\$\{[A-Z_]+\}/.test(line)).toBe(true);
      // The token's prefix is the only one on the line.
      expect(SHARED_PREFIX_QUICK_CHECK.test(line)).toBe(false);
      expect(CREDENTIAL_PREFIX_QUICK_CHECK.test(line)).toBe(true);
      // On the line as written, the Azure key is the shared catalog's one match and the token the added patterns' one.
      expect(SHARED_PATTERNS.filter((p) => p.regex.test(line)).map((p) => p.id)).toEqual(['azure']);
      expect(ADDED_PATTERNS.filter((p) => p.regex.test(line) && p.id !== 'azure-open').map((p) => p.id)).toEqual([id]);
    }
  }
});

describe('a `ghu_` or `EAAA` token on a line with a `${NAME}` reference leaves the line to the env rule, as without the token (#135)', () => {
  for (const shared of KEYS) {
    for (const [id, added] of Object.entries(TOKENS)) {
      it(`${shared.id} and ${id}: scan lists what it lists without the token, and the token, in a directory and as a named file`, () => {
        for (const target of ['.', '.mcp.json']) {
          write(sb.project, '.mcp.json', config(shared));
          const alone = findingsOf([target]);
          expect(alone.findings.map((f) => f.patternId), target).toEqual([shared.reportedAs]);
          expect(alone.code, target).toBe(1);

          write(sb.project, '.mcp.json', config(shared, added));
          const both = findingsOf([target]);
          expect(both.findings.map((f) => f.patternId).sort(), target).toEqual([shared.reportedAs, id].sort());
          // The finding made without the token is made with it: line, severity, confidence and tier.
          expect(both.findings.find((f) => f.patternId === shared.reportedAs), target).toEqual(alone.findings[0]);
          expect(both.code, target).toBe(1);
          expect(leaksRun(both.out, [shared.key, azureKey, added]), target).toBe(false);

          const text = runCli(sb, ['scan', target]);
          expect(text.out, target).toContain(nameOf(shared.reportedAs));
          expect(text.out, target).toContain(nameOf(id));
          expect(text.code, target).toBe(1);
          expect(leaksRun(text.out, [shared.key, azureKey, added]), target).toBe(false);
        }
      });

      it(`${shared.id} and ${id}: scan-staged names what it names without the token, and the token`, () => {
        const alone = staged(config(shared));
        expect(alone.out).toContain(nameOf(shared.reportedAs));
        expect(alone.code).toBe(1);

        write(sb.project, '.mcp.json', config(shared, added));
        expect(git(sb, ['add', '.mcp.json']).code).toBe(0);
        const both = runCli(sb, ['scan-staged']);
        expect(both.out).toContain(nameOf(shared.reportedAs));
        expect(both.out).toContain(nameOf(id));
        expect(both.code).toBe(1);
        expect(leaksRun(both.out, [shared.key, azureKey, added])).toBe(false);
      });
    }
  }

  it('in a source file, the token on such a line is a finding and the Azure key is not read, as without the token', () => {
    const added = TOKENS['github-user-to-server'];
    write(sb.project, 'settings.js', `const a = "${REFERENCE} ${azureKey}";\n`);
    const alone = findingsOf(['.']);
    expect(alone.findings).toEqual([]);
    expect(alone.code).toBe(0);

    write(sb.project, 'settings.js', `const a = "${REFERENCE} ${added} ${azureKey}";\n`);
    const both = findingsOf(['.']);
    expect(both.findings.map((f) => f.patternId)).toEqual(['github-user-to-server']);
    expect(both.code).toBe(1);
    expect(leaksRun(both.out, [azureKey, added])).toBe(false);
  });
});
