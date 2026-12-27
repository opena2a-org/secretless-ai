/**
 * The number of hidden placeholders `scan`, `verify` and `scan-staged` print
 * does not drop because a pattern was added after the shared catalog (#135).
 *
 * Two routes. A placeholder in an MCP server's env is counted by the env rule,
 * also on a line the credential patterns are not run on, or are not run to the
 * end of. And a placeholder of the shared catalog is counted also when a
 * credential an added pattern reports shares characters with it.
 *
 * Spawns the built entry point (`dist/cli.js`) in a sandbox with its own home,
 * so no file of this machine is read. Every credential-shaped value is built
 * at run time from parts.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { ADDED_PATTERNS, SHARED_PATTERNS } from './patterns';
import { type Sandbox, type Run, git, githubToken, leaksRun, makeSandbox, removeSandbox, runCli, seeded, server, write } from './mcp-env-secret.test-support';

let sb: Sandbox;
beforeEach(() => {
  sb = makeSandbox();
});
afterEach(() => {
  removeSandbox(sb);
});

const WORD = ['exam', 'ple'].join('');
const DIGITS = '1234567890';
const GHU = ['gh', 'u_'].join('');

/** A placeholder of each added format that no pattern of the shared catalog matches. */
const PLACEHOLDERS: Record<string, string> = {
  'azure-open': `${['Account', 'Key'].join('')}=${seeded(1, 79)}${WORD}==`,
  'slack-open': `${['xo', 'xp'].join('')}-${seeded(2, 11, DIGITS)}-${seeded(3, 12, DIGITS)}-${seeded(4, 13, DIGITS)}-${WORD}${seeded(5, 25)}`,
  'github-user-to-server': `${GHU}${WORD}${seeded(6, 29)}`,
  'square-access-token': `${['EA', 'AA'].join('')}${WORD}${seeded(7, 53)}`,
};

const SCAN_ONE = '1 value looked like a placeholder and was hidden.';
const VERIFY_ONE = '1 value in AI context looked like a placeholder and was not counted.';

/** A config of one server on one line. */
const oneLine = (env: Record<string, string>, command?: string) => `${JSON.stringify({ mcpServers: { svc: server(env, command) } })}\n`;

/** A one-line config longer than a line the patterns are run on. */
const longLine = (env: Record<string, string>) => oneLine(env, `run-${'a'.repeat(4200)}`);

function staged(file: string, content: string): Run {
  expect(git(sb, ['init', '-q']).code).toBe(0);
  write(sb.project, file, content);
  expect(git(sb, ['add', file]).code).toBe(0);
  return runCli(sb, ['scan-staged']);
}

/** The findings `scan --json` lists, and its exit code. */
function findingsOf(args: string[]): { code: number | null; ids: string[] } {
  const run = runCli(sb, ['scan', ...args, '--json']);
  return { code: run.code, ids: (JSON.parse(run.stdout) as { findings: Array<{ patternId: string }> }).findings.map((f) => f.patternId) };
}

it('each placeholder is one an added pattern matches and the shared catalog does not', () => {
  expect(Object.keys(PLACEHOLDERS).sort()).toEqual(ADDED_PATTERNS.map((p) => p.id).sort());
  for (const [id, value] of Object.entries(PLACEHOLDERS)) {
    expect(ADDED_PATTERNS.filter((p) => p.regex.test(value)).map((p) => p.id)).toEqual([id]);
    expect(SHARED_PATTERNS.filter((p) => p.regex.test(value)).map((p) => p.id)).toEqual([]);
  }
});

describe('a placeholder of an added format in an MCP server env is counted once (#135)', () => {
  for (const [id, value] of Object.entries(PLACEHOLDERS)) {
    it(`${id}: verify counts it in .windsurf/mcp.json, whose lines the patterns are not run on`, () => {
      // With one of the variables it looks for set, verify passes: exit code 0 says no finding.
      sb.env.GITHUB_TOKEN = 'set';
      write(sb.project, '.windsurf/mcp.json', oneLine({ SERVICE_TOKEN: value }));
      const run = runCli(sb, ['verify']);
      expect(run.out).toContain(VERIFY_ONE);
      expect(run.code).toBe(0);
      expect(leaksRun(run.out, [value])).toBe(false);
    });

    it(`${id}: scan counts it on a config line over 4096 characters, in a directory and as a named file`, () => {
      write(sb.project, '.mcp.json', longLine({ SERVICE_TOKEN: value }));
      for (const target of ['.', '.mcp.json']) {
        const run = runCli(sb, ['scan', target]);
        expect(run.out, target).toContain(SCAN_ONE);
        expect(run.code, target).toBe(0);
        expect(leaksRun(run.out, [value]), target).toBe(false);
      }
    });

    it(`${id}: scan and scan-staged count it once on a line that holds a \${NAME} reference`, () => {
      const content = oneLine({ SERVICE_TOKEN: value, OTHER_TOKEN: '${OTHER_TOKEN}' });
      const committed = staged('.mcp.json', content);
      expect(committed.out).toContain(SCAN_ONE);
      expect(committed.code).toBe(0);
      const run = runCli(sb, ['scan', '.']);
      expect(run.out).toContain(SCAN_ONE);
      expect(run.code).toBe(0);
    });

    it(`${id}: verify and scan-staged count it beside a key that ends the pattern run on its line`, () => {
      const content = oneLine({ FIRST_TOKEN: githubToken(11), SERVICE_TOKEN: value });
      const committed = staged('.mcp.json', content);
      expect(committed.out).toContain(SCAN_ONE);
      expect(committed.code).toBe(1);
      const verified = runCli(sb, ['verify']);
      expect(verified.out).toContain(VERIFY_ONE);
      expect(verified.code).toBe(1);
    });

    it(`${id}: a line the patterns are run on counts it once, not once for each rule`, () => {
      const committed = staged('.mcp.json', oneLine({ SERVICE_TOKEN: value }));
      expect(committed.out).toContain(SCAN_ONE);
      expect(committed.code).toBe(0);
      const run = runCli(sb, ['scan', '.']);
      expect(run.out).toContain(SCAN_ONE);
      expect(run.code).toBe(0);
      expect(runCli(sb, ['verify']).out).toContain(VERIFY_ONE);
    });
  }
});

describe('a placeholder of the shared catalog that shares characters with an added finding stays in the count (#135)', () => {
  // The GitLab pattern reads the whole run as one placeholder; the token in it
  // stands from its own prefix and is a finding.
  const token = `${GHU}${seeded(21, 36)}`;
  const line = `${['glp', 'at-'].join('')}${WORD}-${token}`;

  it('scan reports the token and still says one value was hidden', () => {
    write(sb.project, 'settings.js', `const v = "${line}";\n`);
    const run = runCli(sb, ['scan', '.']);
    expect(run.out).toContain(SCAN_ONE);
    expect(run.code).toBe(1);
    expect(leaksRun(run.out, [token])).toBe(false);
    expect(findingsOf(['.'])).toEqual({ code: 1, ids: ['github-user-to-server'] });
  });

  it('scan says the same for a config file', () => {
    write(sb.project, 'CLAUDE.md', `# Project\n\n${line}\n`);
    const run = runCli(sb, ['scan', '.']);
    expect(run.out).toContain(SCAN_ONE);
    expect(run.code).toBe(1);
  });

  it('verify and scan-staged report the token and count the value', () => {
    const committed = staged('CLAUDE.md', `# Project\n\n${line}\n`);
    expect(committed.out).toContain(SCAN_ONE);
    expect(committed.code).toBe(1);
    const verified = runCli(sb, ['verify']);
    expect(verified.out).toContain(VERIFY_ONE);
    expect(verified.code).toBe(1);
  });
});
