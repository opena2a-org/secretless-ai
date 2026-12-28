/**
 * The lines `scan`, `verify` and `scan-staged` print for a placeholder that a
 * fixed-length entry and its open entry both match (#135): one value, said as
 * one. Spawns the built entry point (`dist/cli.js`) in a sandbox with its own
 * home, so no file of this machine is read.
 *
 * Every credential-shaped value is built at run time from parts.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { type Sandbox, git, makeSandbox, removeSandbox, runCli, write } from './mcp-env-secret.test-support';

let sb: Sandbox;
beforeEach(() => {
  sb = makeSandbox();
});
afterEach(() => {
  removeSandbox(sb);
});

const WORD = ['exam', 'ple'].join('');
const AZURE = `${['Account', 'Key'].join('')}=${'x'.repeat(43)}=`;
const SLACK = `${['xo', 'xb'].join('')}-${'1357924680'}1-${'2468013579'}24-${'aB3dE5gH7jK9mN1pQ'}${WORD}`;

const CASES: Record<string, string> = {
  'a 44-character Azure key': AZURE,
  'a two-group Slack token': SLACK,
};

describe('the hidden count says one for a placeholder two entries match (#135)', () => {
  for (const [what, value] of Object.entries(CASES)) {
    it(`scan says 1 value for ${what}, and shows one finding under --show-placeholders`, () => {
      write(sb.project, 'settings.js', `const v = "${value}";\n`);
      const hidden = runCli(sb, ['scan', '.']);
      expect(hidden.code).toBe(0);
      expect(hidden.out).toContain('1 value looked like a placeholder and was hidden.');
      const shown = runCli(sb, ['scan', '.', '--show-placeholders', '--json']);
      expect(shown.code).toBe(1);
      expect((JSON.parse(shown.stdout) as { findings: unknown[] }).findings).toHaveLength(1);
    });

    it(`verify says 1 value for ${what}`, () => {
      write(sb.project, 'CLAUDE.md', `# Project\n\n${value}\n`);
      const verified = runCli(sb, ['verify']);
      expect(verified.out).toContain('1 value in AI context looked like a placeholder and was not counted.');
    });

    it(`scan-staged says 1 value for ${what}`, () => {
      expect(git(sb, ['init', '-q']).code).toBe(0);
      write(sb.project, 'settings.js', `const v = "${value}";\n`);
      expect(git(sb, ['add', 'settings.js']).code).toBe(0);
      const staged = runCli(sb, ['scan-staged']);
      expect(staged.code).toBe(0);
      expect(staged.out).toContain('1 value looked like a placeholder and was hidden.');
    });
  }

  it('scan says 2 values for the two of them in one file', () => {
    write(sb.project, 'settings.js', `const a = "${AZURE}";\nconst b = "${SLACK}";\n`);
    const hidden = runCli(sb, ['scan', '.']);
    expect(hidden.code).toBe(0);
    expect(hidden.out).toContain('2 values looked like a placeholder and were hidden.');
  });
});
