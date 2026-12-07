import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { findSecretValueProblem, unstorableSecretError } from './secret-value';

/**
 * Printed guidance and the docs name a way to give a credential that keeps it
 * off the command line: the hidden prompt, a pipe, `--from-clipboard`, an
 * environment variable or `--env <VAR>`. A value on a command line is in shell
 * history and, for the life of the process, in `ps` for every local user.
 *
 * The flags that still take a value (`vault register --value`, `broker start
 * --aim-token`) stay in their option lists, each with the note that says where
 * the value ends up. What these tests refuse is a command someone would copy:
 * `secret set NAME=<value>`, `vault register <ns> --value <value>`,
 * `broker start --aim-token <token>`, `setx NAME "<value>"`.
 */

const REPO_ROOT = path.resolve(__dirname, '..');

function filesUnder(rel: string, keep: (name: string) => boolean): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of fs.readdirSync(path.join(REPO_ROOT, dir), { withFileTypes: true })) {
      const child = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(child);
      else if (keep(entry.name)) out.push(child);
    }
  };
  walk(rel);
  return out;
}

/** Source that prints guidance, and the pages a user copies commands from. */
const SWEPT = [
  ...filesUnder('src', (n) => n.endsWith('.ts') && !n.endsWith('.test.ts')),
  ...filesUnder('docs', (n) => n.endsWith('.md')),
  'README.md',
];

interface Rule {
  name: string;
  /** A line this matches shows a credential value on a command line. */
  test: (line: string) => boolean;
}

const RULES: Rule[] = [
  {
    // `NAME=VALUE` itself is the name of the form, said where its exposure
    // is described; any other right-hand side is a value to type.
    name: 'secret set NAME=<value>',
    test: (line) => /\bsecret\s+set\s+(?:--\S+\s+)*[A-Za-z_$][\w${}-]*=(?![\s`'"]|VALUE\b)\S/.test(line),
  },
  {
    name: 'a command with --value',
    test: (line) => /(?:\bvault\s+(?:register|rotate)\b|secretless-ai\b).*--value(?:\s+|=)[^\s`]/.test(line),
  },
  {
    name: 'an option row for --value without the note',
    test: (line) => /^\s*['"`]?\s*--value <value>\s/.test(line) && !line.includes('shell history keeps it'),
  },
  {
    name: 'broker start --aim-token <token>',
    test: (line) => /\bbroker\s+start\b.*--aim-token\b/.test(line),
  },
  {
    name: 'an option row for --aim-token without the note',
    test: (line) => /--aim-token\b.*<token>/.test(line) && !line.includes('prefer env SECRETLESS_AIM_TOKEN'),
  },
  {
    name: 'setx NAME "<value>"',
    test: (line) => /\bsetx\s+\S+\s+["']?</.test(line),
  },
];

describe('no printed guidance or doc puts a credential value on a command line', () => {
  it('sweeps a real set of files', () => {
    expect(SWEPT).toContain(path.join('src', 'secret-value.ts'));
    expect(SWEPT).toContain(path.join('src', 'commands', 'vault.ts'));
    expect(SWEPT).toContain(path.join('src', 'commands', 'broker.ts'));
    expect(SWEPT).toContain(path.join('docs', 'use-cases', 'bring-your-own-vault.md'));
    expect(SWEPT).toContain(path.join('docs', 'use-cases', 'run-broker.md'));
  });

  it.each(RULES.map((r) => [r.name, r] as const))('%s', (_name, rule) => {
    const found: string[] = [];
    for (const rel of SWEPT) {
      const lines = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8').split('\n');
      lines.forEach((line, i) => {
        if (rule.test(line)) found.push(`${rel}:${i + 1}: ${line.trim()}`);
      });
    }
    expect(found).toEqual([]);
  });

  it.each([
    ['secret set API_KEY=<value>', 'secret set NAME=<value>'],
    ['secretless-ai secret set MY_KEY=ghp_x', 'secret set NAME=<value>'],
    ['secretless-ai vault register github --value <value>', 'a command with --value'],
    ['    secretless-ai vault rotate github --value=<value>', 'a command with --value'],
    ["    --value <value>       Value as an argument", 'an option row for --value without the note'],
    ['npx secretless-ai broker start --aim-token <bearer-token>', 'broker start --aim-token <token>'],
    ["'--aim-token': ['<token>', 'Bearer token for AIM auth'],", 'an option row for --aim-token without the note'],
    ['Run: setx OPENAI_API_KEY "<value>"', 'setx NAME "<value>"'],
  ])('CONTROL: the rules catch %s', (line, ruleName) => {
    const rule = RULES.find((r) => r.name === ruleName)!;
    expect(rule.test(line)).toBe(true);
  });

  it.each([
    '`secret set NAME=VALUE` puts the value in shell history.',
    'npx secretless-ai secret set MY_KEY',
    'gh auth token | secretless-ai vault register github',
    'secretless-ai vault register aws --env AWS_SECRET_ACCESS_KEY',
    '    --value <value>          Value as an argument (shell history keeps it);',
    '// The note `vault register --value` carries in its help',
  ])('CONTROL: the rules pass %s', (line) => {
    expect(RULES.filter((r) => r.test(line)).map((r) => r.name)).toEqual([]);
  });

  it('the refusal of an unstorable value names a way that keeps it off the command line', () => {
    const pasted = '\u001b[200~' + ['FAKE', 'pasted', 'value'].join('-') + '\u001b[201~';
    const message = unstorableSecretError('API_KEY', findSecretValueProblem(pasted)!).message;

    expect(message).not.toMatch(/API_KEY=/);
    expect(message).toContain('secretless-ai secret set API_KEY --from-clipboard');
    expect(message).toContain('| secretless-ai secret set API_KEY');
  });
});
