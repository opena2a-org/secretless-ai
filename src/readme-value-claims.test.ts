import { describe, it, expect } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { PUSH_TARGETS, type PushTargetType } from './secret-push';

/**
 * The README said "Secretless never reads or transmits credential values it
 * manages" and "Values never enter AI context, transcripts, or shell history"
 * (#339). Neither held: `run`, `env` and the shell hook read values to inject
 * them, `clean` and `watch` read them to find them in transcripts, `secret set`
 * compares them, and `secret push` sends them in an HTTPS body to a cloud
 * store. The README's own text names `secret set NAME=VALUE` as putting a value
 * in shell history. What holds is narrower: no value goes to OpenA2A, and a
 * value is read when a command the user runs needs it. These tests keep the
 * absolute wording out and hold the replacement to the CLI it describes. The
 * replacement line moved with "Verifying what was installed" to
 * docs/install.md, and the pages the README's sections moved to are read for
 * the absolute wording as the README is.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const read = (rel: string) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
const README = read('README.md');
const INSTALL_DOC_PATH = 'docs/install.md';
const MOVED_TO = [INSTALL_DOC_PATH, 'docs/how-it-works.md', 'docs/managing-secrets.md', 'docs/commands.md'];
const FENCE = /^\s*(```|~~~)/;

/** Lines outside fenced code blocks. */
function proseLines(text: string): string[] {
  const out: string[] = [];
  let inFence = false;
  for (const line of text.split('\n')) {
    if (FENCE.test(line)) { inFence = !inFence; continue; }
    if (!inFence) out.push(line);
  }
  return out;
}

/** Commands `cli.ts` dispatches, read from its `case` labels and pre-switch checks. */
function dispatchedCommands(): Set<string> {
  const cli = fs.readFileSync(path.join(REPO_ROOT, 'src', 'cli.ts'), 'utf-8');
  const commands = new Set<string>();
  for (const m of cli.matchAll(/^\s*case '([a-z][a-z-]*)':/gm)) commands.add(m[1]);
  for (const m of cli.matchAll(/command === '([a-z][a-z-]*)'/g)) commands.add(m[1]);
  return commands;
}

/** The store each `secret push --to` target writes to, as the README names it. */
const PUSH_TARGET_NAMES: Record<PushTargetType, string> = {
  'azure-kv': 'Azure Key Vault',
  vault: 'HashiCorp Vault',
  'gcp-sm': 'GCP Secret Manager',
};

const VALUE_LINE_START = 'Secretless sends no credential value to OpenA2A';

describe('README statements about reading and sending credential values', () => {
  const prose = [README, ...MOVED_TO.map(read)].flatMap(proseLines);
  const installProse = proseLines(read(INSTALL_DOC_PATH));

  it('no line says Secretless never reads or never transmits the values it manages', () => {
    expect(prose.filter((l) => /\bnever (reads|transmits)\b/i.test(l))).toEqual([]);
  });

  it('no line says values never reach shell history while the README names a form that puts one there', () => {
    expect(README).toMatch(/`secret set NAME=VALUE` puts (it|the value) in shell history/);
    expect(prose.filter((l) => /never enter[^.]*shell history/i.test(l))).toEqual([]);
  });

  it('states that no value goes to OpenA2A, and the Telemetry section backs it', () => {
    const line = installProse.find((l) => l.startsWith(VALUE_LINE_START));
    expect(line, `${INSTALL_DOC_PATH} must keep its "${VALUE_LINE_START}" line`).toBeDefined();
    expect(line).toContain('[telemetry](../README.md#telemetry)');
    const at = README.indexOf('\n## Telemetry\n');
    expect(at, 'README.md must keep its "## Telemetry" section').toBeGreaterThan(-1);
    const telemetry = README.slice(at);
    expect(telemetry).toMatch(/An event holds no scanned secret, no file path, no env-var value, no rule content and no IP address field\./);
  });

  it('names only commands the CLI dispatches, and every store `secret push` writes to', () => {
    const line = installProse.find((l) => l.startsWith(VALUE_LINE_START))!;
    const commands = dispatchedCommands();
    const named = [...line.matchAll(/`(?:secretless-ai )?([a-z][a-z-]*)(?: [a-z-]+)?`/g)].map((m) => m[1]);
    expect(named).toContain('secret');
    for (const command of named) {
      expect(commands.has(command), `\`${command}\` is not a command cli.ts dispatches`).toBe(true);
    }
    expect(line).toContain('`secret push`');
    for (const target of PUSH_TARGETS) {
      expect(line, `the line must name the store \`--to ${target}\` writes to`).toContain(PUSH_TARGET_NAMES[target]);
    }
  });
});

/**
 * The README called the usage data "anonymous" in the sentence that lists "a
 * stable per-machine `install_id`" among its fields. A value that is the same
 * on every run from one machine links those runs to each other, so the word
 * did not fit what is sent. Three docs pages, the page on removal and the help
 * for `telemetry` used it for the same data. The README also said "no IPs":
 * an event has no such field, but the request reaches the Registry from the
 * user's network address like any other. These tests keep that word, and the
 * other words that state more than the code shows, out of every text that
 * describes the usage data, and hold the README to the fields it names.
 */

/** Words that say more about the usage data than the list of fields does. */
const OVERSTATED = /anonymous|anonymized|anonymised|prevents|guarantees|compliant|identifies no one|sees nothing sensitive/i;

/** What the README says an event holds, each as the README writes it. */
const EVENT_FIELDS = [
  'tool name (`secretless-ai`)',
  'version',
  '`event` type (`command` or `error`)',
  'command name (`scan`, `init`, etc.',
  'sent as `unknown`',
  'success',
  'duration',
  'platform',
  'Node major version',
  'a stable per-machine `install_id`',
];

/** The docs lines that describe the usage data: the page, and the words each line holds. */
const USAGE_DATA_LINES: Array<[string, string]> = [
  ['docs/glossary.md', 'The usage data Secretless sends unless something turns it off.'],
  ['docs/llm-instructions.md', 'turns usage telemetry off for that run'],
  ['docs/use-cases/telemetry-off.md', 'Secretless sends usage data unless something turns it off.'],
  ['docs/use-cases/remove-from-machine.md', 'while telemetry is on, a per-machine `installId`'],
];

/** The README's Telemetry section, from its heading to the next one. */
function telemetrySection(): string {
  const at = README.indexOf('\n## Telemetry\n');
  expect(at, 'README.md must keep its "## Telemetry" section').toBeGreaterThan(-1);
  const rest = README.slice(at + 1);
  const next = rest.indexOf('\n## ');
  return next === -1 ? rest : rest.slice(0, next);
}

/** Lines of `text` that hold one of the overstated words. */
function overstated(text: string): string[] {
  return text.split('\n').filter((l) => OVERSTATED.test(l));
}

describe('statements about the usage data name what is sent', () => {
  const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');

  /** What the built CLI prints for `args`, run in an empty directory with telemetry off. */
  function help(args: string[]): string {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'usage-data-help-'));
    try {
      const env: NodeJS.ProcessEnv = { ...process.env, OPENA2A_TELEMETRY: 'off', NO_COLOR: '1', HOME: tmp, XDG_CONFIG_HOME: path.join(tmp, '.config') };
      delete env.SECRETLESS_CLI_PREFIX;
      const res = spawnSync(process.execPath, [CLI_PATH, ...args], { encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'], cwd: tmp, env });
      expect(res.status, res.stderr).toBe(0);
      return res.stdout;
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }

  it('the pattern finds each overstated word in any letter case, and none in a plain list of fields', () => {
    for (const word of ['anonymous', 'Anonymized', 'ANONYMISED', 'Prevents', 'guarantees', 'Compliant', 'Identifies No One', 'sees nothing sensitive']) {
      expect(overstated(`The usage data is ${word}.`), word).toHaveLength(1);
    }
    expect(overstated('An event holds the tool name, version and the `install_id`.')).toEqual([]);
  });

  it('the README Telemetry section holds none of the overstated words', () => {
    expect(overstated(telemetrySection())).toEqual([]);
  });

  it('the README Telemetry section names `install_id` and every field of an event', () => {
    const section = telemetrySection();
    const sentence = section.split('\n').find((l) => l.startsWith('Secretless sends ') && l.includes('usage data to the OpenA2A Registry: '));
    expect(sentence, 'the section must keep the sentence that lists what an event holds').toBeDefined();
    for (const field of EVENT_FIELDS) {
      expect(sentence, `the sentence must name: ${field}`).toContain(field);
    }
    expect(section).toContain('`install_id`');
  });

  it('the README says an event has no IP address field, and that the request comes from a network address', () => {
    const section = telemetrySection();
    expect(section).toMatch(/no env-var value\b[^\n]*\bno IP address field\./);
    expect(section).toContain('Like any request, it reaches the Registry from your network address.');
    expect(section).not.toMatch(/\bno IPs\b/i);
  });

  it.each(USAGE_DATA_LINES)('%s describes the usage data without an overstated word', (page, words) => {
    const lines = read(page).split('\n');
    const line = lines.find((l) => l.includes(words));
    expect(line, `${page} must keep a line holding "${words}"`).toBeDefined();
    expect(overstated(line!)).toEqual([]);
    const about = lines.filter((l) => /telemetry|usage data|install_?id/i.test(l));
    expect(about).toContain(line);
    expect(about.filter((l) => OVERSTATED.test(l))).toEqual([]);
  });

  it('the general help describes the telemetry command without an overstated word', () => {
    const out = help(['--help']);
    const line = out.split('\n').find((l) => l.includes('telemetry [on|off|status]'));
    expect(line, 'the general help must list the telemetry command').toBeDefined();
    expect(line).toContain('Show or change usage telemetry');
    expect(overstated(out)).toEqual([]);
  });

  it('the help for the telemetry command says each event carries the per-machine install ID', () => {
    const out = help(['telemetry', '--help']);
    expect(out).toContain('Show or change usage telemetry.');
    expect(out).toMatch(/^\s+on\s+Send usage events, each with the per-machine install ID$/m);
    expect(overstated(out)).toEqual([]);
  });
});
