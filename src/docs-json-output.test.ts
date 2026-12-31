import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { VERBS } from './argv';
import { printCommandHelp } from './command-help';
import { CLI } from './commands/utils';
import { fencedBlocks } from './docs-pages.test-support';
import { CLI_PATH, type Sandbox, githubToken, makeSandbox, removeSandbox, write } from './mcp-env-secret.test-support';

/**
 * docs/json-output.md is held against the built CLI: the commands that take
 * `--json`, and the top-level fields each prints.
 *
 * The page says which commands take the flag, names the fields of each
 * document and shows one sample of each. Nothing held it to that: a command
 * that gained `--json`, or a document that gained a field, left the page
 * incomplete without a failure, and a script written against the page was
 * what found out.
 *
 * 1. THE COMMANDS. The oracle is each command's own `--help`, printed in this
 *    process by src/command-help.ts. A command takes `--json` when its help
 *    has a `--json` option and a usage line that writes the flag, or that says
 *    `[options]`. The words a usage line writes outside brackets are the
 *    command (`secret list --all-profiles`), and each flag it writes in
 *    brackets beside `[--json]` is a form of that command
 *    (`secret list --long`). The page must have a section for every command,
 *    and for every form either a section of its own or the flag named in the
 *    command's section. A section or a row of the page's table for a command
 *    whose help does not list the flag fails too.
 *
 *    A usage line that says `[options]` does not write its flags out, so only
 *    the plain command is held for it: what each other flag of `scan` does to
 *    the document is not checked here.
 *
 * 2. THE FIELDS PRINTED. Each command and form is run once, through
 *    `dist/cli.js`, in a project and a home directory made for this file,
 *    with telemetry off and a preload that refuses any connection to a host
 *    that is not this machine. Standard output must parse as one JSON object,
 *    and each of its top-level fields must be in the first column of the field
 *    table of the command's section.
 *
 * 3. THE SAMPLES. Each `json` block of a section must parse, and may hold no
 *    top-level field that table does not name.
 *
 * NOT_RUN names a command that cannot run that way, with the reason, and
 * NOT_JSON one that prints something other than JSON under the flag. Both are
 * asserted, so no command is left out without a line here saying why.
 *
 * Only top-level names are compared. That the page names a field no document
 * holds is not checked: `notRead` of `secret list` is there only when an entry
 * could not be read.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/json-output.md';
const PRELOAD_PATH = path.resolve(__dirname, 'scan-egress.preload.cjs');
const BIN = 'secretless-ai';
const STORED_NAME = 'CHECKOUT_KEY';
const APP = 'shop';

/** A command that cannot run in a temporary project without a network or an account, and why. */
const NOT_RUN: Record<string, string> = {};

/** A command that prints something other than one JSON object under `--json`, and why it is kept. */
const NOT_JSON: Record<string, string> = {};

/** The arguments of the one run of each command and form the help lists. */
const RUNS: Record<string, string[]> = {
  scan: ['scan', '--json'],
  'scan --history': ['scan', '--history', '--json'],
  status: ['status', '--json'],
  'secret list': ['secret', 'list', '--json'],
  'secret list --long': ['secret', 'list', '--long', '--json'],
  'secret list --app': ['secret', 'list', '--app', APP, '--json'],
  'secret list --needs-rotation': ['secret', 'list', '--needs-rotation', '--json'],
  'secret list --all-profiles': ['secret', 'list', '--all-profiles', '--json'],
  'secret show': ['secret', 'show', STORED_NAME, '--json'],
  inventory: ['inventory', '--json'],
};

/** A command a usage line gives `--json` to, and the flags that line writes in brackets beside it. */
interface Form { verb: string; command: string; optional: string[] }

/** What `<verb> --help` prints, read without starting a process. */
function helpOf(verb: string): string {
  const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
  try {
    printCommandHelp(verb);
    return log.mock.calls.map((call) => call.join(' ')).join('\n');
  } finally {
    log.mockRestore();
  }
}

/** The lines under a `  Usage:` or `  Options:` heading of a help text, up to the next blank line. */
function helpBlock(help: string, heading: string): string[] {
  const lines = help.split('\n');
  const start = lines.indexOf(`  ${heading}:`);
  if (start === -1) return [];
  const end = lines.findIndex((line, i) => i > start && line.trim() === '');
  return lines.slice(start + 1, end === -1 ? lines.length : end);
}

/** The commands a help text gives `--json` to. Empty when its options do not list the flag. */
function formsIn(verb: string, help: string): Form[] {
  const listsJson = helpBlock(help, 'Options').some((line) => /^ {4}--json(\s|$)/.test(line));
  if (!listsJson) return [];
  const forms = new Map<string, Form>();
  const prefix = `${CLI} ${verb}`;
  for (const line of helpBlock(help, 'Usage')) {
    const usage = line.trim();
    if (!usage.startsWith(prefix)) continue;
    const rest = usage.slice(prefix.length).trim();
    const writesJson = /(^|[\s[])--json($|[\s\]])/.test(rest);
    if (!writesJson && !rest.includes('[options]')) continue;
    const fixed: string[] = [];
    for (const token of rest.split(/\s+/)) {
      if (!/^(--)?[a-z][a-z-]*$/.test(token)) break;
      fixed.push(token);
    }
    const command = [verb, ...fixed].join(' ');
    const optional = writesJson
      ? [...rest.matchAll(/\[(--[a-z][a-z-]*)(?: [^\]]*)?\]/g)].map((m) => m[1]).filter((flag) => flag !== '--json')
      : [];
    const form = forms.get(command) ?? { verb, command, optional: [] };
    for (const flag of optional) if (!form.optional.includes(flag)) form.optional.push(flag);
    forms.set(command, form);
  }
  return [...forms.values()];
}

/** A section of the page whose heading is a command in a code span. */
interface Section {
  command: string;
  /** The first command line of its first `bash` block, or null. */
  shown: string | null;
  /** The code spans of its prose and tables, outside the fenced blocks. */
  spans: string[];
  /** The first column of its first table headed `Field`: the top-level fields it names. */
  fields: string[];
  /** Its `json` blocks. */
  samples: string[];
}

function codeSpans(line: string): string[] {
  return [...line.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
}

function sectionsOf(page: string): Section[] {
  const { lines, blocks } = fencedBlocks(page);
  const fenced = new Set<number>();
  for (const block of blocks) for (let i = block.start; i <= block.start + block.body.length + 1; i++) fenced.add(i);
  const headings = lines.flatMap((line, i) => (!fenced.has(i) && /^#{1,6} /.test(line) ? [i] : []));
  const sections: Section[] = [];
  headings.forEach((start, n) => {
    const named = /^#{2,6} `([^`]+)`\s*$/.exec(lines[start]);
    if (!named) return;
    const end = n + 1 < headings.length ? headings[n + 1] : lines.length;
    const inside = blocks.filter((block) => block.start > start && block.start < end);
    const prose = lines.slice(start + 1, end).filter((_, i) => !fenced.has(start + 1 + i));
    const header = prose.findIndex((line) => /^\| Field \|/.test(line));
    const fields: string[] = [];
    if (header !== -1) {
      for (const row of prose.slice(header + 2)) {
        if (!row.startsWith('|')) break;
        fields.push(...codeSpans(row.split('|')[1] ?? ''));
      }
    }
    sections.push({
      command: named[1],
      shown: inside.find((block) => block.language === 'bash')?.body.find((line) => line.trim() !== '') ?? null,
      spans: prose.flatMap(codeSpans),
      fields,
      samples: inside.filter((block) => block.language === 'json').map((block) => block.body.join('\n')),
    });
  });
  return sections;
}

/** `secretless-ai secret show STRIPE_KEY --json` as the command it runs: `secret show`. Null without `--json`. */
function commandOf(line: string): string | null {
  const tokens = line.trim().split(/\s+/);
  if (tokens[0] !== BIN || !tokens.includes('--json')) return null;
  return tokens.slice(1).filter((token) => token !== '--json' && !/^[A-Z][A-Z0-9_]*$/.test(token)).join(' ');
}

/** The commands in the first column of the table under `## Which commands take it`. */
function tableCommands(page: string): string[] {
  const lines = page.split('\n');
  const start = lines.indexOf('## Which commands take it');
  const commands: string[] = [];
  if (start === -1) return commands;
  for (const line of lines.slice(start + 1)) {
    if (/^#{1,6} /.test(line)) break;
    if (!line.startsWith('|')) continue;
    for (const span of codeSpans(line.split('|')[1] ?? '')) {
      const command = commandOf(span);
      if (command !== null) commands.push(command);
    }
  }
  return commands;
}

/** The section that documents a command or a form of one: its own, or the one of the command the flag is added to. */
function sectionFor(sections: Section[], command: string): Section | undefined {
  return sections.find((s) => s.command === command)
    ?? sections.find((s) => s.command === command.replace(/ --[a-z][a-z-]*$/, ''));
}

/** Check 1: what the help and the page say takes `--json`, each way. */
function commandProblems(forms: Form[], page: string): string[] {
  const sections = sectionsOf(page);
  const problems: string[] = [];
  for (const form of forms) {
    const section = sections.find((s) => s.command === form.command);
    if (!section) {
      problems.push(`\`${form.command}\` takes --json by \`${form.verb} --help\`, and ${PAGE} has no section for it`);
      continue;
    }
    for (const flag of form.optional) {
      const command = `${form.command} ${flag}`;
      if (sections.some((s) => s.command === command)) continue;
      if (section.spans.some((span) => span.split(/\s+/).includes(flag))) continue;
      problems.push(`\`${command}\` takes --json by \`${form.verb} --help\`: ${PAGE} has no section for it, and its \`${form.command}\` section does not name ${flag}`);
    }
  }
  const listed = new Set(forms.flatMap((form) => [form.command, ...form.optional.map((flag) => `${form.command} ${flag}`)]));
  const table = tableCommands(page);
  for (const section of sections) {
    if (!listed.has(section.command)) {
      problems.push(`${PAGE} has a section for \`${section.command}\`, and no --help lists --json for that command`);
    }
    if (section.shown === null || commandOf(section.shown) !== section.command) {
      problems.push(`the \`${section.command}\` section of ${PAGE} does not show the command with --json in a bash block`);
    }
    if (!table.includes(section.command)) {
      problems.push(`${PAGE} has a section for \`${section.command}\`, and its table of commands does not name it`);
    }
  }
  for (const command of table) {
    if (!listed.has(command)) problems.push(`the table of ${PAGE} gives --json to \`${command}\`, and no --help lists it for that command`);
    if (!sections.some((s) => s.command === command)) problems.push(`the table of ${PAGE} names \`${command}\`, and the page has no section for it`);
  }
  return problems;
}

/** The top-level fields of `text`, or the reason it is not one JSON object. */
function topLevel(text: string): { fields: string[] } | { reason: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    return { reason: `does not parse as JSON (${err instanceof Error ? err.message : String(err)})` };
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return { reason: 'is JSON, and not an object' };
  return { fields: Object.keys(parsed) };
}

/** Check 2: the fields a run printed that the command's section does not name. */
function outputProblems(command: string, stdout: string, page: string): string[] {
  const section = sectionFor(sectionsOf(page), command);
  if (!section) return [`\`${command} --json\` was run, and ${PAGE} has no section for it`];
  const read = topLevel(stdout);
  if ('reason' in read) return [`what \`${command} --json\` wrote to standard output ${read.reason}`];
  return read.fields
    .filter((field) => !section.fields.includes(field))
    .map((field) => `\`${command} --json\` printed the top-level field \`${field}\`, which the \`${section.command}\` section of ${PAGE} does not name`);
}

/** Check 3: the fields a sample holds that its section does not name. */
function sampleProblems(page: string): string[] {
  const problems: string[] = [];
  for (const section of sectionsOf(page)) {
    if (section.samples.length === 0) problems.push(`the \`${section.command}\` section of ${PAGE} shows no sample`);
    for (const sample of section.samples) {
      const read = topLevel(sample);
      if ('reason' in read) {
        problems.push(`a sample of the \`${section.command}\` section of ${PAGE} ${read.reason}`);
        continue;
      }
      for (const field of read.fields) {
        if (!section.fields.includes(field)) {
          problems.push(`the sample of the \`${section.command}\` section of ${PAGE} holds the top-level field \`${field}\`, which the section does not name`);
        }
      }
    }
  }
  return problems;
}

const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
const forms = Object.keys(VERBS).flatMap((verb) => formsIn(verb, helpOf(verb)));
/** Every command and form the help lists: each is run, or is in NOT_RUN with its reason. */
const listed = forms.flatMap((form) => [form.command, ...form.optional.map((flag) => `${form.command} ${flag}`)]);

/** The page without the row of its `command` section that names `field`. */
function withoutField(command: string, field: string): string {
  const lines = page.split('\n');
  const start = lines.findIndex((line) => new RegExp(`^#{2,6} \`${command}\`\\s*$`).test(line));
  const row = lines.findIndex((line, i) => i > start && line.startsWith(`| \`${field}\` |`));
  expect(start, `no section ${command}`).toBeGreaterThan(-1);
  expect(row, `no row ${field}`).toBeGreaterThan(-1);
  return [...lines.slice(0, row), ...lines.slice(row + 1)].join('\n');
}

describe(`${PAGE} names the commands whose --help lists --json`, () => {
  it('CONTROL: the help of this version gives --json to commands, and to more than one form of a command', () => {
    expect(forms.length).toBeGreaterThan(0);
    expect(forms.some((form) => form.optional.length > 0)).toBe(true);
    // A verb whose options list the flag has a usage line that says where it goes.
    for (const verb of Object.keys(VERBS)) {
      if (!/^ {4}--json(\s|$)/m.test(helpOf(verb))) continue;
      expect(forms.some((form) => form.verb === verb), `${verb} --help lists --json, and no usage line of it does`).toBe(true);
    }
  });

  it('CONTROL: a help text is read as its commands and the flags written beside --json', () => {
    const help = [
      '',
      '  Usage:',
      `    ${CLI} demo [dir] [options]`,
      `    ${CLI} demo list [--wide] [--json] [--only <name>]`,
      `    ${CLI} demo list --every [--json]`,
      `    ${CLI} demo rm <NAME>`,
      '',
      '  Options:',
      '    --wide     More columns',
      '    --json     Machine-readable JSON output',
      '    -h, --help Show this help',
      '',
    ].join('\n');
    expect(formsIn('demo', help)).toEqual([
      { verb: 'demo', command: 'demo', optional: [] },
      { verb: 'demo', command: 'demo list', optional: ['--wide', '--only'] },
      { verb: 'demo', command: 'demo list --every', optional: [] },
    ]);
    expect(formsIn('demo', help.replace('    --json     Machine-readable JSON output\n', ''))).toEqual([]);
  });

  it('has a section for every command that takes it, and gives it to no other', () => {
    expect(commandProblems(forms, page)).toEqual([]);
  });

  it('CONTROL: a command the page lacks, a flag it does not name and a section the help does not back each fail by name', () => {
    const extra: Form = { verb: 'verify', command: 'verify', optional: [] };
    expect(commandProblems([...forms, extra], page)).toEqual([
      `\`verify\` takes --json by \`verify --help\`, and ${PAGE} has no section for it`,
    ]);
    const wider = forms.map((form) => (form.command === 'status' ? { ...form, optional: ['--deep'] } : form));
    expect(commandProblems(wider, page)).toEqual([
      `\`status --deep\` takes --json by \`status --help\`: ${PAGE} has no section for it, and its \`status\` section does not name --deep`,
    ]);
    const fewer = commandProblems(forms.filter((form) => form.command !== 'status'), page);
    expect(fewer).toContain(`${PAGE} has a section for \`status\`, and no --help lists --json for that command`);
    expect(fewer).toContain(`the table of ${PAGE} gives --json to \`status\`, and no --help lists it for that command`);
  });
});

describe(`${PAGE} names every top-level field the built CLI prints under --json`, () => {
  let sb: Sandbox;
  let egressLog: string;
  const ran = new Map<string, { status: number | null; stdout: string; stderr: string }>();

  function run(args: string[], input = '') {
    const res = spawnSync(path.join(sb.bin, 'node'), [CLI_PATH, ...args], {
      cwd: sb.project,
      env: sb.env,
      encoding: 'utf-8',
      input,
      timeout: 120_000,
    });
    return { status: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '' };
  }

  beforeAll(() => {
    expect(fs.existsSync(CLI_PATH), 'dist/cli.js is missing: run `npm run build` first').toBe(true);
    sb = makeSandbox();
    egressLog = path.join(sb.root, 'egress.jsonl');
    sb.env.NODE_OPTIONS = `--require "${PRELOAD_PATH.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
    sb.env.SCAN_EGRESS_LOG = egressLog;

    // One credential in a source file and one on a history line, each made
    // here from parts, so the two scans print a finding.
    const token = githubToken(4905);
    write(sb.project, path.join('src', 'client.js'), `const key = "${token}";\n`);
    write(sb.home, '.bash_history', `ls\nexport GITHUB_TOKEN=${token}\n`);

    // One stored name with a description and an app, for `secret list` and `secret show`.
    const value = ['made', 'up', 'value', 'for', 'the', 'page'].join('-');
    const stored = run(['secret', 'set', STORED_NAME, '--description', 'Checkout key', '--meta', `app=${APP}`, '--no-shell-hook'], `${value}\n`);
    expect(stored.status, stored.stderr).toBe(0);

    for (const command of listed) {
      const args = RUNS[command];
      if (args !== undefined && NOT_RUN[command] === undefined) ran.set(command, run(args));
    }
  });

  afterAll(() => {
    if (sb) removeSandbox(sb);
  });

  it('every command the help lists is run once, or is named in NOT_RUN with the reason', () => {
    expect(Object.keys(NOT_RUN)).toEqual([]);
    expect(Object.keys(NOT_JSON)).toEqual([]);
    for (const command of listed) {
      const reason = NOT_RUN[command];
      expect(RUNS[command] !== undefined || (reason !== undefined && reason.length > 0), `${command}: no run and no reason`).toBe(true);
      expect(RUNS[command] !== undefined && reason !== undefined, `${command}: run and excused`).toBe(false);
    }
    // An entry for a command the help no longer lists is stale.
    for (const command of [...Object.keys(RUNS), ...Object.keys(NOT_RUN), ...Object.keys(NOT_JSON)]) {
      expect(listed, `${command} is named in this file, and no --help lists it`).toContain(command);
    }
    expect([...ran.keys()].sort()).toEqual(listed.filter((command) => NOT_RUN[command] === undefined).sort());
  });

  it('each run printed its document, and the fixture is the one the set-up describes', () => {
    for (const [command, res] of ran) {
      expect(res.status === 0 || res.status === 1, `${command} exited ${res.status}: ${res.stderr}`).toBe(true);
    }
    const doc = (command: string) => JSON.parse(ran.get(command)!.stdout) as Record<string, unknown>;
    expect((doc('scan').findings as unknown[]).length).toBe(1);
    expect((doc('scan --history').findings as unknown[]).length).toBe(1);
    expect(doc('secret list').count).toBe(1);
    expect(doc('secret list --app').count).toBe(1);
    expect(doc('secret show').stored).toBe(true);
    // The page says `--long` changes nothing in the document.
    expect(ran.get('secret list --long')!.stdout).toBe(ran.get('secret list')!.stdout);
  });

  it('no run opened a connection to a host that is not this machine', () => {
    const entries = fs.readFileSync(egressLog, 'utf-8').split('\n').filter(Boolean)
      .map((line) => JSON.parse(line) as { kind: string; host?: string; refused?: boolean });
    // One line for the set-up run and one for each command: the preload was loaded in all.
    expect(entries.filter((e) => e.kind === 'loaded').length).toBeGreaterThanOrEqual(ran.size + 1);
    expect(entries.filter((e) => e.refused === true)).toEqual([]);
    expect(entries.filter((e) => e.host !== undefined && !['localhost', '127.0.0.1', '::1'].includes(e.host))).toEqual([]);
  });

  it('every top-level field a run printed is named in the section of its command', () => {
    const problems: string[] = [];
    for (const [command, res] of ran) {
      if (NOT_JSON[command] !== undefined) {
        // Kept until the command is mended: then this fails and the entry goes.
        expect('reason' in topLevel(res.stdout), `${command} prints JSON now: remove it from NOT_JSON`).toBe(true);
        continue;
      }
      problems.push(...outputProblems(command, res.stdout, page));
    }
    expect(problems).toEqual([]);
  });

  it('CONTROL: with one field taken out of the page, the failure names the command and the field', () => {
    const cases: Array<[run: string, section: string, field: string]> = [
      ['scan --history', 'scan --history', 'notRead'],
      ['status', 'status', 'gcpProject'],
      ['secret list --long', 'secret list', 'backend'],
    ];
    for (const [command, section, field] of cases) {
      const cut = withoutField(section, field);
      expect(outputProblems(command, ran.get(command)!.stdout, cut)).toEqual([
        `\`${command} --json\` printed the top-level field \`${field}\`, which the \`${section}\` section of ${PAGE} does not name`,
      ]);
    }
    expect(outputProblems('status', 'Protected\n', page)).toEqual([
      expect.stringMatching(/^what `status --json` wrote to standard output does not parse as JSON/),
    ]);
  });
});

describe(`the samples of ${PAGE}`, () => {
  it('each section shows a sample that parses and holds no top-level field the section does not name', () => {
    expect(sectionsOf(page).length).toBeGreaterThan(0);
    expect(sampleProblems(page)).toEqual([]);
  });

  it('CONTROL: with one field taken out of the page, the failure names the section and the field', () => {
    expect(sampleProblems(withoutField('secret show', 'stored'))).toEqual([
      `the sample of the \`secret show\` section of ${PAGE} holds the top-level field \`stored\`, which the section does not name`,
    ]);
    expect(sampleProblems(page.replace('"scope": "all-profiles",', '"scope": "all-profiles"'))).toEqual([
      expect.stringMatching(/^a sample of the `secret list --all-profiles` section of docs\/json-output\.md does not parse as JSON/),
    ]);
  });
});
