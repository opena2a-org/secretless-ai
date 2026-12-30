import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { type Block, fencedBlocks } from './docs-pages.test-support';
import { CLI_PATH, type Sandbox, makeSandbox, removeSandbox, write } from './mcp-env-secret.test-support';

/**
 * The section "When a command fails" of docs/json-output.md is held against
 * the built CLI: what each `--json` command writes to standard output and to
 * standard error when it fails, and with which exit code.
 *
 * The page is what is read, and the CLI is what it is checked against. Each
 * row of the section's table is one run of `dist/cli.js`, in a project and a
 * home directory made for that row:
 *
 *   - "What is wrong" may say that a file of the home directory holds a text,
 *     as `~/FILE` holds `TEXT`. The file is written before the run;
 *   - "Standard output" is `Empty`, or `JSON, with` the fields it names, or
 *     `Text, not JSON`. A document must also have the top-level fields of the
 *     sample in the command's own section, which the page says it has;
 *   - "Standard error" is `Empty`, or a part of the message.
 *
 * Every command of the table under "Which commands take it" must have a row.
 * That this table lists every command that takes `--json` is held by
 * docs-json-output.test.ts, and so are the fields of a run that succeeds.
 *
 * The output blocks of the section are compared whole with what the command
 * shown above them printed. No run may connect to another host: the preload
 * refuses it, and its log is read at the end.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/json-output.md';
const LISTED_HEADING = '## Which commands take it';
const FAILURES_HEADING = '## When a command fails';
const PRELOAD_PATH = path.resolve(__dirname, 'scan-egress.preload.cjs');
const BIN = 'secretless-ai';
const PROJECT_ON_PAGE = '/path/to/project';

interface Result { status: number | null; stdout: string; stderr: string }

/** One row of the section's table. */
interface Case { line: string; wrong: string; exit: string; stdout: string; stderr: string }

function codeSpans(text: string): string[] {
  return [...text.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
}

/** The lines and fenced blocks between a second-level heading and the next one. Empty when the heading is not there. */
function sectionOf(page: string, heading: string): { lines: string[]; blocks: Block[] } {
  const lines = page.split('\n');
  const start = lines.indexOf(heading);
  if (start === -1) return { lines: [], blocks: [] };
  const end = lines.findIndex((line, i) => i > start && line.startsWith('## '));
  return fencedBlocks(lines.slice(start + 1, end === -1 ? lines.length : end).join('\n'));
}

/** The cells of each row of the first table of a section, without its header. */
function tableRows(page: string, heading: string): string[][] {
  const { lines } = sectionOf(page, heading);
  const header = lines.findIndex((line) => line.startsWith('|'));
  if (header === -1) return [];
  const rows: string[][] = [];
  for (const line of lines.slice(header + 2)) {
    if (!line.startsWith('|')) break;
    rows.push(line.split('|').slice(1, -1).map((cell) => cell.trim()));
  }
  return rows;
}

function casesOf(page: string): Case[] {
  return tableRows(page, FAILURES_HEADING).map((cells) => {
    expect(cells.length, `a row of "${FAILURES_HEADING}" does not have five cells: ${cells.join(' | ')}`).toBe(5);
    const [command, wrong, exit, stdout, stderr] = cells;
    return { line: codeSpans(command)[0] ?? '', wrong, exit, stdout, stderr };
  });
}

/** A command line of the page as its arguments: a part in single quotes is one argument. */
function argsOf(line: string): string[] {
  const words = [...line.matchAll(/'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2]);
  expect(words[0], `not a command of this tool: ${line}`).toBe(BIN);
  return words.slice(1);
}

/** The commands the page says take `--json`: `secret show NAME --json` is `secret show`. */
function listedCommands(page: string): string[] {
  return tableRows(page, LISTED_HEADING)
    .flatMap((cells) => codeSpans(cells[0]))
    .map((line) => argsOf(line).filter((word) => word !== '--json' && !/^[A-Z][A-Z0-9_]*$/.test(word)).join(' '));
}

/** The listed command a row runs: of those whose words are all on its line, the one with the most. */
function commandOf(line: string, listed: string[]): string | undefined {
  const args = argsOf(line);
  return listed
    .filter((command) => command.split(' ').every((word) => args.includes(word)))
    .sort((a, b) => b.split(' ').length - a.split(' ').length)[0];
}

/** The commands the page lists that no row of the section runs with `--json`. */
function uncovered(page: string): string[] {
  const listed = listedCommands(page);
  const covered = new Set(casesOf(page).filter((c) => argsOf(c.line).includes('--json')).map((c) => commandOf(c.line, listed)));
  return listed.filter((command) => !covered.has(command));
}

/** The files of the home directory a "What is wrong" cell gives a content to. */
function filesIn(wrong: string): Array<{ file: string; content: string }> {
  return [...wrong.matchAll(/`~\/([^`]+)` holds `([^`]+)`/g)].map((m) => ({ file: m[1], content: m[2] }));
}

/** The top-level fields of the one JSON object `text` is, or null when it is anything else. */
function fieldsOf(text: string): string[] | null {
  try {
    const parsed: unknown = JSON.parse(text);
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? Object.keys(parsed) : null;
  } catch {
    return null;
  }
}

/** The top-level fields of the sample in a command's own section, which a heading of any level opens. */
function sampleFields(page: string, command: string): string[] | null {
  const { lines, blocks } = fencedBlocks(page);
  const start = lines.findIndex((line) => /^#{2,6} /.test(line) && line.replace(/^#+ /, '') === `\`${command}\``);
  const sample = blocks.find((block) => block.start > start && block.language === 'json');
  return start === -1 || !sample ? null : fieldsOf(sample.body.join('\n'));
}

/** What the page says of a run that the run did not do. */
function problemsOf(page: string, c: Case, res: Result): string[] {
  const problems: string[] = [];
  const say = (text: string) => problems.push(`\`${c.line}\` ${text}`);
  if (String(res.status) !== c.exit) say(`exited ${res.status}, and the page says ${c.exit}`);

  const fields = fieldsOf(res.stdout);
  const stated = c.stdout.replace(/\*\*/g, '');
  if (stated === 'Empty') {
    if (res.stdout !== '') say('wrote to standard output, and the page says it is empty');
  } else if (stated === 'Text, not JSON') {
    if (res.stdout.trim() === '') say('wrote nothing to standard output, and the page says it writes text');
    else if (fields !== null) say('printed JSON, and the page says it does not');
  } else if (stated.startsWith('JSON, with ')) {
    if (fields === null) {
      say('did not print one JSON object, and the page says it does');
    } else {
      const named = codeSpans(stated);
      if (named.length === 0) say('has a row that names no field');
      for (const field of named) if (!fields.includes(field)) say(`printed no \`${field}\`, and the page names it`);
      const command = commandOf(c.line, listedCommands(page)) ?? '';
      const sample = sampleFields(page, command);
      if (JSON.stringify([...fields].sort()) !== JSON.stringify([...(sample ?? [])].sort())) {
        say(`printed other top-level fields than the sample of the \`${command}\` section`);
      }
    }
  } else {
    say(`has a row whose standard output is none of the three forms: ${c.stdout}`);
  }

  if (c.stderr === 'Empty') {
    if (res.stderr !== '') say('wrote to standard error, and the page says it is empty');
  } else {
    const quoted = codeSpans(c.stderr);
    if (quoted.length === 0) say(`has a row that quotes no message: ${c.stderr}`);
    for (const part of quoted) if (!res.stderr.includes(part)) say(`did not write to standard error: ${part}`);
  }
  return problems;
}

const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
const cases = casesOf(page);

describe(`"When a command fails" of ${PAGE} covers every command the page lists`, () => {
  it('has a row for each command of the table of commands that take --json', () => {
    expect(listedCommands(page).length).toBeGreaterThan(0);
    expect(uncovered(page)).toEqual([]);
  });

  it('runs a listed command with --json in every row, and no row twice', () => {
    for (const c of cases) {
      expect(argsOf(c.line), c.line).toContain('--json');
      expect(commandOf(c.line, listedCommands(page)), `${c.line} runs no command the page lists`).toBeDefined();
    }
    expect(new Set(cases.map((c) => c.line)).size).toBe(cases.length);
  });

  it('CONTROL: a listed command with no row fails by name', () => {
    const row = `| [\`${BIN} scan --json\`](#scan) |`;
    expect(page).toContain(row);
    expect(uncovered(page.replace(row, `| \`${BIN} verify --json\` | Added | 0 |\n${row}`))).toEqual(['verify']);

    const withoutHistory = page.split('\n').filter((line) => !line.startsWith(`| \`${BIN} scan --history `)).join('\n');
    expect(uncovered(withoutHistory)).toEqual(['scan --history']);

    expect(uncovered(page.replace(FAILURES_HEADING, '## Another heading'))).toEqual(listedCommands(page));
  });
});

describe(`the built CLI fails as "When a command fails" of ${PAGE} says`, () => {
  const sandboxes: Sandbox[] = [];
  const egressLogs: string[] = [];
  const ran = new Map<string, Result>();

  /** One run in a project and a home directory of its own, with the project shown as the page shows it. */
  function run(c: Case): Result {
    const sb = makeSandbox();
    sandboxes.push(sb);
    const egressLog = path.join(sb.root, 'egress.jsonl');
    egressLogs.push(egressLog);
    sb.env.NODE_OPTIONS = `--require "${PRELOAD_PATH.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
    sb.env.SCAN_EGRESS_LOG = egressLog;
    for (const { file, content } of filesIn(c.wrong)) write(sb.home, file, content);
    const res = spawnSync(path.join(sb.bin, 'node'), [CLI_PATH, ...argsOf(c.line)], {
      cwd: sb.project,
      env: sb.env,
      encoding: 'utf-8',
      input: '',
      timeout: 120_000,
    });
    const shown = (text: string | null) => (text ?? '').split(sb.project).join(PROJECT_ON_PAGE);
    return { status: res.status, stdout: shown(res.stdout), stderr: shown(res.stderr) };
  }

  beforeAll(() => {
    expect(fs.existsSync(CLI_PATH), 'dist/cli.js is missing: run `npm run build` first').toBe(true);
    for (const c of cases) ran.set(c.line, run(c));
  }, 300_000);

  afterAll(() => {
    for (const sb of sandboxes) removeSandbox(sb);
  });

  it.each(cases.map((c) => [c.line, c] as const))('%s', (line, c) => {
    expect(problemsOf(page, c, ran.get(line)!)).toEqual([]);
  });

  it('CONTROL: a row that states another code, output or message fails, and says which', () => {
    const find = (line: string) => cases.find((c) => c.line === `${BIN} ${line}`)!;
    const missing = find('scan nope --json');
    expect(problemsOf(page, { ...missing, exit: '0', stdout: 'JSON, with `tool`', stderr: '`No such path`' }, ran.get(missing.line)!)).toEqual([
      `\`${missing.line}\` exited 1, and the page says 0`,
      `\`${missing.line}\` did not print one JSON object, and the page says it does`,
      `\`${missing.line}\` did not write to standard error: No such path`,
    ]);
    const text = find('secret list extra --json');
    expect(problemsOf(page, { ...text, stdout: 'Empty', stderr: 'Empty' }, ran.get(text.line)!)).toEqual([
      `\`${text.line}\` wrote to standard output, and the page says it is empty`,
      `\`${text.line}\` wrote to standard error, and the page says it is empty`,
    ]);
    const shown = find('secret show NO_SUCH_NAME --json');
    expect(problemsOf(page, { ...shown, stdout: 'JSON, with `name` and `error`' }, ran.get(shown.line)!)).toEqual([
      `\`${shown.line}\` printed no \`error\`, and the page names it`,
    ]);
    expect(problemsOf(page, { ...shown, stdout: 'Text, not JSON' }, ran.get(shown.line)!)).toEqual([
      `\`${shown.line}\` printed JSON, and the page says it does not`,
    ]);
  });

  it('names where a document says what failed', () => {
    const doc = (line: string) => JSON.parse(ran.get(`${BIN} ${line}`)!.stdout) as Record<string, unknown>;
    expect(doc('status --json').unsupportedBackend).toMatchObject({ name: 'nosuch' });
    expect(doc('secret list --all-profiles --json').profiles).toEqual([
      expect.objectContaining({ name: 'old', error: expect.stringContaining('nosuch') }),
    ]);
    expect(doc('secret show NO_SUCH_NAME --json').stored).toBe(false);
    for (const [line, res] of ran) expect(fieldsOf(res.stdout) ?? [], line).not.toContain('error');
  });

  it('each output block of the section is what the command above it printed', () => {
    const compared: string[] = [];
    let current: Result | undefined;
    let streams: string[] = [];
    const trimmed = (text: string) => text.replace(/^\n+|\n+$/g, '');
    for (const block of sectionOf(page, FAILURES_HEADING).blocks) {
      const body = block.body.join('\n');
      if (block.language === 'bash') {
        current = ran.get(body);
        expect(current, `${body} is shown in a block, and no row runs it`).toBeDefined();
        // The blocks after a command are its standard output, then its standard error.
        streams = [current!.stdout, current!.stderr];
        continue;
      }
      expect(streams.length, `no command is shown above this block:\n${body}`).toBeGreaterThan(0);
      expect(trimmed(streams.shift()!)).toBe(body);
      compared.push(block.language);
    }
    expect(compared).toEqual(['json', '', '']);
  });

  it('no run opened a connection to a host that is not this machine', () => {
    expect(egressLogs.length).toBe(cases.length);
    for (const log of egressLogs) {
      const entries = fs.readFileSync(log, 'utf-8').split('\n').filter(Boolean)
        .map((line) => JSON.parse(line) as { kind: string; host?: string; refused?: boolean });
      expect(entries.some((e) => e.kind === 'loaded')).toBe(true);
      expect(entries.filter((e) => e.refused === true || (e.host !== undefined && !['localhost', '127.0.0.1', '::1'].includes(e.host)))).toEqual([]);
    }
  });
});
