import { describe, it, expect, afterAll } from 'vitest';
import { spawn } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import type { AddressInfo } from 'net';

/**
 * The README's Telemetry section, held against the built CLI.
 *
 * A user decides whether to leave telemetry on from that section: what an
 * event carries, and which variables turn it off. The section is read out of
 * README.md when this file runs, and each claim below is taken from its words:
 *
 * 1. Every variable it names in backticks as turning telemetry off is set in
 *    turn: `telemetry status` shows `state: off` and names the variable, and a
 *    scan sends nothing.
 * 2. The values it says count as unset do not turn telemetry off through `CI`.
 * 3. A usage event has no key outside the fields it lists. FIELDS is the one
 *    table from the README's words to the event's keys.
 * 4. A first argument that is not a command is sent as the word it gives.
 *
 * FINDING, open: claim 3 does not hold on today's CLI. Every event carries a
 * key `event` (the word `command`, or `error` for the extra event of a
 * command that threw), and the section's list of fields does not name it. The
 * test of claim 3 is therefore marked `it.fails`, and NOT_NAMED_BY_README
 * holds that one key so that a second one fails here. Neither settles it:
 * whether the README comes to name the field or the tool stops sending it is
 * a decision this file leaves to the repository's owner. It is not to be
 * settled by adding `event` to FIELDS without that decision.
 *
 * No event leaves this machine. Every child gets an environment built here,
 * with none of this process's variables but PATH, since this process runs
 * under VITEST, which turns telemetry off. Each child has its own home and
 * its own XDG_CONFIG_HOME under a scratch directory, so no setting file of
 * this machine is read or written. As in src/scan-egress.test.ts, the one
 * other test that reads what the built CLI sends, OPENA2A_TELEMETRY_URL points
 * at a server on 127.0.0.1 that keeps every request it gets, and
 * src/scan-egress.preload.cjs, loaded through NODE_OPTIONS, records every
 * connection and refuses each one that is not to this machine.
 *
 * Sentences of the section that are not checked here:
 *
 * - "to the OpenA2A Registry": where an event goes by default. Every child
 *   here is given the local server's URL in its place.
 * - "An event holds no scanned secret, no file path, ...", and that the
 *   request comes from the reader's network address: src/scan-egress.test.ts
 *   scans a tree of planted values and reads the request.
 * - "and others": the CI variables the section does not name are in
 *   AUTOMATED_RUN_VARIABLES, held by src/telemetry-automated-run.test.ts.
 * - `telemetry off`, and the paragraph on the setting file and the
 *   `install_id` in it: src/telemetry-install-id.test.ts.
 * - The policy link, and "Fire-and-forget with a 2-second timeout".
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const PRELOAD_PATH = path.join(__dirname, 'scan-egress.preload.cjs');
const describeIfBuilt = fs.existsSync(CLI_PATH) ? describe : describe.skip;

/** What OPENA2A_TELEMETRY_DEBUG=print writes before each event on stderr. */
const PRINT_PREFIX = '[opena2a:telemetry] ';
/** The longest a child may run before the test ends it. */
const CHILD_TIMEOUT_MS = 45_000;
/** After a child that should send nothing exits: time for a request it did not wait for to arrive. */
const SETTLE_MS = 250;

// ── the tables ──────────────────────────────────────────────────────────────

/**
 * Each field the README lists for an event, as the README writes it, and the
 * key it has in the event. The README's list must be these words in this
 * order, and a command's event must have these keys and no other.
 */
const FIELDS: ReadonlyArray<readonly [words: string, key: string]> = [
  ['tool name', 'tool'],
  ['version', 'version'],
  ['command name', 'name'],
  ['success', 'success'],
  ['duration', 'duration_ms'],
  ['platform', 'platform'],
  ['Node major version', 'node_major'],
  ['a stable per-machine `install_id`', 'install_id'],
];

/**
 * The open finding of this file's header: the keys an event carries today
 * that the README's list does not name. These are not fields the README
 * promises, and this is not a second half of FIELDS: it is here so that the
 * finding is one named key and any further key fails. When the finding is
 * settled this list is empty, and the `it.fails` test below is a plain test.
 */
const NOT_NAMED_BY_README = ['event'];

/** The CI and test-runner variables the README names. One taken out of the README fails here. */
const AUTOMATED_NAMED = ['CI', 'GITHUB_ACTIONS', 'GITLAB_CI', 'JENKINS_URL', 'TF_BUILD', 'VITEST', 'JEST_WORKER_ID', 'NODE_TEST_CONTEXT'];

/** The opt-out settings the README names. One taken out of the README fails here. */
const OPT_OUTS_NAMED = ['OPENA2A_TELEMETRY=off', 'DO_NOT_TRACK=1'];

/** The words the README says count as unset, beside an empty value. */
const UNSET_WORDS = ['false', '0'];

// ── the section, read from README.md ────────────────────────────────────────

const VARIABLE_NAME = /^[A-Z][A-Z0-9_]*$/;
const ASSIGNMENT = /^([A-Z][A-Z0-9_]*)=(.*)$/;

/** The Telemetry section of `doc`, from its heading to the next one, or '' when there is none. */
function telemetrySection(doc: string): string {
  const at = doc.indexOf('\n## Telemetry\n');
  if (at === -1) return '';
  const rest = doc.slice(at + 1);
  const next = rest.indexOf('\n## ');
  return next === -1 ? rest : rest.slice(0, next);
}

const SECTION = telemetrySection(fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf-8'));
const SECTION_LINES = SECTION.split('\n');

/** The text between each pair of backticks in `text`. */
function codeSpans(text: string): string[] {
  return [...text.matchAll(/`([^`]*)`/g)].map((m) => m[1]);
}

/** The first line of the section that holds `words`, or '' when none does. */
function lineWith(words: string): string {
  return SECTION_LINES.find((l) => l.includes(words)) ?? '';
}

/** `text` from the end of `after` up to `before`, or '' when either is missing. */
function between(text: string, after: string, before: string): string {
  const start = text.indexOf(after);
  if (start === -1) return '';
  const end = text.indexOf(before, start + after.length);
  return end === -1 ? '' : text.slice(start + after.length, end);
}

interface ListedField {
  /** The item up to its bracket, without a leading "and". */
  words: string;
  /** What the item's bracket holds, or ''. */
  detail: string;
}

/** The items of the sentence that lists what an event holds: split at each comma outside a bracket. */
function listedFields(): ListedField[] {
  const sentence = lineWith('usage data to the OpenA2A Registry: ');
  const list = sentence.slice(sentence.indexOf(': ') + 2).replace(/\.\s*$/, '');
  const items: string[] = [];
  let depth = 0;
  let current = '';
  for (const ch of sentence === '' ? '' : list) {
    if (ch === '(') depth += 1;
    if (ch === ')') depth -= 1;
    if (ch === ',' && depth === 0) {
      items.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  items.push(current);
  return items
    .map((item) => item.trim().replace(/^and /, ''))
    .filter(Boolean)
    .map((item) => {
      const bracket = item.indexOf(' (');
      return bracket === -1
        ? { words: item, detail: '' }
        : { words: item.slice(0, bracket), detail: item.slice(bracket + 2, item.lastIndexOf(')')) };
    });
}

const LISTED = listedFields();
/** What the README's bracket after the field with `key` holds. */
function detailOf(key: string): string {
  const words = FIELDS.find(([, k]) => k === key)?.[0];
  return LISTED.find((f) => f.words === words)?.detail ?? '';
}

/** The sentence that names the CI and test-runner variables, and the one after it on `telemetry status`. */
const NEVER_SENT_LINE = lineWith('nothing is sent while ');
/** The variables that sentence names in backticks. */
const AUTOMATED_IN_README = codeSpans(between(NEVER_SENT_LINE, 'nothing is sent while ', ' is set.')).filter((s) => VARIABLE_NAME.test(s));

/**
 * `NAME=value` for each opt-out the section names: the first word of a code
 * span on a line that says it turns telemetry off. The lines on
 * OPENA2A_TELEMETRY_DEBUG and on the values that count as unset are not such
 * lines.
 */
const OPT_OUTS_IN_README = [...new Set(
  SECTION_LINES
    .filter((l) => /turns telemetry off|^- Disable per-invocation|^While telemetry is off/.test(l))
    .flatMap(codeSpans)
    .map((span) => span.split(' ')[0])
    .filter((word) => ASSIGNMENT.test(word)),
)];

/** Every setting the section says turns telemetry off, as [name, value]. A CI or test-runner variable is given `1`. */
const OFF_SETTINGS: Array<[name: string, value: string]> = [
  ...AUTOMATED_IN_README.map((name): [string, string] => [name, '1']),
  ...OPT_OUTS_IN_README.map((word): [string, string] => {
    const [, name, value] = word.match(ASSIGNMENT)!;
    return [name, value];
  }),
];

/** What the section says `telemetry status` shows then, and the command it names for it. */
const STATUS_SENTENCE = NEVER_SENT_LINE.slice(NEVER_SENT_LINE.indexOf(' is set.') + ' is set.'.length);
const STATUS_ARGS = (codeSpans(STATUS_SENTENCE).find((s) => s.startsWith('telemetry ')) ?? '').split(' ').filter(Boolean);
const STATE_OFF = codeSpans(STATUS_SENTENCE).find((s) => s.startsWith('state: ')) ?? '';

/** The sentence on the values that count as unset. */
const UNSET_LINE = lineWith('counts as unset when ');
/** The words it gives in backticks, and the values of its `NAME=value` examples. */
const UNSET_WORDS_IN_README = codeSpans(UNSET_LINE).filter((s) => !s.includes('='));
const UNSET_EXAMPLES = codeSpans(UNSET_LINE).flatMap((s) => {
  const m = s.match(ASSIGNMENT);
  return m ? [[m[1], m[2]] as [string, string]] : [];
});

/** `false` as `FaLsE`. */
function mixedCase(word: string): string {
  return [...word].map((ch, i) => (i % 2 === 0 ? ch.toUpperCase() : ch.toLowerCase())).join('');
}

/**
 * The values of `CI` the sentence says count as unset: empty, only spaces,
 * each of its words as written, in capitals, in mixed case and with spaces
 * around, and the value of each example it gives.
 */
const UNSET_VALUES = [...new Set([
  '',
  '   ',
  ...UNSET_WORDS_IN_README.flatMap((word) => [word, word.toUpperCase(), mixedCase(word), `  ${word} `, ` ${mixedCase(word)}  `]),
  ...UNSET_EXAMPLES.map(([, value]) => value),
])];

// ── one run of the CLI ──────────────────────────────────────────────────────

const made: string[] = [];
function tmp(prefix: string): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  made.push(dir);
  return dir;
}

afterAll(() => {
  while (made.length) fs.rmSync(made.pop()!, { recursive: true, force: true });
});

interface Captured {
  method: string;
  url: string;
  rawHeaders: string[];
  body: string;
}

interface Egress {
  kind: string;
  host?: string;
  port?: number;
  refused?: boolean;
}

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  /** The events OPENA2A_TELEMETRY_DEBUG=print echoed, parsed. */
  printed: Array<Record<string, unknown>>;
  /** The requests the local server got. */
  requests: Captured[];
  /** The connections the child opened, as `host:port`. */
  connections: string[];
  /** The local server's `host:port`. */
  listener: string;
  /** The setting file under the child's own XDG_CONFIG_HOME. */
  settingFile: string;
}

const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

/** `--require <the preload>`, quoted as NODE_OPTIONS reads a path that may hold a space. */
function preloadOption(): string {
  return `--require "${PRELOAD_PATH.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/**
 * The built CLI run for `args` with `set` added to an environment that holds
 * nothing else that turns telemetry off: telemetry is on unless `set` turns it
 * off. Fails when the child reached for a host that is not this machine.
 */
async function run(args: string[], set: Record<string, string> = {}): Promise<Run> {
  const requests: Captured[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      requests.push({ method: req.method ?? '', url: req.url ?? '', rawHeaders: req.rawHeaders, body: Buffer.concat(chunks).toString('utf-8') });
      res.writeHead(204).end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;

  const scratch = tmp('readme-telemetry-');
  const home = path.join(scratch, 'home');
  const config = path.join(scratch, 'config');
  const cwd = path.join(scratch, 'cwd');
  for (const dir of [home, config, cwd]) fs.mkdirSync(dir);
  const log = path.join(scratch, 'connections.jsonl');

  // Built here, not copied from process.env, which holds VITEST and the
  // OPENA2A_TELEMETRY=off of vitest.config.ts.
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: config,
    NO_COLOR: '1',
    SECRETLESS_OS_KEYCHAIN: 'off',
    NODE_OPTIONS: preloadOption(),
    SCAN_EGRESS_LOG: log,
    OPENA2A_TELEMETRY_URL: `http://127.0.0.1:${port}/event`,
    OPENA2A_TELEMETRY_DEBUG: 'print',
    ...set,
  };

  try {
    const res = await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
      const started = spawn(process.execPath, [CLI_PATH, ...args], { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
      let stdout = '';
      let stderr = '';
      started.stdout.setEncoding('utf-8').on('data', (chunk: string) => { stdout += chunk; });
      started.stderr.setEncoding('utf-8').on('data', (chunk: string) => { stderr += chunk; });
      const timer = setTimeout(() => started.kill('SIGKILL'), CHILD_TIMEOUT_MS);
      started.on('error', (err) => { clearTimeout(timer); reject(err); });
      started.on('close', (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
    });
    if (requests.length === 0) await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));

    const egress = fs.existsSync(log)
      ? fs.readFileSync(log, 'utf-8').split('\n').filter(Boolean).map((line) => JSON.parse(line) as Egress)
      : [];
    expect(egress.some((e) => e.kind === 'loaded'), 'the preload that refuses outside hosts was not loaded into the child').toBe(true);
    expect(
      egress.filter((e) => e.host !== undefined && (e.refused === true || !LOCAL_HOSTS.has(e.host))),
      'the child reached for a host that is not this machine',
    ).toEqual([]);

    return {
      ...res,
      printed: res.stderr.split('\n').filter((l) => l.startsWith(PRINT_PREFIX)).map((l) => JSON.parse(l.slice(PRINT_PREFIX.length)) as Record<string, unknown>),
      requests,
      connections: egress.filter((e) => e.kind === 'connect').map((e) => `${e.host}:${e.port}`),
      listener: `127.0.0.1:${port}`,
      settingFile: path.join(config, 'opena2a', 'telemetry.json'),
    };
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

/** A scan of an empty directory: a command that exits 0 and reads nothing of this machine. */
function scanArgs(): string[] {
  return ['scan', tmp('readme-telemetry-scan-')];
}

function escaped(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** A line of `telemetry status` that is `state:` and `value`, with the spaces the command puts between them. */
function stateLine(value: string): RegExp {
  return new RegExp(`^\\s*state:\\s+${escaped(value)}\\s*$`, 'm');
}

// ── the section says what this file reads from it ───────────────────────────

describe('the README Telemetry section still makes the statements held here', () => {
  it('README.md has a Telemetry section', () => {
    expect(SECTION).toMatch(/^## Telemetry\n/);
  });

  it('the fields it lists for an event are the words of FIELDS, in order', () => {
    expect(LISTED.map((f) => f.words)).toEqual(FIELDS.map(([words]) => words));
  });

  it('it gives the tool name, and `scan` among the command names', () => {
    expect(codeSpans(detailOf('tool'))).toHaveLength(1);
    expect(codeSpans(between(detailOf('name'), '', ';'))).toContain('scan');
  });

  it('it says what a first argument that is not a command is sent as', () => {
    expect(codeSpans(between(`${detailOf('name')}\n`, 'a first argument that is not a command is sent as ', '\n'))).toHaveLength(1);
  });

  it.each(AUTOMATED_NAMED)('it names %s among the CI and test-runner variables', (name) => {
    expect(AUTOMATED_IN_README).toContain(name);
  });

  it.each(OPT_OUTS_NAMED)('it names %s as turning telemetry off', (setting) => {
    expect(OPT_OUTS_IN_README).toContain(setting);
  });

  it('it says `telemetry status` then shows `state: off` and names the variable', () => {
    expect(STATUS_ARGS).toEqual(['telemetry', 'status']);
    expect(STATE_OFF).toBe('state: off');
    expect(STATUS_SENTENCE).toContain('names the variable');
  });

  it('it says a variable counts as unset when empty, `false` or `0`, in any letter case, spaces ignored', () => {
    expect(UNSET_WORDS_IN_README).toEqual(UNSET_WORDS);
    expect(UNSET_LINE).toContain('when empty,');
    expect(UNSET_LINE).toContain('in any letter case');
    expect(UNSET_LINE).toContain('spaces ignored');
    expect(UNSET_EXAMPLES.map(([name]) => name)).toEqual(UNSET_EXAMPLES.map(() => 'CI'));
  });
});

// ── 1. each variable the section names turns telemetry off ──────────────────

describeIfBuilt.each(OFF_SETTINGS)('the README names %s as turning telemetry off: set to %j', (name, value) => {
  it('`telemetry status` shows `state: off` and names the variable', async () => {
    const res = await run(STATUS_ARGS, { [name]: value });

    expect(res.status, res.stderr).toBe(0);
    expect(res.stdout).toMatch(stateLine(STATE_OFF.slice('state: '.length)));
    const why = res.stdout.split('\n').filter((l) => l.includes('Off for this run'));
    expect(why).toHaveLength(1);
    expect(why[0]).toMatch(new RegExp(`\\b${escaped(name)}\\b`));
    expect(res.requests).toEqual([]);
  });

  it('a scan echoes no event, sends no request and opens no connection', async () => {
    const res = await run(scanArgs(), { [name]: value });

    expect(res.status, res.stderr).toBe(0);
    expect(res.printed).toEqual([]);
    expect(res.requests).toEqual([]);
    expect(res.connections).toEqual([]);
  });
});

describeIfBuilt('CONTROL: the environment these runs get has telemetry on until a variable is added', () => {
  it('`telemetry status` shows `state: on` and no reason for off', async () => {
    const res = await run(STATUS_ARGS);

    expect(res.status, res.stderr).toBe(0);
    expect(res.stdout).toMatch(stateLine('on'));
    expect(res.stdout).not.toContain('Off for this run');
  });
});

// ── 2. the values that count as unset ───────────────────────────────────────

describeIfBuilt('the values the README says count as unset do not turn telemetry off through CI', () => {
  it.each(UNSET_VALUES)('CI=%j: a scan sends its event', async (value) => {
    const res = await run(scanArgs(), { CI: value });

    expect(res.status, res.stderr).toBe(0);
    expect(res.printed).toHaveLength(1);
    expect(res.requests).toHaveLength(1);
  });

  it('CONTROL: CI given a word that is not one of them sends nothing', async () => {
    const res = await run(scanArgs(), { CI: `${UNSET_WORDS[0]}x` });

    expect(res.status, res.stderr).toBe(0);
    expect(res.printed).toEqual([]);
    expect(res.requests).toEqual([]);
  });
});

// ── 3. and 4. what an event carries ─────────────────────────────────────────

describeIfBuilt('an event carries the fields the README lists, and no other key', () => {
  const KEYS = FIELDS.map(([, key]) => key).sort();

  // Expected to fail on today's CLI, and that failure is this file's open
  // finding: the event also holds `event`, which the README's list of fields
  // does not name. A key here that FIELDS lacks is a field the README does
  // not name: do not add it to FIELDS without the README sentence that lists
  // it, and that sentence is the owner's to decide.
  it.fails('a scan: the echoed event has the keys of FIELDS and no other', async () => {
    const res = await run(scanArgs());

    expect(res.printed).toHaveLength(1);
    expect(Object.keys(res.printed[0]).sort()).toEqual(KEYS); // fails today: the event holds a ninth key, `event`, that README.md does not list
  });

  it('a scan: the echoed event has every key of FIELDS and, today, one key beyond them, `event`; it is the body of the one request sent', async () => {
    const res = await run(scanArgs());

    expect(res.status, res.stderr).toBe(0);
    expect(res.printed).toHaveLength(1);
    const event = res.printed[0];
    expect(KEYS.filter((key) => !(key in event))).toEqual([]);
    // The open finding, and no more than it: a second key the README does
    // not name fails here.
    expect(Object.keys(event).filter((key) => !KEYS.includes(key))).toEqual(NOT_NAMED_BY_README);

    // "echoes each event to stderr as JSON": what was echoed is what was sent.
    expect(res.requests.map((r) => r.method)).toEqual(['POST']);
    expect(JSON.parse(res.requests[0].body)).toEqual(event);
    expect(res.connections).toEqual([res.listener]);

    // The values the README gives in the brackets of its list.
    expect(event.tool).toBe(codeSpans(detailOf('tool'))[0]);
    expect(codeSpans(between(detailOf('name'), '', ';'))).toContain(event.name);

    // The id came from the setting file under this run's own config folder.
    const stored = JSON.parse(fs.readFileSync(res.settingFile, 'utf-8')) as { installId?: string };
    expect(typeof event.install_id).toBe('string');
    expect(stored.installId).toBe(event.install_id);
  });

  it('a first argument that is not a command: its event has no key outside FIELDS but the one of the open finding, and its name is the word the README gives', async () => {
    const typed = `not-a-command-${crypto.randomBytes(6).toString('hex')}`;
    const word = codeSpans(between(`${detailOf('name')}\n`, 'a first argument that is not a command is sent as ', '\n'))[0];

    const res = await run([typed]);

    expect(res.printed).toHaveLength(1);
    const event = res.printed[0];
    expect(Object.keys(event).filter((key) => !KEYS.includes(key))).toEqual(NOT_NAMED_BY_README);
    expect(word).toBeTruthy();
    expect(event.name).toBe(word);
    expect(res.requests).toHaveLength(1);
    expect(JSON.parse(res.requests[0].body)).toEqual(event);
    // What was typed is in nothing that was sent.
    const sent = JSON.stringify(res.requests.map((r) => [r.url, r.rawHeaders, r.body]));
    expect(sent).not.toContain(typed);
  });
});
