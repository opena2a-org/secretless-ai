import { afterAll, describe, expect, it } from 'vitest';
import { spawn } from 'child_process';
import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import type { AddressInfo } from 'net';
import { fencedBlocks, normalize } from './docs-pages.test-support';
import { builtCli } from './readme-walk.test-support';
import { startListening } from './broker/start-listening.test-support';

/**
 * docs/environment-variables.md says, for each variable that is a switch, what
 * a value it does not list does. A person who writes
 * `SECRETLESS_OS_KEYCHAIN=OFF` believes the keychain programs are refused, and
 * the page's table "A value this page does not list" says whether they are.
 * This test reads that table and holds each row against the built CLI, the way
 * docs-environment-variables-effects.test.ts holds the documented values.
 *
 * A row is `| variable | what an unlisted value is | the values tried |`. The
 * second cell begins with one of three statements, and `statements` reads it:
 *   - `Treated as unset`: the run is the one without the variable;
 *   - ``Treated as `NAME=value` ``: the run is the one with that listed value;
 *   - ``Refused with `message` ``: the run ends non-zero and prints the message.
 * The third cell holds what was tried, each as `NAME=value`.
 *
 * For each row a case of CASES says how to observe the variable: one or more
 * runs of the CLI, reduced to what a user could tell apart. `problems` then
 * holds the row: every value the row tried, and every value of the case's
 * three kinds (the listed value in another letter case, a common synonym, a
 * word the tool cannot know), is run and compared with the run the statement
 * names. The run without the variable and the run with a listed value must
 * differ, or the comparison would hold for any statement. A row edited to say
 * something the CLI does not do fails, and so does a row without a case, a
 * case without a row, and a kind's value the row does not show.
 *
 * NOT_RUN holds the switches of the page no run here can show, each with the
 * reason. The page names them in the line under the table.
 *
 * How a run is kept on this machine's side, as in
 * readme-telemetry-claims.test.ts:
 *   - the environment is built here: HOME, the configuration folder and the
 *     temporary folder are under a new scratch folder, so no setting file of
 *     this machine is read and no `install_id` is written to it; PATH holds
 *     node alone;
 *   - telemetry is off unless the case is about it. Where it is on,
 *     OPENA2A_TELEMETRY_URL names a server on 127.0.0.1 that this test starts
 *     and that counts what it gets;
 *   - src/scan-egress.preload.cjs is loaded into every child and refuses each
 *     connection that is not to this machine. A run that reached for another
 *     host fails;
 *   - the keychain programs are never started. Every run but those of the
 *     SECRETLESS_OS_KEYCHAIN case sets the switch to `off`. Those load
 *     src/child-starts.preload.cjs, which records each program the CLI asks to
 *     start and starts a node that exits 1 in its place;
 *   - a value shaped like a credential is joined from fragments at run time.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/environment-variables.md';
const HEADING = '## A value this page does not list';
const EGRESS_PRELOAD = path.join(__dirname, 'scan-egress.preload.cjs');
const STARTS_PRELOAD = path.join(__dirname, 'child-starts.preload.cjs');
const CHILD_TIMEOUT_MS = 45_000;
/** After a child that sent nothing exits: time for a request it did not wait for to arrive. */
const SETTLE_MS = 250;
/** What OPENA2A_TELEMETRY_DEBUG=print writes before each event on stderr. */
const PRINT_PREFIX = '[opena2a:telemetry] ';

const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

const VARIABLE = /^[A-Z][A-Z0-9_]*$/;
const codeSpans = (text: string): string[] => [...text.matchAll(/`([^`\n]+)`/g)].map(m => m[1]);

/** What a row says an unlisted value is. */
type Verdict =
  | { kind: 'unset' }
  | { kind: 'value'; value: string }
  | { kind: 'refused'; message: string };

/** A row of the table: the variable, the statement and the values the row says were tried. */
interface Statement { variable: string; verdict: Verdict; tried: string[]; line: string }

/** The lines of the section under `heading`, up to the next heading of its level, fences emptied. */
function section(text: string, heading: string): string[] {
  const { lines, blocks } = fencedBlocks(text);
  for (const block of blocks) lines.fill('', block.start, block.start + block.body.length + 2);
  const from = lines.indexOf(heading);
  if (from === -1) return [];
  const to = lines.findIndex((l, i) => i > from && /^## /.test(l));
  return lines.slice(from + 1, to === -1 ? undefined : to);
}

/**
 * The rows of the section's table, and one line for each row that cannot be
 * read: its statement is none of the three, a value tried is not written as
 * `NAME=value` for the row's variable, or no value is given.
 */
function statements(text: string, heading: string): { rows: Statement[]; unread: string[] } {
  const rows: Statement[] = [];
  const unread: string[] = [];
  for (const line of section(text, heading)) {
    if (!line.startsWith('| `')) continue;
    const cells = line.replace(/^\|\s*/, '').replace(/\s*\|\s*$/, '').split(/\s+\|\s+/);
    const variable = codeSpans(cells[0] ?? '').find(span => VARIABLE.test(span));
    if (cells.length !== 3 || variable === undefined) {
      unread.push(`${PAGE}: the row \`${line}\` is not a variable, a statement and the values tried`);
      continue;
    }
    const said = cells[1];
    const value = said.match(/^Treated as `([A-Za-z_]\w*)=([^`]*)`/);
    const refused = said.match(/^Refused with `([^`]+)`/);
    let verdict: Verdict;
    if (/^Treated as unset\b/.test(said)) verdict = { kind: 'unset' };
    else if (value && value[1] === variable) verdict = { kind: 'value', value: value[2] };
    else if (refused) verdict = { kind: 'refused', message: refused[1] };
    else {
      unread.push(`${PAGE}: the row of \`${variable}\` begins with none of "Treated as unset", "Treated as \`${variable}=value\`" and "Refused with \`message\`"`);
      continue;
    }
    const tried: string[] = [];
    for (const span of codeSpans(cells[2])) {
      const at = span.indexOf('=');
      if (at === -1 || span.slice(0, at) !== variable) {
        unread.push(`${PAGE}: the row of \`${variable}\` lists \`${span}\` as tried, which is not \`${variable}=value\``);
      } else {
        tried.push(span.slice(at + 1));
      }
    }
    if (tried.length === 0) unread.push(`${PAGE}: the row of \`${variable}\` names no value that was tried`);
    rows.push({ variable, verdict, tried, line });
  }
  return { rows, unread };
}

/** The line of the page's prose that holds `text`; the case that asks fails when none does. */
function lineWith(text: string): string {
  const { lines, blocks } = fencedBlocks(page);
  for (const block of blocks) lines.fill('', block.start, block.start + block.body.length + 2);
  const line = lines.find(l => l.includes(text));
  if (line === undefined) throw new Error(`${PAGE} no longer says "${text}": change the page and this case together`);
  return line;
}

// ---------------------------------------------------------------------------
// Holding a row
// ---------------------------------------------------------------------------

/** How a case looks at its variable: `undefined` is the run without it. The answer is what a user could tell apart. */
type Observe = (value: string | undefined) => Promise<unknown>;

/** The values a case tries beside those of its row, by kind. Each must be in the row. */
interface Kinds {
  /** The listed value in another letter case. Empty where the page lists every letter case. */
  otherCase: string[];
  /** A common synonym of the listed value, or of its opposite. */
  synonyms: string[];
  /** A word the tool cannot know. */
  unknown: string[];
}

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);
const shownAs = (seen: unknown): string => JSON.stringify(seen);

/**
 * Everything that makes the row untrue to what `observe` sees; empty when the
 * row holds. `listed` is a value the page lists whose run differs from the run
 * without the variable.
 */
async function problems(row: Statement, listed: string, kinds: Kinds, observe: Observe): Promise<string[]> {
  const found: string[] = [];
  const name = row.variable;
  for (const [kind, values] of Object.entries(kinds) as [keyof Kinds, string[]][]) {
    for (const value of values) {
      if (!row.tried.includes(value)) found.push(`the row of \`${name}\` does not show \`${name}=${value}\` as tried (${kind})`);
    }
  }
  if (kinds.synonyms.length === 0 || kinds.unknown.length === 0) found.push(`the case of \`${name}\` tries no synonym or no unknown word`);

  const unset = await observe(undefined);
  const withListed = await observe(listed);
  if (same(unset, withListed)) {
    found.push(`\`${name}=${listed}\` and the run without \`${name}\` cannot be told apart here (${shownAs(unset)}), so no statement about it is held`);
    return found;
  }
  let expected: unknown;
  let like: string;
  if (row.verdict.kind === 'value') {
    expected = await observe(row.verdict.value);
    like = `\`${name}=${row.verdict.value}\``;
    if (same(expected, unset)) {
      found.push(`the row of \`${name}\` names ${like}, which does what the run without \`${name}\` does: a named value is one that changes something`);
    }
  } else {
    expected = unset;
    like = `the run without \`${name}\``;
  }
  for (const value of new Set([...row.tried, ...kinds.otherCase, ...kinds.synonyms, ...kinds.unknown])) {
    const seen = await observe(value);
    if (row.verdict.kind === 'refused') {
      const { status, output } = seen as { status?: unknown; output?: unknown };
      if (typeof status !== 'number' || status === 0 || typeof output !== 'string' || !output.includes(row.verdict.message)) {
        found.push(`the row of \`${name}\` says an unlisted value is refused with "${row.verdict.message}", and \`${name}=${value}\` gave ${shownAs(seen)}`);
      }
    } else if (!same(seen, expected)) {
      found.push(`the row of \`${name}\` says an unlisted value does what ${like} does, and \`${name}=${value}\` gave ${shownAs(seen)} where that gave ${shownAs(expected)}`);
    }
  }
  return found;
}

describe('a row that says what the CLI does not do is reported', () => {
  // A switch that only `off` turns: every other value is the run without it.
  const strict: Observe = async value => ({ status: value === 'off' ? 1 : 0, output: value === 'off' ? 'refused by the switch' : 'started' });
  const kinds: Kinds = { otherCase: ['OFF'], synonyms: ['0'], unknown: ['maybe'] };
  const row = (verdict: Verdict, tried = ['OFF', '0', 'maybe']): Statement => ({ variable: 'SWITCH', verdict, tried, line: '' });

  it('reports nothing for the statement that is true', async () => {
    expect(await problems(row({ kind: 'unset' }), 'off', kinds, strict)).toEqual([]);
  });

  it('reports each value that does not do what the row says', async () => {
    const asListed = await problems(row({ kind: 'value', value: 'off' }), 'off', kinds, strict);
    expect(asListed).toHaveLength(3);
    expect(asListed[0]).toContain('`SWITCH=OFF` gave');
    const refused = await problems(row({ kind: 'refused', message: 'is not a value' }), 'off', kinds, strict);
    expect(refused).toHaveLength(3);
    // A switch that any letter case turns: "treated as unset" is no longer true of `OFF`.
    const anyCase: Observe = async value => strict(value?.toLowerCase());
    expect(await problems(row({ kind: 'unset' }), 'off', kinds, anyCase)).toEqual([expect.stringContaining('`SWITCH=OFF` gave')]);
  });

  it('holds a refusal by its exit and its message', async () => {
    const refuses: Observe = async value => (value === undefined || value === 'off'
      ? strict(value)
      : { status: 2, output: `"${value}" is not a value of SWITCH` });
    expect(await problems(row({ kind: 'refused', message: 'is not a value of SWITCH' }), 'off', kinds, refuses)).toEqual([]);
    expect(await problems(row({ kind: 'refused', message: 'another message' }), 'off', kinds, refuses)).toHaveLength(3);
  });

  it('reports a kind the row does not show, a named value that changes nothing, and a run that cannot tell', async () => {
    expect(await problems(row({ kind: 'unset' }, ['OFF', '0']), 'off', kinds, strict)).toEqual([expect.stringContaining('does not show `SWITCH=maybe` as tried (unknown)')]);
    expect(await problems(row({ kind: 'value', value: 'on' }), 'off', kinds, strict)).toEqual([expect.stringContaining('a named value is one that changes something')]);
    expect(await problems(row({ kind: 'unset' }), 'off', kinds, async () => 'the same')).toEqual([expect.stringContaining('cannot be told apart')]);
  });

  it('reads the three statements from a table, and reports a row it cannot read', () => {
    const text = [
      '## Rows', '',
      '| Variable | An unlisted value is | Tried |', '| --- | --- | --- |',
      '| `ONE` | Treated as unset. More words | `ONE=OFF`, `ONE=0` |',
      '| `TWO`, and its group | Treated as `TWO=1`: it counts | `TWO=no` |',
      '| `THREE` | Refused with `not a value` | `THREE=maybe` |',
      '| `FOUR` | Ignored | `FOUR=maybe` |',
      '| `FIVE` | Treated as unset | `OTHER=maybe` |',
      '', '## Next', '', '| `SIX` | Treated as unset | `SIX=maybe` |',
    ].join('\n');
    const { rows, unread } = statements(text, '## Rows');
    expect(rows.map(r => [r.variable, r.verdict, r.tried])).toEqual([
      ['ONE', { kind: 'unset' }, ['OFF', '0']],
      ['TWO', { kind: 'value', value: '1' }, ['no']],
      ['THREE', { kind: 'refused', message: 'not a value' }, ['maybe']],
      ['FIVE', { kind: 'unset' }, []],
    ]);
    expect(unread).toEqual([
      expect.stringContaining('the row of `FOUR` begins with none of'),
      expect.stringContaining('the row of `FIVE` lists `OTHER=maybe` as tried'),
      expect.stringContaining('the row of `FIVE` names no value'),
    ]);
  });
});

// ---------------------------------------------------------------------------
// Running the CLI
// ---------------------------------------------------------------------------

/** The folders of one case, all under one scratch root. A store written in a scene opens in it. */
interface Scene { root: string; home: string; config: string; project: string; bin: string }

const roots: string[] = [];
let runs = 0;

function scene(): Scene {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-env-unlisted-')));
  roots.push(root);
  const at = { root, home: path.join(root, 'home'), config: path.join(root, 'config'), project: path.join(root, 'project'), bin: path.join(root, 'bin') };
  for (const dir of [at.home, at.config, at.project, at.bin]) fs.mkdirSync(dir);
  fs.symlinkSync(process.execPath, path.join(at.bin, 'node'));
  return at;
}

afterAll(() => {
  for (const root of roots) fs.rmSync(root, { recursive: true, force: true });
});

/** How a run ended. `output` is what a user reads, both streams, with HOME written as `/Users/you`. */
interface Ended {
  status: number | null;
  output: string;
  /** Both streams with their colour codes, standard output first. */
  raw: string;
  /** The usage events the local server got. */
  events: number;
  /** The usage events OPENA2A_TELEMETRY_DEBUG echoed on stderr. */
  printed: number;
  /** The programs the CLI asked to start, when the run recorded them. */
  starts: { program: string; args: string[] }[];
}

/** `--require <file>`, quoted as NODE_OPTIONS reads a path that may hold a space. */
const required = (file: string): string => `--require "${file.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

/**
 * Run the built CLI in the scene. `set` is laid over the environment built
 * here, and a name given as `undefined` is taken out of it. Telemetry is off
 * unless `set` takes OPENA2A_TELEMETRY out. With `recordStarts` no program the
 * CLI asks for is started, and each is recorded.
 */
async function cli(
  at: Scene, argv: string[], set: Record<string, string | undefined> = {}, opts: { stdin?: string; recordStarts?: boolean } = {},
): Promise<Ended> {
  let events = 0;
  const server = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => { events += 1; res.writeHead(204).end(); });
  });
  await startListening(server);
  const port = (server.address() as AddressInfo).port;
  const n = ++runs;
  const egressLog = path.join(at.root, `connections-${n}.jsonl`);
  const startsLog = path.join(at.root, `starts-${n}.jsonl`);

  // Built here, not copied from process.env, which holds VITEST and the settings of vitest.config.ts.
  const env: NodeJS.ProcessEnv = {
    PATH: at.bin,
    HOME: at.home,
    USERPROFILE: at.home,
    USER: 'tester',
    XDG_CONFIG_HOME: at.config,
    TMPDIR: at.root,
    NO_COLOR: '1',
    SECRETLESS_OS_KEYCHAIN: 'off',
    OPENA2A_TELEMETRY: 'off',
    OPENA2A_TELEMETRY_URL: `http://127.0.0.1:${port}/event`,
    NODE_OPTIONS: opts.recordStarts ? `${required(EGRESS_PRELOAD)} ${required(STARTS_PRELOAD)}` : required(EGRESS_PRELOAD),
    SCAN_EGRESS_LOG: egressLog,
    ...(opts.recordStarts ? { CHILD_STARTS_LOG: startsLog } : {}),
    ...set,
  };
  for (const [name, value] of Object.entries(set)) if (value === undefined) delete env[name];
  if (env.SECRETLESS_OS_KEYCHAIN !== 'off' && !opts.recordStarts) {
    throw new Error('a run that may start a keychain program must record its starts, so that none is started');
  }

  try {
    const res = await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
      const started = spawn(process.execPath, [builtCli(), ...argv], { cwd: at.project, env, stdio: ['pipe', 'pipe', 'pipe'] });
      let stdout = '';
      let stderr = '';
      started.stdout.setEncoding('utf-8').on('data', (chunk: string) => { stdout += chunk; });
      started.stderr.setEncoding('utf-8').on('data', (chunk: string) => { stderr += chunk; });
      started.stdin.on('error', () => { /* the child ended before it read */ });
      started.stdin.end(opts.stdin ?? '');
      // Ended by the handle this call got when it started the child, and nothing else is.
      const timer = setTimeout(() => started.kill('SIGKILL'), CHILD_TIMEOUT_MS);
      started.on('error', (err) => { clearTimeout(timer); reject(err); });
      started.on('close', (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
    });
    if (events === 0 && env.OPENA2A_TELEMETRY === undefined) await new Promise(resolve => setTimeout(resolve, SETTLE_MS));

    const egress = fs.readFileSync(egressLog, 'utf-8').split('\n').filter(Boolean).map(l => JSON.parse(l) as { kind: string; host?: string; refused?: boolean });
    expect(egress.some(e => e.kind === 'loaded'), 'the preload that refuses outside hosts was not loaded into the child').toBe(true);
    expect(
      egress.filter(e => e.host !== undefined && (e.refused === true || !['127.0.0.1', 'localhost', '::1'].includes(e.host))),
      'the child reached for a host that is not this machine',
    ).toEqual([]);

    const printedLines = res.stderr.split('\n').filter(l => l.startsWith(PRINT_PREFIX));
    return {
      status: res.status,
      output: normalize(`${res.stdout}\n${res.stderr.split('\n').filter(l => !l.startsWith(PRINT_PREFIX)).join('\n')}`, at.home),
      raw: `${res.stdout}${res.stderr}`,
      events,
      printed: printedLines.length,
      starts: fs.existsSync(startsLog)
        ? fs.readFileSync(startsLog, 'utf-8').split('\n').filter(Boolean).map(l => JSON.parse(l) as { program: string; args: string[] })
        : [],
    };
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}

/** A value for a secret: joined here, the key of nothing, and no file holds it whole. */
const made = (...parts: string[]): string => parts.join('-');

/** A value an Anthropic key pattern matches, for the one case that needs a finding. Joined at run time, the key of no account. */
const plantedValue = (): string => [['sk', 'ant', 'api03'].join('-'), 'aB3dE5gH7jK9mN1pQ'.repeat(5), 'AA'].join('-');

/** Set the scene's store to the `local` file under its HOME. */
async function localStore(at: Scene): Promise<void> {
  expect((await cli(at, ['backend', 'set', 'local'])).status).toBe(0);
}

/** Laid over a run's environment to leave telemetry on: its events go to the server on this machine. */
const TELEMETRY_ON: Record<string, string | undefined> = { OPENA2A_TELEMETRY: undefined };

/** What a user can tell of telemetry: the state and the reason `telemetry status` gives. */
async function telemetryState(at: Scene, set: Record<string, string | undefined>): Promise<{ state: string; why: string }> {
  const status = await cli(at, ['telemetry', 'status'], { ...TELEMETRY_ON, ...set });
  expect(status.status).toBe(0);
  return {
    state: status.output.match(/^ {2}state: +(\S+)$/m)?.[1] ?? '',
    why: status.output.split('\n').find(l => l.includes('Off for this run')) ?? '',
  };
}

/** The same, and how many usage events `backend`, a command that sends one, sent and echoed. */
async function telemetry(at: Scene, set: Record<string, string | undefined>): Promise<unknown> {
  const sent = await cli(at, ['backend'], { ...TELEMETRY_ON, ...set });
  return { ...(await telemetryState(at, set)), exit: sent.status, events: sent.events, printed: sent.printed };
}

// ---------------------------------------------------------------------------
// The cases
// ---------------------------------------------------------------------------

/** The variable of a row and how its statement is held. */
interface Case {
  variable: string;
  /** A value the page lists, whose run differs from the run without the variable. */
  listed: string;
  kinds: Kinds;
  /** The platforms the case can run on, when not every one. */
  platforms?: NodeJS.Platform[];
  /** Makes the scene and gives back how to observe the variable in it. */
  observer: () => Promise<Observe>;
  /** What the row says beside its statement, held here. `row` is the row and `observe` the case's own. */
  also?: (row: Statement, observe: Observe) => Promise<void>;
}

/** The programs of the OS keychains, as the CLI asks for them. */
const startsKeychain = (start: { program: string; args: string[] }): boolean => start.program === '/usr/bin/security'
  || path.basename(start.program) === 'secret-tool'
  || (path.basename(start.program) === 'which' && start.args.includes('secret-tool'));

/** The CI and test-runner variables, from the two bullets of the page. */
const AUTOMATED = [...codeSpans(lineWith('- **CI services:**')), ...codeSpans(lineWith('- **Test runners:**'))].filter(s => VARIABLE.test(s));

/** The variables the agents set, from the sentence that lists them. */
const AGENT_VARIABLES = codeSpans(lineWith('which the agents set').split('They look for')[1]?.split('which the agents set')[0] ?? '');

const CASES: Case[] = [
  {
    variable: 'SECRETLESS_OS_KEYCHAIN',
    listed: 'off',
    kinds: { otherCase: ['OFF', 'Off'], synonyms: ['0', 'false', 'no'], unknown: ['maybe'] },
    platforms: ['darwin', 'linux'],
    observer: async () => {
      // The store is the OS keychain, by the config file: `backend set keychain` would ask the keychain.
      const at = scene();
      fs.mkdirSync(path.join(at.home, '.secretless-ai'));
      fs.writeFileSync(path.join(at.home, '.secretless-ai', 'config.json'), `${JSON.stringify({ backend: 'keychain' })}\n`);
      // A file of that name on PATH, so that Linux counts its keychain as present. It is never started.
      fs.writeFileSync(path.join(at.bin, 'secret-tool'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
      return async (value) => {
        const run = await cli(at, ['secret', 'set', 'DEMO_WORD'], { SECRETLESS_OS_KEYCHAIN: value }, { stdin: `${made('a', 'plain', 'word')}\n`, recordStarts: true });
        return {
          status: run.status,
          refused: run.output.includes('was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.'),
          keychainProgramsAskedFor: run.starts.filter(startsKeychain).length,
        };
      };
    },
    also: async (row, observe) => {
      expect(row.line).toContain('**The keychain programs are still started**');
      expect(await observe('off')).toEqual({ status: 1, refused: true, keychainProgramsAskedFor: 0 });
      for (const value of [undefined, ...row.tried]) {
        const seen = await observe(value) as { refused: boolean; keychainProgramsAskedFor: number };
        expect([value, seen.refused, seen.keychainProgramsAskedFor > 0]).toEqual([value, false, true]);
      }
    },
  },
  {
    variable: 'OPENA2A_TELEMETRY',
    listed: 'off',
    // The page lists its four values in any letter case, so no letter case is unlisted.
    kinds: { otherCase: [], synonyms: ['disabled', 'none', '1', 'true'], unknown: ['maybe'] },
    observer: async () => {
      const at = scene();
      await localStore(at);
      return value => telemetry(at, { OPENA2A_TELEMETRY: value });
    },
    also: async (row, observe) => {
      expect(row.line).toContain('**Telemetry stays on**');
      const listed = codeSpans(row.line.split('**Telemetry stays on**')[1]?.split(' are listed')[0] ?? '');
      expect(listed).toEqual(['off', '0', 'false', 'no']);
      const off = await observe('off');
      expect(off).toMatchObject({ state: 'off', events: 0 });
      // The listed values turn it off in any letter case, as the row says.
      for (const value of listed.flatMap(word => [word, word.toUpperCase(), word[0].toUpperCase() + word.slice(1)])) {
        expect([value, await observe(value)]).toEqual([value, off]);
      }
      for (const value of [undefined, ...row.tried]) expect([value, await observe(value)]).toEqual([value, expect.objectContaining({ state: 'on', events: 1 })]);
    },
  },
  {
    variable: 'DO_NOT_TRACK',
    listed: '1',
    // Every value but the three the page names turns telemetry off, so no letter case is unlisted.
    kinds: { otherCase: [], synonyms: ['no', 'off', 'NO'], unknown: ['maybe'] },
    observer: async () => {
      const at = scene();
      await localStore(at);
      return value => telemetry(at, { DO_NOT_TRACK: value });
    },
    also: async (row, observe) => {
      for (const value of row.tried) expect([value, await observe(value)]).toEqual([value, expect.objectContaining({ state: 'off', events: 0 })]);
      expect(await observe(undefined)).toMatchObject({ state: 'on', events: 1 });
    },
  },
  {
    variable: 'OPENA2A_TELEMETRY_DEBUG',
    listed: 'print',
    kinds: { otherCase: [], synonyms: ['1', 'true', 'on'], unknown: ['maybe'] },
    observer: async () => {
      const at = scene();
      await localStore(at);
      return value => telemetry(at, { OPENA2A_TELEMETRY_DEBUG: value });
    },
    also: async (row, observe) => {
      expect(row.line).toContain('the event is still sent');
      for (const value of ['print', 'PRINT']) expect([value, await observe(value)]).toEqual([value, expect.objectContaining({ events: 1, printed: 1 })]);
      for (const value of row.tried) expect([value, await observe(value)]).toEqual([value, expect.objectContaining({ events: 1, printed: 0 })]);
    },
  },
  {
    variable: 'CI',
    listed: 'true',
    kinds: { otherCase: [], synonyms: ['no', 'off'], unknown: ['maybe'] },
    observer: async () => {
      const at = scene();
      await localStore(at);
      return async (value) => {
        if (value !== 'no') return telemetry(at, { CI: value });
        // The row speaks for each variable of the two lists: every one is tried with `no`.
        const others: Record<string, unknown> = {};
        for (const name of AUTOMATED) {
          if (name !== 'CI') others[name] = (await telemetryState(at, { [name]: 'no' })).why.replace(name, 'CI');
        }
        const ci = await telemetry(at, { CI: value }) as { why: string };
        expect(others).toEqual(Object.fromEntries(AUTOMATED.filter(name => name !== 'CI').map(name => [name, ci.why])));
        return ci;
      };
    },
    also: async (row, observe) => {
      expect(row.line).toContain('each other variable of [CI and test-runner detection]');
      expect(AUTOMATED.length).toBeGreaterThanOrEqual(18);
      for (const value of row.tried) expect([value, await observe(value)]).toEqual([value, expect.objectContaining({ state: 'off', events: 0 })]);
    },
  },
  {
    variable: 'FORCE_COLOR',
    listed: '1',
    kinds: { otherCase: ['FALSE', 'TRUE'], synonyms: ['no', 'off', 'yes'], unknown: ['maybe'] },
    observer: async () => {
      const at = scene();
      // The row is about a run where TERM names a terminal with colour. Both streams are pipes here.
      return async value => (await cli(at, ['--version'], { FORCE_COLOR: value, TERM: 'xterm-256color' })).raw;
    },
    also: async (row, observe) => {
      expect(row.line).toContain('Treated as `FORCE_COLOR=1` when `TERM` names a terminal with colour');
      expect(row.line).toContain('When `TERM` is not set, treated as unset');
      const coloured = (raw: unknown): boolean => String(raw).includes('\x1b[');
      expect([coloured(await observe(undefined)), coloured(await observe('0')), coloured(await observe('1'))]).toEqual([false, false, true]);
      const at = scene();
      const withoutTerm = async (value: string | undefined): Promise<string> => (await cli(at, ['--version'], { FORCE_COLOR: value })).raw;
      expect(coloured(await withoutTerm('1'))).toBe(true);
      const unset = await withoutTerm(undefined);
      for (const value of row.tried) expect([value, await withoutTerm(value)]).toEqual([value, unset]);
    },
  },
  {
    variable: 'SECRETLESS_DEBUG',
    listed: '1',
    // Any value counts, the page says, so no letter case is unlisted.
    kinds: { otherCase: [], synonyms: ['0', 'false', 'no', 'off'], unknown: ['maybe'] },
    observer: async () => {
      const at = scene();
      await localStore(at);
      return async (value) => {
        const run = await cli(
          at, ['git-credential', 'get', '--host', 'example.com', '--name', 'DEMO_NAME'], { SECRETLESS_DEBUG: value },
          { stdin: 'protocol=https\nhost=other.example\n\n' },
        );
        return { status: run.status, output: run.output };
      };
    },
    also: async (row, observe) => {
      expect(await observe(undefined)).toEqual({ status: 0, output: '' });
      for (const value of row.tried) {
        expect([value, await observe(value)]).toEqual([value, { status: 0, output: expect.stringContaining('git-credential: not answered') }]);
      }
    },
  },
  {
    variable: 'SECRETLESS_NANOMIND_EXPLAIN',
    listed: '1',
    kinds: { otherCase: [], synonyms: ['true', 'yes', 'on'], unknown: ['2', 'maybe'] },
    observer: async () => {
      const at = scene();
      fs.writeFileSync(path.join(at.project, 'config.js'), `const k = "${plantedValue()}";\n`);
      return async (value) => {
        const run = await cli(at, ['scan', '--explain'], { SECRETLESS_NANOMIND_EXPLAIN: value });
        expect(run.output).toContain('Found 1 credential(s)');
        return { status: run.status, saysGeneratedContext: run.output.includes('Generated context') };
      };
    },
  },
  {
    variable: 'CLAUDECODE',
    listed: '1',
    kinds: { otherCase: [], synonyms: ['0', 'false', 'no'], unknown: ['maybe'] },
    observer: async () => {
      const at = scene();
      await localStore(at);
      expect((await cli(at, ['secret', 'set', 'DEMO_WORD'], {}, { stdin: `${made('a', 'plain', 'word')}\n` })).status).toBe(0);
      const refusal = async (name: string, value: string | undefined): Promise<unknown> => {
        const run = await cli(at, ['env'], { [name]: value });
        return { status: run.status, refused: run.output.includes(`An AI agent runtime is set (${name})`) };
      };
      return async (value) => {
        const seen = await refusal('CLAUDECODE', value);
        // The row speaks for the other three: each is tried with `0`.
        if (value === '0') for (const name of AGENT_VARIABLES) expect([name, await refusal(name, value)]).toEqual([name, seen]);
        return seen;
      };
    },
    also: async (row, observe) => {
      expect(row.line).toContain('the other three variables of [AI agent detection]');
      expect(AGENT_VARIABLES).toHaveLength(4);
      for (const value of row.tried) expect([value, await observe(value)]).toEqual([value, { status: 1, refused: true }]);
    },
  },
];

/** The switches of the page no run here can show, each group with one line on why. The page names them under the table. */
const NOT_RUN: { variables: string[]; reason: string }[] = [
  {
    variables: ['NO_COLOR'],
    reason: 'It turns off the colour a terminal turned on, and no run here has a terminal: the output is plain with it and without it.',
  },
  {
    variables: ['SSH_CONNECTION', 'SSH_TTY', 'SSH_CLIENT'],
    reason: 'They change a message only after macOS has refused the login keychain, and this test never asks a keychain.',
  },
  {
    variables: ['WAYLAND_DISPLAY'],
    reason: 'Read on Linux only, to order the clipboard programs, and no run here is given a clipboard program, so that nothing copied on this machine is read.',
  },
];

// ---------------------------------------------------------------------------
// The page against the built CLI
// ---------------------------------------------------------------------------

describe(`${PAGE}: what the page says an unlisted value does is what the built CLI does`, () => {
  const { rows, unread } = statements(page, HEADING);

  it('every row of the table is read, each has a case here, and each case has a row', () => {
    expect(unread).toEqual([]);
    expect(rows.map(r => r.variable).sort()).toEqual(CASES.map(c => c.variable).sort());
  });

  it('the line under the table names each switch no run here can show', () => {
    const line = section(page, HEADING).find(l => l.includes('are not in the table')) ?? '';
    expect([...new Set(codeSpans(line).filter(span => VARIABLE.test(span)))].sort()).toEqual(NOT_RUN.flatMap(e => e.variables).sort());
    expect(line).toContain('Source:');
    for (const { reason } of NOT_RUN) expect(reason.trim()).not.toBe('');
  });

  for (const { variable, listed, kinds, platforms, observer, also } of CASES) {
    it.skipIf(platforms !== undefined && !platforms.includes(process.platform))(`${variable}: an unlisted value does what its row says`, async () => {
      const row = rows.find(r => r.variable === variable);
      if (!row) throw new Error(`${PAGE} has no row for \`${variable}\` under "${HEADING}": change the page and this case together`);
      // One run for each value: what was seen is kept for the checks that ask again.
      const observe = await observer();
      const seen = new Map<string | undefined, Promise<unknown>>();
      const once: Observe = (value) => {
        if (!seen.has(value)) seen.set(value, observe(value));
        return seen.get(value) as Promise<unknown>;
      };
      expect(await problems(row, listed, kinds, once)).toEqual([]);
      await also?.(row, once);
    }, 240_000);
  }
});
