import { afterAll, describe, expect, it } from 'vitest';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks, normalize } from './docs-pages.test-support';
import type { Block } from './docs-pages.test-support';
import { builtCli, start, walkEnv } from './readme-walk.test-support';
import { HOME_SOCKET_BYTES, makeSocketFolder } from './socket-folder.test-support';

/**
 * docs/environment-variables.md says what each environment variable does.
 * docs-environment-variables.test.ts holds the names: a variable the source
 * reads is on the page. Nothing held the effects: a user who set a variable
 * from the page and saw nothing change met a claim the tool did not deliver.
 *
 * This test reads the page and, for each variable it documents with an effect
 * a run can show, starts the built CLI twice in a new project under a new HOME:
 * once with the variable set as the page shows, once without. It asserts the
 * difference the page states: the lines printed, the exit code, or the file
 * written or not written.
 *
 * What is asserted comes from the page. A case names the command as the page
 * writes it in a code span, or a sentence of the page, and `shown` reads the
 * variables in front of the command, the exit the sentence states (`exited 1`)
 * and the sample output in the fence under it. A case whose command or
 * sentence is no longer on the page fails: the page and the case change
 * together. Where the page names a folder of the machine it was written on
 * (`/tmp`, `/tmp/xdg-demo`), the run is given a folder under the temporary
 * root, and the output is compared with that folder written as the page's.
 *
 * Every variable of the page is in one of two lists:
 *   - CASES, which exercise it;
 *   - NOT_EXERCISED, with one line on why no run here can show it: it needs
 *     an account, a connection, a terminal, another platform, or the store of
 *     this machine.
 * A variable of the page that is in neither fails the test, and so does a
 * name in a list that the page no longer holds, or one in both. The variables
 * of the page are the code spans, outside a fence, that are a variable's name
 * and nothing else. NOT_VARIABLES holds the few such spans that are not one.
 *
 * How a run is kept on this machine's side:
 *   - the CLI is started by `start` of readme-walk.test-support.ts with the
 *     environment of `walkEnv`: built from nothing, HOME and the configuration
 *     folder under the temporary root, the OS keychain off, telemetry off, no
 *     terminal, and a PATH that holds node alone. No variable, keychain, home
 *     folder or credential of this machine reaches a command;
 *   - no run opens a connection. Telemetry is turned on only for `telemetry
 *     status`, which sends no usage event (`NON_TRACKED` of src/cli.ts), and
 *     those runs name a closed port of this machine as the address, as the
 *     guard of telemetry-guard.test-support.ts asks;
 *   - a value shaped like a credential is joined from fragments at run time;
 *   - a run that outlives its timeout is ended by the process id `start` got
 *     when it started it, and nothing else is ended.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/environment-variables.md';
const TIMEOUT_MS = 30_000;

const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

/** A code span that is the name of a variable and nothing else. */
const VARIABLE = /^(?:[A-Z][A-Z0-9_]*|npm_config_\w+)$/;

/** The spans shaped like a variable that are not one, each with what it is. */
const NOT_VARIABLES: Record<string, string> = {
  AUTOMATED_RUN_VARIABLES: 'The constant of src/telemetry-gate.ts that lists the CI and test-runner variables.',
  DEMO_API_NAME: 'A name the sample .secretless file of "Names you choose" lists; the user chooses it.',
  OTHER_NAME: 'The second name of that sample file.',
};

const codeSpans = (text: string): string[] => [...text.matchAll(/`([^`\n]+)`/g)].map(m => m[1]);

/** The lines of the text, with those of every fence emptied. */
function proseLines(text: string): string[] {
  const { lines, blocks } = fencedBlocks(text);
  for (const block of blocks) lines.fill('', block.start, block.start + block.body.length + 2);
  return lines;
}

/** Every span of the text's prose that is shaped like a variable, each once. */
function variableSpans(text: string): string[] {
  return [...new Set(codeSpans(proseLines(text).join('\n')).filter(span => VARIABLE.test(span)))];
}

/** The line of the page's prose that holds `text`; the case that asks fails when none does. */
function lineWith(text: string): string {
  const line = proseLines(page).find(l => l.includes(text));
  if (line === undefined) throw new Error(`${PAGE} no longer says "${text}": change the page and this case together`);
  return line;
}

/** A command the page shows: the variables in front of it, its arguments, the exit its sentence states and the sample under it. */
interface Shown { env: Record<string, string>; argv: string[]; exit: number | undefined; sample: string[] }

/**
 * Read a command the page writes in a code span, such as
 * `SECRETLESS_PROFILE=team npx secretless-ai secret list`. The exit is the
 * first `exited N` after the span on its line, and the sample is the fence
 * that opens within two lines under it.
 */
function shown(span: string): Shown {
  const lines = proseLines(page);
  const { blocks } = fencedBlocks(page);
  const under = (line: number): Block | undefined => blocks.find(b => b.start > line && b.start <= line + 2);
  const places = lines.flatMap((l, i) => (l.includes(`\`${span}\``) ? [i] : []));
  if (places.length === 0) throw new Error(`${PAGE} no longer shows \`${span}\`: change the page and this case together`);
  // The page may name the command twice: the place with a sample under it is the one that shows it.
  const at = places.find(i => under(i) !== undefined) ?? places[0];
  const parts = span.match(/^((?:[A-Za-z_]\w*=(?:"[^"]*"|\S*)\s+)*)npx secretless-ai(?:\s+(.*))?$/);
  if (!parts) throw new Error(`\`${span}\` is not the tool behind its variables`);
  const env: Record<string, string> = {};
  for (const m of parts[1].matchAll(/([A-Za-z_]\w*)=(?:"([^"]*)"|(\S*))/g)) env[m[1]] = m[2] ?? m[3];
  const after = lines[at].slice(lines[at].indexOf(`\`${span}\``) + span.length);
  const exit = after.match(/\bexit(?:ed|s) (\d+)/);
  const block = under(at);
  return {
    env,
    argv: (parts[2] ?? '').split(/\s+/).filter(word => word !== ''),
    exit: exit ? Number(exit[1]) : undefined,
    sample: (block?.body ?? []).map(l => l.replace(/\s+$/, '')).filter(l => l !== ''),
  };
}

/** The sample of the fence that opens within two lines under the line holding `text`. */
function sampleUnder(text: string): string[] {
  const lines = proseLines(page);
  const at = lines.findIndex(l => l.includes(text));
  if (at === -1) throw new Error(`${PAGE} no longer says "${text}": change the page and this case together`);
  const block = fencedBlocks(page).blocks.find(b => b.start > at && b.start <= at + 2);
  if (!block) throw new Error(`${PAGE} has no sample under "${text}"`);
  return block.body.map(l => l.replace(/\s+$/, '')).filter(l => l !== '');
}

/** The CI and test-runner variables, from the two bullets of the page. */
const AUTOMATED = [...codeSpans(lineWith('- **CI services:**')), ...codeSpans(lineWith('- **Test runners:**'))].filter(s => VARIABLE.test(s));

/** The variables the agents set, from the sentence that lists them. */
const AGENT_VARIABLES = codeSpans(lineWith('which the agents set').split('They look for')[1]?.split('which the agents set')[0] ?? '');

/** The API key names, from the paragraph that lists them. */
const KEY_NAMES = codeSpans(lineWith('`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`')).filter(s => VARIABLE.test(s));

/** The git variables `diff` ignores, from the sentence that lists them. */
const GIT_VARIABLES = codeSpans(lineWith('`diff` ignores eight git variables')).filter(s => /^GIT_/.test(s));

// ---------------------------------------------------------------------------
// Running the CLI
// ---------------------------------------------------------------------------

/** The folders of one case, all under one temporary root. */
interface Scene { root: string; home: string; project: string; scratch: string; env: NodeJS.ProcessEnv }

const roots: string[] = [];
let runs = 0;

/**
 * A new, empty project under a new, empty HOME. USER is fixed, so a store written in a scene opens in it.
 * A case that gives its own `home` has it removed with the rest.
 */
function scene(home?: string): Scene {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-env-effects-')));
  roots.push(root, ...(home === undefined ? [] : [home]));
  const dirs = { home: home ?? path.join(root, 'home'), project: path.join(root, 'project'), scratch: path.join(root, 'scratch') };
  for (const dir of Object.values(dirs)) fs.mkdirSync(dir, { recursive: true });
  return { root, ...dirs, env: { ...walkEnv(dirs), USER: 'tester' } };
}

afterAll(() => {
  for (const root of roots) fs.rmSync(root, { recursive: true, force: true });
});

/** How a run ended: `output` is what a user reads, with HOME written as the page's `/Users/you`; `raw` keeps the colour codes. */
interface Ended { status: number | null; output: string; raw: string; lines: string[] }

/**
 * Run the built CLI in the scene. `set` is laid over the scene's environment,
 * and a name given as `undefined` is taken out of it. `stdin` is what a pipe
 * would give the command; without it standard input is /dev/null.
 */
async function cli(
  at: Scene, argv: string[], set: Record<string, string | undefined> = {}, opts: { stdin?: string; timeoutMs?: number } = {},
): Promise<Ended> {
  const env: NodeJS.ProcessEnv = { ...at.env, ...set };
  for (const [name, value] of Object.entries(set)) if (value === undefined) delete env[name];
  const n = ++runs;
  let stdinFile: string | undefined;
  if (opts.stdin !== undefined) {
    stdinFile = path.join(at.scratch, `stdin-${n}`);
    fs.writeFileSync(stdinFile, opts.stdin);
  }
  const { status, output } = await start(
    builtCli(), argv, at.project, env, path.join(at.scratch, `output-${n}`), opts.timeoutMs ?? TIMEOUT_MS, undefined, stdinFile,
  );
  const text = normalize(output, at.home);
  return { status, output: text, raw: output, lines: text.split('\n') };
}

/** A value for a variable that holds a credential: joined here, the key of nothing, and no file holds it whole. */
const made = (...parts: string[]): string => parts.join('-');

/** A value an Anthropic key pattern matches, for the one case that needs a finding. Joined at run time, the key of no account. */
const plantedValue = (): string => [['sk', 'ant', 'api03'].join('-'), 'aB3dE5gH7jK9mN1pQ'.repeat(5), 'AA'].join('-');

/** Set the scene's store to the `local` file under its HOME. */
async function localStore(at: Scene): Promise<void> {
  expect((await cli(at, ['backend', 'set', 'local'])).status).toBe(0);
}

/** Store one secret, as `echo value | secretless-ai secret set DEMO_WORD` does. */
async function storeOne(at: Scene): Promise<void> {
  await localStore(at);
  expect((await cli(at, ['secret', 'set', 'DEMO_WORD'], {}, { stdin: `${made('a', 'plain', 'word')}\n` })).status).toBe(0);
}

/**
 * A scene whose store is 1Password, with a stand-in `op` on PATH that prints a
 * version and otherwise sleeps `seconds` and answers nothing. The setting is
 * written to the config file: `backend set 1password` would ask a real `op`.
 */
function onePassword(seconds: number): Scene {
  const at = scene();
  fs.mkdirSync(path.join(at.home, '.secretless-ai'));
  fs.writeFileSync(path.join(at.home, '.secretless-ai', 'config.json'), `${JSON.stringify({ backend: '1password' })}\n`);
  const op = path.join(at.scratch, 'bin', 'op');
  fs.writeFileSync(op, `#!/bin/sh\ncase "$1" in --version) echo 2.30.0;; *) exec /bin/sleep ${seconds};; esac\n`);
  fs.chmodSync(op, 0o755);
  return at;
}

const containing = (lines: string[]): unknown => expect.arrayContaining(lines);

// ---------------------------------------------------------------------------
// The two lists
// ---------------------------------------------------------------------------

/** One or more variables and the run that holds what the page says they do. */
interface Case { variables: string[]; holds: string; run: () => Promise<void> }

/**
 * Laid over a scene's environment for the runs of `telemetry status` that have
 * telemetry on. That command sends no usage event, and should it ever send
 * one, the address is a closed port of this machine: nothing leaves it.
 */
const TELEMETRY_ON: Record<string, string | undefined> = { OPENA2A_TELEMETRY: undefined, OPENA2A_TELEMETRY_URL: 'http://127.0.0.1:9' };

const TELEMETRY_STATUS = 'OPENA2A_TELEMETRY=off XDG_CONFIG_HOME=/tmp/xdg-demo npx secretless-ai telemetry status';

const CASES: Case[] = [
  {
    variables: ['SECRETLESS_PROFILE'],
    holds: 'an undefined profile it names ends `secret list` with the exit and the error the page shows',
    run: async () => {
      const say = shown('SECRETLESS_PROFILE=team npx secretless-ai secret list');
      const at = scene();
      await localStore(at);
      const set = await cli(at, say.argv, say.env);
      expect(say.exit).toBe(1);
      expect([set.status, set.lines]).toEqual([say.exit, containing(say.sample)]);
      const unset = await cli(at, say.argv);
      expect(unset.status).toBe(0);
      expect(unset.output).not.toContain('SECRETLESS_PROFILE');
    },
  },
  {
    variables: ['SECRETLESS_OP_TIMEOUT_MS'],
    holds: 'a call to an `op` that does not answer is given up after the time it names',
    run: async () => {
      const say = shown('SECRETLESS_OP_TIMEOUT_MS=1000 npx secretless-ai secret list');
      const at = onePassword(2);
      const set = await cli(at, say.argv, say.env);
      expect([set.status, set.lines]).toEqual([say.exit, containing(say.sample)]);
      // Unset, the limit is 30 s: the stand-in ends after 2 s, inside it, so no call is given up.
      const unset = await cli(at, say.argv);
      expect(unset.status).not.toBeNull();
      expect(unset.output).not.toContain('did not respond within');
    },
  },
  {
    variables: ['OP_ACCOUNT', 'OP_SERVICE_ACCOUNT_TOKEN'],
    holds: '`status` names the account, a service account when the token is set, and the signed-in account with neither',
    run: async () => {
      const say = shown('OP_ACCOUNT=team-demo npx secretless-ai status');
      const neither = lineWith('| `OP_ACCOUNT` |').match(/`status` says `([^`]+)`/)?.[1];
      lineWith('`status` and `verify` report the 1Password identity as a service account');
      lineWith('| Empty is unset | `OP_ACCOUNT` is looked at next |');
      const at = onePassword(3);
      const account = await cli(at, say.argv, say.env);
      expect(account.lines).toEqual(containing(say.sample));
      const unset = await cli(at, say.argv);
      expect(neither).toBeTruthy();
      expect(unset.output).toContain(`Identity  ${neither}`);
      expect(unset.output).not.toContain('team-demo');
      const token = made('made', 'for', 'this', 'test');
      const service = await cli(at, say.argv, { ...say.env, OP_SERVICE_ACCOUNT_TOKEN: token });
      expect(service.output).toMatch(/Identity {2}.*service account \(env: OP_SERVICE_ACCOUNT_TOKEN\)/);
      expect(service.output).not.toContain(token);
      // An empty token is unset, and the account is looked at next.
      expect((await cli(at, say.argv, { ...say.env, OP_SERVICE_ACCOUNT_TOKEN: '' })).lines).toEqual(containing(say.sample));
    },
  },
  {
    variables: ['SECRETLESS_EXPORT_PASSPHRASE'],
    holds: 'with it `export` writes the bundle; without it and without a terminal nothing is written',
    run: async () => {
      const say = shown('npx secretless-ai export --out team.secretless-bundle');
      const at = scene();
      await storeOne(at);
      const bundle = path.join(at.project, 'team.secretless-bundle');
      const unset = await cli(at, say.argv);
      expect(say.exit).toBe(1);
      expect([unset.status, unset.lines]).toEqual([say.exit, containing(say.sample)]);
      expect(fs.existsSync(bundle)).toBe(false);
      // An empty value is unset.
      expect((await cli(at, say.argv, { SECRETLESS_EXPORT_PASSPHRASE: '' })).status).toBe(say.exit);
      expect(fs.existsSync(bundle)).toBe(false);
      const phrase = made('a', 'phrase', 'for', 'this', 'test');
      const set = await cli(at, say.argv, { SECRETLESS_EXPORT_PASSPHRASE: phrase });
      expect(set.status).toBe(0);
      expect(fs.existsSync(bundle)).toBe(true);
      expect(set.output).not.toContain(phrase);
    },
  },
  {
    variables: ['OPENA2A_TELEMETRY', 'XDG_CONFIG_HOME'],
    holds: '`telemetry status` says off and why, and names the setting file in the folder given',
    run: async () => {
      const say = shown(TELEMETRY_STATUS);
      const at = scene();
      const folder = path.join(at.root, 'xdg-demo');
      const asPage = (run: Ended): string[] => run.output.split(folder).join(say.env.XDG_CONFIG_HOME).split('\n').filter(l => l !== '');
      const set = await cli(at, say.argv, { ...say.env, XDG_CONFIG_HOME: folder });
      expect([set.status, asPage(set)]).toEqual([0, say.sample]);
      // Without the switch telemetry is on, and with a value that is not one of the four it stays on.
      for (const value of [undefined, '', 'maybe']) {
        const on = await cli(at, say.argv, { ...TELEMETRY_ON, OPENA2A_TELEMETRY: value, XDG_CONFIG_HOME: folder });
        expect(on.output).toMatch(/^ {2}state: +on$/m);
        expect(on.output).not.toContain('Off for this run');
      }
      for (const value of ['0', 'FALSE', 'no']) {
        expect((await cli(at, say.argv, { OPENA2A_TELEMETRY: value, XDG_CONFIG_HOME: folder })).output).toMatch(/^ {2}state: +off$/m);
      }
      // Without the folder, and with an empty one, the file is under ~/.config.
      for (const value of [undefined, '']) {
        const home = await cli(at, say.argv, { ...say.env, XDG_CONFIG_HOME: value });
        expect(home.output).toMatch(/^ {2}config: +\/Users\/you\/\.config\/opena2a\/telemetry\.json$/m);
      }
    },
  },
  {
    variables: ['DO_NOT_TRACK'],
    holds: '`telemetry status` says off for any value but an empty one, `0` and `false`',
    run: async () => {
      const say = shown(TELEMETRY_STATUS);
      lineWith('| `DO_NOT_TRACK` | Turns telemetry off for the run | Anything except an empty value, `0` and `false`');
      const at = scene();
      for (const value of ['1', 'yes']) {
        const set = await cli(at, say.argv, { ...TELEMETRY_ON, DO_NOT_TRACK: value });
        expect(set.output).toMatch(/^ {2}state: +off$/m);
        expect(set.output).toContain('Off for this run: DO_NOT_TRACK is set to turn it off.');
      }
      for (const value of [undefined, '', '0', 'False']) {
        const unset = await cli(at, say.argv, { ...TELEMETRY_ON, DO_NOT_TRACK: value });
        expect(unset.output).toMatch(/^ {2}state: +on$/m);
      }
    },
  },
  {
    variables: AUTOMATED,
    holds: 'each CI and test-runner variable turns telemetry off for the run, and `telemetry status` names it',
    run: async () => {
      const say = shown('CI=true npx secretless-ai telemetry status');
      expect(say.sample).toHaveLength(1);
      const at = scene();
      const unset = await cli(at, say.argv, TELEMETRY_ON);
      expect(unset.output).toMatch(/^ {2}state: +on$/m);
      for (const name of AUTOMATED) {
        const set = await cli(at, say.argv, { ...TELEMETRY_ON, [name]: 'true' });
        expect([name, set.status, set.lines[set.lines.length - 1]]).toEqual([name, 0, say.sample[0].replace('CI is set', `${name} is set`)]);
        expect(set.output).toMatch(/^ {2}state: +off$/m);
        // An empty value, `false` and `0` count as unset.
        for (const value of ['', '0', 'False']) {
          const zero = await cli(at, say.argv, { ...TELEMETRY_ON, [name]: value });
          expect([name, value, zero.output]).toEqual([name, value, expect.stringMatching(/^ {2}state: +on$/m)]);
        }
      }
    },
  },
  {
    variables: ['SECRETLESS_CLI_PREFIX'],
    holds: 'the Verify and Fix lines of `secret push` name the prefix in place of `npx secretless-ai`',
    run: async () => {
      const say = shown('SECRETLESS_CLI_PREFIX="opena2a secrets" npx secretless-ai secret push NOPE --to vault');
      lineWith('Without the variable, the same two lines named `npx secretless-ai`.');
      const at = scene();
      await localStore(at);
      const set = await cli(at, say.argv, say.env);
      expect(set.lines.slice(-say.sample.length)).toEqual(say.sample);
      const unset = await cli(at, say.argv);
      expect(unset.lines.slice(-say.sample.length)).toEqual(say.sample.map(l => l.replace(say.env.SECRETLESS_CLI_PREFIX, 'npx secretless-ai')));
      expect(unset.status).toBe(set.status);
    },
  },
  {
    variables: ['SECRETLESS_BROKER_DECISION_EVENTS'],
    holds: 'a folder named as the events file stops `broker start` with exit 1, and nothing is written there',
    run: async () => {
      const say = shown('SECRETLESS_BROKER_DECISION_EVENTS=/tmp npx secretless-ai broker start');
      // `broker start` measures the path of broker.sock, under HOME, before it reads the events file.
      const at = scene(makeSocketFolder('slev-', HOME_SOCKET_BYTES));
      const folder = path.join(at.root, 'a-folder');
      fs.mkdirSync(folder);
      const set = await cli(at, say.argv, { SECRETLESS_BROKER_DECISION_EVENTS: folder });
      const asPage = set.output.split(folder).join(say.env.SECRETLESS_BROKER_DECISION_EVENTS).split('\n');
      expect(say.exit).toBe(1);
      expect([set.status, asPage]).toEqual([say.exit, containing(say.sample)]);
      expect(fs.readdirSync(folder)).toEqual([]);
      // Unset, and empty, no events file is opened: the broker starts, or stops for a reason
      // of its own. It runs in the foreground, so the run is ended at its timeout by its pid.
      for (const value of [undefined, '']) {
        const unset = await cli(at, say.argv, { SECRETLESS_BROKER_DECISION_EVENTS: value }, { timeoutMs: 2_000 });
        expect(unset.output).toContain('Starting credential broker daemon');
        expect(unset.output).not.toContain('Decision events file');
      }
    },
  },
  {
    variables: ['VAULT_ADDR', 'VAULT_TOKEN'],
    holds: '`backend set vault` is refused with neither, and `backend` shows the address with both',
    run: async () => {
      const refused = shown('npx secretless-ai backend set vault');
      const configured = sampleUnder('With both set, `npx secretless-ai backend` shows the address and not the token:');
      const address = configured[0].match(/\((\S+)\)/)?.[1] ?? '';
      const token = made('made', 'for', 'this', 'test');
      const at = scene();
      await localStore(at);
      const neither = await cli(at, refused.argv);
      expect(refused.exit).toBe(1);
      expect([neither.status, neither.lines]).toEqual([refused.exit, containing(refused.sample)]);
      const both = await cli(at, ['backend'], { VAULT_ADDR: address, VAULT_TOKEN: token });
      expect([both.status, both.lines]).toEqual([0, containing(configured)]);
      expect(both.output).not.toContain(token);
      // Each alone, and each empty, is not enough.
      for (const set of [{ VAULT_ADDR: address }, { VAULT_TOKEN: token }, { VAULT_ADDR: '', VAULT_TOKEN: token }, { VAULT_ADDR: address, VAULT_TOKEN: '' }, {}]) {
        const one = await cli(at, ['backend'], set);
        expect(one.lines).not.toEqual(containing(configured));
        expect(one.output).toMatch(/^ {2}Vault: +not configured/m);
      }
    },
  },
  {
    variables: ['GOOGLE_APPLICATION_CREDENTIALS'],
    holds: '`backend` says the GCP store is available when it names a file, and unavailable when it names none',
    run: async () => {
      const [available, unavailable] = sampleUnder('`npx secretless-ai backend` printed the first line with the variable naming a file, and the second with it naming none:');
      const at = scene();
      await localStore(at);
      const file = path.join(at.scratch, 'service-account.json');
      fs.writeFileSync(file, '{}\n');
      expect((await cli(at, ['backend'], { GOOGLE_APPLICATION_CREDENTIALS: file })).lines).toContain(available);
      for (const value of [undefined, '', path.join(at.scratch, 'no-such-file.json')]) {
        expect((await cli(at, ['backend'], { GOOGLE_APPLICATION_CREDENTIALS: value })).lines).toContain(unavailable);
      }
    },
  },
  {
    variables: AGENT_VARIABLES,
    holds: 'each variable an agent sets makes `env` refuse with exit 1 and name it',
    run: async () => {
      const say = shown('CLAUDECODE=1 npx secretless-ai env');
      const at = scene();
      await storeOne(at);
      const unset = await cli(at, say.argv);
      expect(unset.output).not.toContain('Refused');
      expect(say.exit).toBe(1);
      for (const name of AGENT_VARIABLES) {
        // Any value counts, `0` and `false` included.
        for (const value of ['1', '0', 'false']) {
          const set = await cli(at, say.argv, { [name]: value });
          expect([name, set.status, set.lines]).toEqual([name, say.exit, containing(say.sample.map(l => l.replace('(CLAUDECODE)', `(${name})`)))]);
        }
        // Empty is unset.
        const empty = await cli(at, say.argv, { [name]: '' });
        expect([name, empty.status, empty.output]).toEqual([name, unset.status, unset.output]);
      }
    },
  },
  {
    variables: ['CLAUDE_CONFIG_DIR'],
    holds: '`clean --dry-run` reads the transcripts of the folder it names',
    run: async () => {
      const sample = sampleUnder('With it naming a folder that holds one transcript, `npx secretless-ai clean --dry-run` printed:');
      const at = scene();
      const folder = path.join(at.root, 'claude-config');
      fs.mkdirSync(path.join(folder, 'projects', 'demo'), { recursive: true });
      fs.writeFileSync(
        path.join(folder, 'projects', 'demo', 'session.jsonl'),
        `${JSON.stringify({ type: 'user', message: { role: 'user', content: 'hello' } })}\n`,
      );
      // The time a scan took is the run's own.
      const timeless = (lines: string[]): string[] => lines.map(l => l.replace(/\d+\.\d+s/, '0.0s'));
      const set = await cli(at, ['clean', '--dry-run'], { CLAUDE_CONFIG_DIR: folder });
      expect([set.status, timeless(set.lines)]).toEqual([0, containing(sample)]);
      // Unset, and empty, the folder is ~/.claude, which holds no transcript here.
      for (const value of [undefined, '']) {
        const unset = await cli(at, ['clean', '--dry-run'], { CLAUDE_CONFIG_DIR: value });
        expect(unset.output).toContain('Scanned: 0 files');
      }
    },
  },
  {
    variables: ['HOME'],
    holds: 'the store and its config are written under it, and into the current folder when it is empty',
    run: async () => {
      const say = shown('HOME= npx secretless-ai backend set local');
      lineWith('`HOME= npx secretless-ai backend set local` wrote `.secretless-ai` into the current folder');
      const at = scene();
      const inProject = path.join(at.project, '.secretless-ai', 'config.json');
      const inHome = path.join(at.home, '.secretless-ai', 'config.json');
      expect((await cli(at, say.argv)).status).toBe(0);
      expect([fs.existsSync(inHome), fs.existsSync(inProject)]).toEqual([true, false]);
      expect((await cli(at, say.argv, say.env)).status).toBe(0);
      expect(fs.existsSync(inProject)).toBe(true);
    },
  },
  {
    variables: ['USER'],
    holds: 'a local store written under one user name does not open under another',
    run: async () => {
      const say = shown('USER=other npx secretless-ai secret list');
      const at = scene();
      await storeOne(at);
      const same = await cli(at, say.argv);
      expect([same.status, same.lines]).toEqual([0, containing(['    DEMO_WORD'])]);
      const other = await cli(at, say.argv, say.env);
      expect(say.exit).toBe(1);
      expect([other.status, other.lines]).toEqual([say.exit, containing(say.sample)]);
    },
  },
  {
    variables: ['SHELL'],
    holds: '`doctor` lists the bash profiles for a bash, the zsh profiles for a zsh, and for any other value those of the platform',
    run: async () => {
      const say = shown('SHELL=/bin/bash npx secretless-ai doctor');
      const zsh = codeSpans(lineWith('and with `SHELL=/bin/zsh` it listed').split('it listed')[1] ?? '');
      expect(zsh).toHaveLength(3);
      const at = scene();
      /** The profiles `doctor` lists, as the page writes them: `~/.bashrc`. */
      const profiles = (run: Ended): string[] => {
        const from = run.lines.indexOf('  Shell profiles:');
        const names: string[] = [];
        for (const line of run.lines.slice(from + 1)) {
          const name = line.match(/^ {4}- (\S+)/);
          if (!name) break;
          names.push(name[1]);
        }
        return names;
      };
      const bash = await cli(at, say.argv, say.env);
      expect(bash.lines).toEqual(containing(say.sample));
      expect(profiles(await cli(at, say.argv, { SHELL: '/bin/zsh' }))).toEqual(zsh);
      // Unset, empty, or another shell: zsh files on macOS and bash files elsewhere.
      const platform = process.platform === 'darwin' ? zsh : profiles(bash);
      for (const value of [undefined, '', '/usr/bin/fish']) {
        expect(profiles(await cli(at, say.argv, { SHELL: value }))).toEqual(platform);
      }
    },
  },
  {
    variables: ['PATH'],
    holds: '`backend` finds `op` in a folder it lists, and does not find it without',
    run: async () => {
      lineWith('| `PATH` | Where `op`, `git`, `node`, `az`, `secret-tool` and the clipboard programs are found.');
      lineWith('| A list of folders | They are not found |');
      const at = onePassword(0);
      const found = await cli(at, ['backend']);
      expect(found.output).toMatch(/^ {2}1Password: +likely available/m);
      const other = path.join(at.root, 'empty');
      fs.mkdirSync(other);
      for (const value of [undefined, other]) {
        const missing = await cli(at, ['backend'], { PATH: value });
        expect(missing.output).toMatch(/^ {2}1Password: +unavailable \(1Password CLI \(op\) not found/m);
      }
    },
  },
  {
    variables: GIT_VARIABLES,
    holds: '`diff` reads the repository it is run in, whichever of the git variables is set',
    run: async () => {
      // git is the one program beside node this case puts on PATH: `diff` starts it by name.
      const gitPath = (process.env.PATH ?? '').split(path.delimiter).map(dir => path.join(dir, 'git')).find(file => fs.existsSync(file));
      if (!gitPath) throw new Error('git is not on PATH, and this case makes a repository');
      const at = scene();
      fs.symlinkSync(gitPath, path.join(at.scratch, 'bin', 'git'));
      const git = (...args: string[]): void => { execFileSync(gitPath, args, { cwd: at.project, env: at.env, stdio: 'ignore' }); };
      fs.writeFileSync(path.join(at.project, 'app.txt'), 'one\n');
      git('init', '-q');
      git('add', 'app.txt');
      git('-c', 'user.name=tester', '-c', 'user.email=tester@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'first');
      const unset = await cli(at, ['diff']);
      expect(unset.status).toBe(0);
      expect(unset.output).toContain('Secretless Diff vs HEAD');
      // git itself follows each of these away from the repository; `diff` must not.
      const elsewhere = path.join(at.root, 'elsewhere');
      for (const name of GIT_VARIABLES) {
        const set = await cli(at, ['diff'], { [name]: elsewhere });
        expect([name, set.status, set.output]).toEqual([name, unset.status, unset.output]);
      }
    },
  },
  {
    variables: ['FORCE_COLOR'],
    holds: '`--version` is coloured in a pipe when it turns colour on, and not when it is unset or turns it off',
    run: async () => {
      lineWith('| `FORCE_COLOR` | Colour in `telemetry` and `--version` only | `0` or `false` turns it off. `1` to `3`, `true` or an empty value turns it on, in a pipe too |');
      const at = scene();
      const coloured = async (set: Record<string, string | undefined>, argv = ['--version']): Promise<boolean> => (await cli(at, argv, set)).raw.includes('\x1b[');
      for (const value of ['1', '3', 'true', '']) expect([value, await coloured({ FORCE_COLOR: value })]).toEqual([value, true]);
      for (const value of [undefined, '0', 'false']) expect([value, await coloured({ FORCE_COLOR: value })]).toEqual([value, false]);
      expect(await coloured({ FORCE_COLOR: '1' }, ['telemetry', 'status'])).toBe(true);
      expect(await coloured({}, ['telemetry', 'status'])).toBe(false);
      // Only those two: another command stays plain.
      expect(await coloured({ FORCE_COLOR: '1' }, ['backend'])).toBe(false);
    },
  },
  {
    variables: ['SECRETLESS_DEBUG'],
    holds: '`git-credential get` says why it did not answer a request, and says nothing without it',
    run: async () => {
      lineWith('`git-credential get` also says why it did not answer a request');
      lineWith('| Any value, `0` included. Empty is unset | The message alone |');
      const at = scene();
      await localStore(at);
      const argv = ['git-credential', 'get', '--host', 'example.com', '--name', 'DEMO_NAME'];
      const stdin = 'protocol=https\nhost=other.example\n\n';
      for (const value of ['1', '0']) {
        const set = await cli(at, argv, { SECRETLESS_DEBUG: value }, { stdin });
        expect([set.status, set.output]).toEqual([0, expect.stringContaining('git-credential: not answered: the request is for other.example')]);
      }
      for (const value of [undefined, '']) {
        const unset = await cli(at, argv, { SECRETLESS_DEBUG: value }, { stdin });
        expect([unset.status, unset.output]).toEqual([0, '']);
      }
    },
  },
  {
    variables: ['SECRETLESS_NANOMIND_EXPLAIN'],
    holds: '`scan --explain` says the generated note is not shown, and says nothing of it for any value but `1`',
    run: async () => {
      const say = shown('SECRETLESS_NANOMIND_EXPLAIN=1 npx secretless-ai scan --explain');
      // The page's sample is of a machine with the engine installed. Its first words hold wherever it is not.
      const head = say.sample[0].split(' is not shown:')[0];
      expect(head).toContain('SECRETLESS_NANOMIND_EXPLAIN=1');
      const at = scene();
      fs.writeFileSync(path.join(at.project, 'config.js'), `const k = "${plantedValue()}";\n`);
      const set = await cli(at, say.argv, say.env);
      expect(set.output).toContain(`${head} is not shown:`);
      expect(set.output).toContain('Found 1 credential(s)');
      for (const value of [undefined, '', 'true']) {
        const unset = await cli(at, say.argv, { SECRETLESS_NANOMIND_EXPLAIN: value });
        expect(unset.output).not.toContain('Generated context');
        expect([unset.status, unset.output]).toEqual([set.status, expect.stringContaining('Found 1 credential(s)')]);
      }
    },
  },
  {
    // For AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and GOOGLE_APPLICATION_CREDENTIALS this holds the
    // name check alone. What the two AWS names do for `scope` needs an AWS account, as the page says.
    variables: KEY_NAMES,
    holds: '`verify --all` marks each API key name `+` when it is set and `-` when it is not, and never prints a value',
    run: async () => {
      lineWith('`npx secretless-ai verify --all` prints the list with `+` for a name that is set and `-` for one that is not.');
      const warning = lineWith('With none set, `verify` exits 1 and prints').match(/prints `([^`]+)`/)?.[1] ?? '';
      expect(warning).not.toBe('');
      const at = scene();
      await localStore(at);
      const marks = (run: Ended): Record<string, string> => Object.fromEntries(
        run.lines.flatMap(l => { const m = l.match(/^ {2}│ ([+-]) (\S+)$/); return m ? [[m[2], m[1]]] : []; }),
      );
      const none = await cli(at, ['verify', '--all']);
      expect(none.status).toBe(1);
      expect(none.output).toContain(warning);
      expect(marks(none)).toEqual(Object.fromEntries(KEY_NAMES.map(name => [name, '-'])));
      const value = made('set', 'for', 'this', 'test');
      const all = await cli(at, ['verify', '--all'], Object.fromEntries(KEY_NAMES.map(name => [name, value])));
      expect(marks(all)).toEqual(Object.fromEntries(KEY_NAMES.map(name => [name, '+'])));
      expect(all.output).not.toContain(warning);
      expect(all.output).not.toContain(value);
      // Empty is unset.
      expect(marks(await cli(at, ['verify', '--all'], Object.fromEntries(KEY_NAMES.map(name => [name, '']))))).toEqual(marks(none));
    },
  },
  {
    // The names are the user's, so the page documents no variable here: NOT_VARIABLES holds the sample's two.
    variables: [],
    holds: 'Names you choose: `setup --check` counts a name of .secretless that is set in the environment, and does not without it',
    run: async () => {
      const say = shown('DEMO_API_NAME=<value> npx secretless-ai setup --check');
      const names = codeSpans(lineWith('With a `.secretless` file that lists').split('`.secretless` file that lists')[1]?.split(',')[0] ?? '');
      expect(names).toEqual(['DEMO_API_NAME', 'OTHER_NAME']);
      const at = scene();
      await localStore(at);
      fs.writeFileSync(path.join(at.project, '.secretless'), `${names.join('\n')}\n`);
      const value = made('set', 'for', 'this', 'test');
      const set = await cli(at, say.argv, { DEMO_API_NAME: value });
      expect(say.exit).toBe(1);
      expect([set.status, set.lines]).toEqual([say.exit, containing(say.sample)]);
      expect(set.output).not.toContain(value);
      // Unset, and empty, the name is missing with the other.
      for (const empty of [undefined, '']) {
        const unset = await cli(at, say.argv, { DEMO_API_NAME: empty });
        expect(unset.status).toBe(1);
        expect(unset.output).toMatch(/^ {2}Missing: +2 required$/m);
        expect(unset.output).not.toContain('From environment');
      }
    },
  },
  {
    variables: [],
    holds: 'Names you choose: `vault register --env` is refused for a name that is unset or empty, once the vault exists',
    run: async () => {
      const say = shown('npx secretless-ai vault register demo --env NOT_SET_NAME');
      const before = lineWith('In a home folder where `vault init` was not run, the same command exited 1 and printed').match(/printed `([^`]+)`/)?.[1] ?? '';
      lineWith('`npx secretless-ai vault register demo --env NOT_SET_NAME`, run after `npx secretless-ai vault init`, exited 1:');
      const at = scene();
      await localStore(at);
      const early = await cli(at, say.argv);
      expect(before).not.toBe('');
      expect([early.status, early.output]).toEqual([1, expect.stringContaining(before)]);
      expect(early.lines).not.toEqual(containing(say.sample));
      expect((await cli(at, ['vault', 'init'])).status).toBe(0);
      expect(say.exit).toBe(1);
      const unset = await cli(at, say.argv);
      expect([unset.status, unset.lines]).toEqual([say.exit, containing(say.sample)]);
      // An empty one is an error too, with words of its own.
      const empty = await cli(at, say.argv, { NOT_SET_NAME: '' });
      expect([empty.status, empty.output]).toEqual([1, expect.stringContaining('Error:')]);
      const value = made('set', 'for', 'this', 'test');
      const set = await cli(at, say.argv, { NOT_SET_NAME: value });
      expect(set.lines).not.toEqual(containing(say.sample));
      expect(set.output).not.toContain(value);
    },
  },
];

/** The variables no run here can show, each group with one line on why. */
const NOT_EXERCISED: { variables: string[]; reason: string }[] = [
  {
    variables: ['SECRETLESS_OS_KEYCHAIN'],
    reason: 'The run without it starts the macOS Keychain or Linux Secret Service program on the store of this machine, which this test must never read; every run here sets it to off.',
  },
  {
    variables: ['SSH_CONNECTION', 'SSH_TTY', 'SSH_CLIENT'],
    reason: 'They change a message only after macOS has refused the login keychain, and this test never asks a keychain.',
  },
  {
    variables: ['OPENA2A_TELEMETRY_DEBUG', 'OPENA2A_TELEMETRY_URL'],
    reason: 'Their effect shows only when a usage event is sent, which opens a connection.',
  },
  {
    variables: ['npm_config_cache'],
    reason: 'It goes into the hash behind a new install_id, and the id a run prints does not show what was hashed.',
  },
  {
    variables: ['SECRETLESS_AIM_TOKEN'],
    reason: 'It is sent only to the AIM server `--aim-url` names: showing it needs that server and a connection.',
  },
  { variables: ['AIM_API_KEY'], reason: 'No command reads it, the page says: only a program that uses the library does.' },
  {
    variables: ['VAULT_NAMESPACE'],
    reason: 'It only keeps cached values apart, and a value is cached after a Vault server has answered: needs a server and a connection.',
  },
  {
    variables: ['AWS_SESSION_TOKEN'],
    reason: 'Read by `scope discover`, `scope check` and the broker for a stored AWS key, which ask AWS: needs an account and a connection.',
  },
  {
    variables: [
      'AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET', 'AZURE_FEDERATED_TOKEN_FILE', 'AZURE_AUTHORITY_HOST',
      'IDENTITY_ENDPOINT', 'IDENTITY_HEADER',
    ],
    reason: 'Read only by `secret push --to azure-kv`, which signs in to Azure: needs an account and a connection.',
  },
  {
    variables: ['CLAUDE_PROJECT_DIR'],
    reason: 'The tool does not read it: it stands in the hook commands `init` writes, and the shell that runs a hook fills it in.',
  },
  {
    variables: ['USERPROFILE'],
    reason: 'Read only where HOME is unset, and there Node answers with the real home folder of this machine for the files outside the store, which this test must not read.',
  },
  { variables: ['PATHEXT'], reason: 'Read on Windows only.' },
  {
    variables: ['TMPDIR', 'TMP', 'TEMP'],
    reason: 'The page states no output for them: they name where Node puts temporary files during `broker try` and a write to 1Password, which needs an account.',
  },
  {
    variables: ['WAYLAND_DISPLAY'],
    reason: 'Read on Linux only, to order the clipboard programs, and no run here is given a clipboard program, so that nothing copied on this machine is read.',
  },
  {
    variables: ['NO_COLOR'],
    reason: 'It turns off the colour a terminal turned on, and no run here has a terminal: the output is plain with it and without it.',
  },
  {
    variables: ['TERM', 'COLORTERM', 'TERM_PROGRAM', 'TERM_PROGRAM_VERSION', 'AGENT_NAME', 'CI_NAME', 'GITEA_ACTIONS'],
    reason: 'Read by the chalk package in a terminal only, to choose how many colours to use, and no run here has a terminal.',
  },
];

// ---------------------------------------------------------------------------
// Holding the lists to the page
// ---------------------------------------------------------------------------

/** One line for each variable of the text no list holds, and each name of a list the text does not hold, or both lists hold. */
function unheld(
  text: string, cases: readonly Pick<Case, 'variables'>[], notExercised: readonly { variables: string[]; reason: string }[],
  notVariables: Record<string, string>,
): string[] {
  const problems: string[] = [];
  const spans = variableSpans(text);
  const exercised = new Set(cases.flatMap(c => c.variables));
  const listed = new Set(notExercised.flatMap(e => e.variables));
  for (const name of spans) {
    if (name in notVariables) continue;
    if (!exercised.has(name) && !listed.has(name)) {
      problems.push(`${PAGE} documents \`${name}\`, and no case exercises it: add a case to CASES, or add it to NOT_EXERCISED with the reason no run can show it`);
    }
  }
  for (const name of exercised) {
    if (listed.has(name)) problems.push(`\`${name}\` is exercised by a case and is in NOT_EXERCISED: take it out of the list`);
  }
  for (const name of [...exercised, ...listed, ...Object.keys(notVariables)]) {
    if (!spans.includes(name)) problems.push(`\`${name}\` is in a list of this test and ${PAGE} does not name it`);
  }
  for (const { variables, reason } of notExercised) {
    if (reason.trim() === '' || reason.includes('\n')) problems.push(`NOT_EXERCISED holds ${variables.join(', ')} without a reason of one line`);
  }
  return problems;
}

describe('a variable no list holds is reported', () => {
  const text = 'Set `ONE` or `TWO`, as `ONE=1 npx secretless-ai status` shows. `SAMPLE` is not one.\n\n```\n  Fix: set `FOUR`\n```\n';
  const cases = [{ variables: ['ONE'] }];
  const listed = [{ variables: ['TWO'], reason: 'Needs an account.' }];
  const not = { SAMPLE: 'A sample name.' };

  it('reports nothing while each variable is exercised or listed', () => {
    expect(unheld(text, cases, listed, not)).toEqual([]);
  });

  it('reports a variable added to the page, and one a list no longer covers', () => {
    expect(unheld(`${text}\nAlso \`THREE\`.\n`, cases, listed, not)).toEqual([expect.stringContaining('documents `THREE`')]);
    expect(unheld(text, cases, [], not)).toEqual([expect.stringContaining('documents `TWO`')]);
    expect(unheld(text, [], listed, not)).toEqual([expect.stringContaining('documents `ONE`')]);
    expect(unheld(text, cases, listed, {})).toEqual([expect.stringContaining('documents `SAMPLE`')]);
  });

  it('reports a name the page no longer holds, a name in both lists, and a missing reason', () => {
    expect(unheld(text.replace('`TWO`', 'another'), cases, listed, not)).toEqual([expect.stringContaining('`TWO` is in a list')]);
    expect(unheld(text, [{ variables: ['ONE', 'TWO'] }], listed, not)).toEqual([expect.stringContaining('`TWO` is exercised by a case and is in NOT_EXERCISED')]);
    expect(unheld(text, cases, [{ variables: ['TWO'], reason: ' ' }], not)).toEqual([expect.stringContaining('without a reason')]);
  });
});

describe(`${PAGE}: what the page says a variable does is what the built CLI does`, () => {
  it('every variable of the page is exercised by a case or is in NOT_EXERCISED with a reason', () => {
    expect(unheld(page, CASES, NOT_EXERCISED, NOT_VARIABLES)).toEqual([]);
  });

  it('the lists of names the cases take from the page are read', () => {
    expect(AUTOMATED.length).toBeGreaterThanOrEqual(18);
    expect(AGENT_VARIABLES).toHaveLength(4);
    expect(KEY_NAMES.length).toBeGreaterThanOrEqual(46);
    expect(GIT_VARIABLES).toHaveLength(8);
  });

  for (const { variables, holds, run } of CASES) {
    const names = variables.length > 3 ? `${variables.slice(0, 2).join(', ')} and ${variables.length - 2} more` : variables.join(', ');
    it(names === '' ? holds : `${names}: ${holds}`, run, 120_000);
  }
});
