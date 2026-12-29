import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { DEFAULT_CHECK_PATH } from './broker/check';
import { DEFAULT_HTTP_PORT } from './broker/daemon';
import { SOURCE_SKIP_REASONS } from './scan';

/**
 * A default docs/commands.md states for a flag is the one the code applies.
 *
 * docs-flags-coverage.test.ts holds that a page names each flag with its
 * command. It says nothing about whether the line is true, and the line of
 * `vault exec --env-name` gave the default as "the namespace, in upper case"
 * while a namespace with a dash (`aws-prod`, or the `api-key` that
 * `vault migrate` makes of `API_KEY`) is received as `AWS_PROD`: each dash
 * becomes an underscore. The help says only `default: NAMESPACE`.
 *
 * Each flag line of the page that states a default is in `HELD` below, with a
 * check that takes the default from the page and compares it with what the
 * code does: a constant the command reads, or a run of the function the
 * command calls. A flag line that states a default and is not in `HELD` fails
 * the first test, so a default cannot be added to the page unchecked.
 *
 * The vault checks run the functions `vault` calls, in a home folder made for
 * the test, as vault-core.test.ts does; they need @opena2a/aim-core, an
 * optional dependency, and are skipped without it. What the page says is
 * checked either way.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/commands.md';
const ITEMS = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8').split(/\r?\n/).filter(line => line.startsWith('- '));

/** A flag line states a default in one of these forms. */
const STATES_DEFAULT = /\(default\b|\bdefault is\b|\bby default\b|\bdefaults to\b/i;

/** The flag lines whose default a test below holds, as `<command> <flag>`. */
const HELD = [
  'broker start --port',
  'broker check --path',
  'vault init --name',
  'vault exec --env-name',
  'vault audit --limit',
];

/** The list items of the page that begin with `command`, an operand or none, and `flag`. */
function itemsFor(entry: string): string[] {
  const flag = entry.slice(entry.lastIndexOf(' ') + 1);
  const command = entry.slice(0, entry.lastIndexOf(' '));
  const named = new RegExp(`^- \`${command}(?: <[^>\`]+>)? ${flag}(?![\\w-])`);
  return ITEMS.filter(item => named.test(item));
}

/** The one list item of the page for a command and a flag. */
function itemFor(entry: string): string {
  const items = itemsFor(entry);
  expect(items, `${PAGE} has one list item that begins with \`${entry}\``).toHaveLength(1);
  return items[0];
}

/** What follows `(default` on a flag line, without the code-span marks. */
function statedDefault(entry: string): string {
  const stated = /\(default:? `?([^`)]+)`?\)/.exec(itemFor(entry));
  expect(stated, `the \`${entry}\` line of ${PAGE} states its default as (default ...)`).not.toBeNull();
  return (stated as RegExpExecArray)[1];
}

let aimCoreAvailable = false;
try {
  require.resolve('@opena2a/aim-core');
  aimCoreAvailable = true;
} catch {
  // Not installed: the vault runs below are skipped.
}
const describeWithAimCore = aimCoreAvailable ? describe : describe.skip;

describe('a default docs/commands.md states for a flag is held to the code', () => {
  it('every flag line that states a default is in HELD, and every entry of HELD is such a line', () => {
    const held = new Set(HELD.flatMap(itemsFor));
    expect(ITEMS.filter(item => STATES_DEFAULT.test(item) && !held.has(item))).toEqual([]);
    for (const entry of HELD) expect(itemFor(entry), entry).toMatch(STATES_DEFAULT);
  });

  it('`broker start --port` is given the port the broker listens on without the flag', () => {
    expect(statedDefault('broker start --port')).toBe(String(DEFAULT_HTTP_PORT));
  });

  it('`broker check --path` is given the path the check asks for without the flag', () => {
    expect(statedDefault('broker check --path')).toBe(DEFAULT_CHECK_PATH);
  });

  it('`vault exec --env-name` says each dash of the namespace becomes an underscore, with a namespace that has one', () => {
    const line = itemFor('vault exec --env-name');
    expect(line).toMatch(/upper case/);
    expect(line).toMatch(/each dash/);
    expect(line).toMatch(/underscore/);
    const [namespace, received] = envNameExample();
    expect(namespace).toContain('-');
    expect(received).not.toContain('-');
  });

  it('`vault init --name` says an identity that exists keeps its name', () => {
    const line = itemFor('vault init --name');
    expect(line).toMatch(/already exists/);
    expect(line).toMatch(/not applied/);
  });

  // Not a default, and found beside them: the line said a scan lists each
  // test file, while a test directory is listed once and not entered.
  it('`scan --include-tests` quotes both reasons a scan gives for what it leaves unread', () => {
    const line = itemFor('scan --include-tests');
    expect(line).toContain(`\`${SOURCE_SKIP_REASONS.testFile}\``);
    expect(line).toContain(`\`${SOURCE_SKIP_REASONS.testDir}\``);
  });
});

/** The namespace and the env var name the `--env-name` line gives as its example. */
function envNameExample(): [string, string] {
  const example = /`([a-z0-9-]+)` is received as `([A-Za-z0-9_-]+)`/.exec(itemFor('vault exec --env-name'));
  expect(example, 'the `vault exec --env-name` line gives an example: `<namespace>` is received as `<VAR>`').not.toBeNull();
  return [(example as RegExpExecArray)[1], (example as RegExpExecArray)[2]];
}

describeWithAimCore('the vault defaults docs/commands.md states are the ones a run applies', () => {
  let tmpHome: string;

  beforeEach(() => {
    tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-docs-defaults-'));
    vi.stubEnv('HOME', tmpHome);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    vi.resetModules();
    fs.rmSync(tmpHome, { recursive: true, force: true });
  });

  /** What a vault function prints, as one text. */
  async function printed(run: () => Promise<unknown>): Promise<string> {
    const out: string[] = [];
    const spy = vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { out.push(a.map(String).join(' ')); });
    try {
      await run();
    } finally {
      spy.mockRestore();
    }
    return out.join('\n');
  }

  it('`vault exec` without --env-name sets the name the page gives for a namespace with a dash', async () => {
    const { vaultInit, vaultRegister, vaultExec } = await import('./vault-core.js');
    // Never a literal: the value is joined at run time.
    const value = ['docs', 'default', 'marker'].join('_');
    // The page's example, the namespace `vault migrate` makes of API_KEY, and one with two dashes.
    const cases: Array<[string, string]> = [envNameExample(), ['api-key', 'API_KEY'], ['a-b-c', 'A_B_C']];
    await printed(async () => {
      await vaultInit('docs-agent');
      for (const [namespace] of cases) await vaultRegister(namespace, { value, operations: ['read'] });
    });

    // The child exits 0 when the variable named holds the value, and 1 otherwise.
    const holds = 'process.exit(process.env[process.argv[1]] === process.argv[2] ? 0 : 1)';
    const child = (name: string): string[] => [process.execPath, '-e', holds, name, value];
    for (const [namespace, received] of cases) {
      expect(await vaultExec(namespace, child(received)), `${namespace} is received as ${received}`).toBe(0);
      // The name the page gave before: upper case, the dash kept.
      expect(await vaultExec(namespace, child(namespace.toUpperCase())), `${namespace} is not received as ${namespace.toUpperCase()}`).toBe(1);
      // --env-name replaces the default.
      expect(await vaultExec(namespace, child('DOCS_NAMED'), { envName: 'DOCS_NAMED' })).toBe(0);
      expect(await vaultExec(namespace, child(received), { envName: 'DOCS_NAMED' })).toBe(1);
    }
  }, 60_000);

  it('`vault init` names the identity it creates as the page says, and leaves one that exists as it is', async () => {
    const stated = statedDefault('vault init --name');
    const { vaultInit } = await import('./vault-core.js');
    const agentLine = (text: string): string => text.split('\n').find(line => /^\s*Agent:/.test(line)) ?? '';

    expect(agentLine(await printed(() => vaultInit()))).toContain(`${stated} (`);

    // An identity exists now: --name does not rename it, and the command says so.
    const again = await printed(() => vaultInit('docs-agent'));
    expect(again).toContain('--name docs-agent was not applied');
    expect(agentLine(again)).toContain(`${stated} (`);
    expect(agentLine(again)).not.toContain('docs-agent');
  }, 60_000);

  it('`vault init --name` names the identity it creates', async () => {
    const { vaultInit } = await import('./vault-core.js');
    const first = await printed(() => vaultInit('docs-agent'));
    expect(first.split('\n').find(line => /^\s*Agent:/.test(line))).toContain('docs-agent (');
  }, 60_000);

  it('`vault audit` without --limit shows the number of events the page gives, the latest ones', async () => {
    const stated = Number(statedDefault('vault audit --limit'));
    expect(stated).toBeGreaterThan(0);
    const { vaultInit, vaultAudit, loadAimCoreVault } = await import('./vault-core.js');
    await printed(() => vaultInit('docs-agent'));
    const vault = await loadAimCoreVault();
    const vaultDir = path.join(tmpHome, '.aim', 'vault');
    const more = stated + 5;
    for (let n = 1; n <= more; n++) {
      vault.logVaultEvent(vaultDir, { agentId: 'docs-agent', namespace: `event-${n}`, operation: 'read', result: 'granted' });
    }

    const events = (text: string): string[] => text.split('\n').filter(line => /\[event-\d+\]/.test(line));
    // More than the default are there to show, so the count below is the limit and not the log.
    expect(events(await printed(() => vaultAudit({ limit: more })))).toHaveLength(more);
    const shown = events(await printed(() => vaultAudit({})));
    expect(shown).toHaveLength(stated);
    expect(shown[0]).toContain(`[event-${more - stated + 1}]`);
    expect(shown[shown.length - 1]).toContain(`[event-${more}]`);
  }, 60_000);
});
