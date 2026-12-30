/**
 * docs/use-cases/switch-storage-backend.md against the code, on what a switch
 * of backend does to a protected MCP server.
 *
 * The page said, as taken from the source, that `migrate` copies "the MCP
 * server entries `protect-mcp` stored", and that an entry `protect-mcp` wrote
 * with another backend in use "names that backend and keeps reading it". The
 * code does neither:
 *
 * - `protect-mcp` builds its store on ~/.secretless-ai/mcp-vault, and
 *   `migrate` builds its source with no store directory, which is
 *   ~/.secretless-ai/store. From `local` or `keychain` it finds no MCP entry.
 *   From `vault` it finds none either: a prefix read there goes one level
 *   down, and a server's secrets are three levels below `mcp`.
 * - `migrate` copies the prefixes `secret` and `mcp`. A binding is under
 *   `mcp-binding/`, and the wrapper starts no server without one.
 * - `--backend` is written into an entry only when `protect-mcp` was given
 *   the flag with a name other than `local`. Every other entry names no
 *   backend and reads the configured one, so it follows a switch.
 * - `migrate` returns before it writes the setting when the source holds
 *   nothing, and the page said it changes the backend in use.
 *
 * The page now also says what `protect-mcp` does when run alone after a
 * switch, as `backend set` and `migrate` suggest, and that `mcp-unprotect`
 * followed by `protect-mcp` is what moves a server. Both are held here too.
 *
 * Each test below runs the code and then reads the page for the sentence that
 * says what the code did. A sentence here is the page's own, with runs of
 * white space read as one space: change the two together.
 *
 * The backends are the encrypted file and the Vault backend over a stubbed
 * `fetch`, in a temporary HOME. The built wrapper is started as a client
 * starts an entry. The key in the MCP config is made at run time.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runMigrate } from './commands/backend';
import { runMcpUnprotect } from './commands/mcp';
import { clearCacheFile } from './backends/cache';
import { readBackendConfig, writeBackendConfig } from './backends/config';
import { LocalBackend } from './backends/local';
import { protectMcp } from './mcp/protect';
import { McpVault, checkLaunch } from './mcp/vault';

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/use-cases/switch-storage-backend.md';
const SECTION = '## Protected MCP servers are not brought across';
/** The built wrapper, started as a client starts an entry. */
const WRAPPER_JS = path.join(REPO_ROOT, 'dist', 'mcp-wrapper.js');
/** The path protect-mcp writes as an entry's command. Nothing here runs it. */
const WRAPPER = '/usr/local/bin/secretless-mcp';

/** The page, with runs of white space read as one space. */
function page(): string {
  return fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8').replace(/\s+/g, ' ');
}

/** The page's section on protected MCP servers: from its heading to the next heading of the same level. */
function section(): string {
  const text = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
  const start = text.indexOf(`\n${SECTION}\n`);
  if (start === -1) return '';
  const end = text.indexOf('\n## ', start + SECTION.length);
  return text.slice(start, end === -1 ? undefined : end).replace(/\s+/g, ' ');
}

/** The cells of the row of the copy table whose first cell is `label`: `migrate`, then `secret sync`. */
function copyRow(label: string): string[] {
  for (const line of fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8').split('\n')) {
    const cells = line.trim().split('|').map((cell) => cell.trim());
    if (cells.length === 5 && cells[1] === label) return [cells[2], cells[3]];
  }
  return [];
}

const saved = {
  HOME: process.env.HOME,
  VAULT_ADDR: process.env.VAULT_ADDR,
  VAULT_TOKEN: process.env.VAULT_TOKEN,
  SECRETLESS_OS_KEYCHAIN: process.env.SECRETLESS_OS_KEYCHAIN,
};
let root: string;
let home: string;
let project: string;
/** What the Vault stand-in holds, by key. */
let held: Map<string, string>;
/** The key the MCP config gives `weather`, made for this test. */
let key: string;

/** A Vault KV v2 mount at `secret/` over `held`: it reads, lists, writes and deletes any key. */
function kvServer() {
  const json = (status: number, body: unknown) => ({ ok: status < 300, status, json: async () => body, text: async () => '' });
  const keyOf = (encoded: string) => encoded.split('/').map(decodeURIComponent).join('/');
  return vi.fn(async (input: string, init?: { method?: string; body?: string }) => {
    const { pathname } = new URL(input);
    const method = init?.method ?? 'GET';
    const data = /^\/v1\/secret\/data\/(.+)$/.exec(pathname);
    if (data && method === 'GET') {
      const value = held.get(keyOf(data[1]));
      return value === undefined ? json(404, { errors: [] }) : json(200, { data: { data: { value } } });
    }
    if (data && (method === 'POST' || method === 'PUT')) {
      held.set(keyOf(data[1]), (JSON.parse(init?.body ?? '{}') as { data: { value: string } }).data.value);
      return json(200, { data: { version: 1 } });
    }
    const meta = /^\/v1\/secret\/metadata\/(.+)$/.exec(pathname);
    if (meta && method === 'LIST') {
      const prefix = `${keyOf(meta[1])}/`;
      const children = new Set<string>();
      for (const name of held.keys()) {
        if (!name.startsWith(prefix)) continue;
        const rest = name.slice(prefix.length);
        children.add(rest.includes('/') ? `${rest.split('/')[0]}/` : rest);
      }
      return children.size === 0 ? json(404, { errors: [] }) : json(200, { data: { keys: [...children] } });
    }
    if (meta && method === 'DELETE') {
      held.delete(keyOf(meta[1]));
      return json(204, {});
    }
    return json(404, { errors: [] });
  });
}

/** The `weather` entry of the client's config as it is now. */
function entry(): { command: string; args: string[] } {
  const config = JSON.parse(fs.readFileSync(path.join(home, '.cursor', 'mcp.json'), 'utf-8')) as {
    mcpServers: { weather: { command: string; args: string[] } };
  };
  return config.mcpServers.weather;
}

/** The store the wrapper builds for an entry whose args name no --vault-dir and no --vault-key. */
function wrapperStore(backendType: 'local' | 'vault'): McpVault {
  return new McpVault({ storeDir: path.join(home, '.secretless-ai', 'mcp-vault'), backendType });
}

/** Whether the wrapper would start `weather` from `store`: the check it runs before it reads a secret. */
async function starts(store: McpVault): Promise<boolean> {
  const args = entry().args;
  const at = args.indexOf('--');
  const verdict = await checkLaunch(store, {
    client: 'cursor',
    server: 'weather',
    binding: args[args.indexOf('--binding') + 1],
    command: args[at + 1],
    args: args.slice(at + 2),
  });
  return verdict.refused === false && Object.keys(await store.getServerSecrets('cursor', 'weather')).length > 0;
}

/** The built wrapper, started with the entry's args under the temporary HOME. */
function startEntry(): { status: number | null; stderr: string } {
  const run = spawnSync(process.execPath, [WRAPPER_JS, ...entry().args], {
    env: { ...process.env, HOME: home, SECRETLESS_OS_KEYCHAIN: 'off', OPENA2A_TELEMETRY: 'off' },
    encoding: 'utf-8',
    timeout: 50_000,
  });
  return { status: run.status, stderr: run.stderr };
}

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-switch-mcp-')));
  home = path.join(root, 'home');
  project = path.join(root, 'project');
  fs.mkdirSync(path.join(home, '.cursor'), { recursive: true });
  fs.mkdirSync(project);
  process.env.HOME = home;
  process.env.SECRETLESS_OS_KEYCHAIN = 'off';
  process.env.VAULT_ADDR = 'http://127.0.0.1:1';
  process.env.VAULT_TOKEN = ['stand', 'in', crypto.randomBytes(4).toString('hex')].join('-');
  held = new Map();
  vi.stubGlobal('fetch', kvServer());
  key = ['wx', 'plain', crypto.randomBytes(8).toString('hex')].join('-');
  fs.writeFileSync(path.join(home, '.cursor', 'mcp.json'), unprotectedConfig());
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  for (const [name, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  fs.rmSync(root, { recursive: true, force: true });
});

/** The copy of the config the test started from: an unprotected `weather` with its key in `env`. */
function unprotectedConfig(): string {
  return JSON.stringify({
    mcpServers: {
      weather: { command: 'node', args: [path.join(root, 'server.js')], env: { WEATHER_API_KEY: key, WEATHER_REGION: 'eu-west' } },
    },
  }, null, 2);
}

describe(`${PAGE} says what a switch does to a protected MCP server`, () => {
  it('from `local`, `migrate` copies the stored secret and nothing `protect-mcp` stored', async () => {
    writeBackendConfig('local');
    await new LocalBackend().store('secret/DEMO_SWITCH_NAME', 'placeholder');
    await protectMcp({ wrapperPath: WRAPPER, projectDir: project });

    // protect-mcp stored under mcp-vault, and the store `secret set` writes holds no MCP entry.
    expect(fs.existsSync(path.join(home, '.secretless-ai', 'mcp-vault', 'secrets.enc'))).toBe(true);
    expect(await wrapperStore('local').getServerSecrets('cursor', 'weather')).toEqual({ WEATHER_API_KEY: key });
    expect(await new LocalBackend().resolve('mcp')).toEqual({});
    expect(await starts(wrapperStore('local'))).toBe(true);

    expect(await runMigrate(['--from', 'local', '--to', 'vault'])).toBe(0);
    expect([...held.keys()]).toEqual(['secret/DEMO_SWITCH_NAME']);

    // The entry names no backend, so its wrapper now reads the new one, which holds nothing for it.
    expect(readBackendConfig()).toBe('vault');
    expect(entry().args).not.toContain('--backend');
    expect(await starts(wrapperStore('vault'))).toBe(false);

    // The old backend selected again, with no protect-mcp in between: the entry starts as before.
    writeBackendConfig('local');
    expect(await starts(wrapperStore('local'))).toBe(true);

    expect(copyRow('Copies')[0]).toBe(
      'every stored secret: the names `secret list` prints. It does not bring a protected MCP server across: see [Protected MCP servers are not brought across](#protected-mcp-servers-are-not-brought-across)',
    );
    expect(page()).not.toContain('the MCP server entries `protect-mcp` stored');
    expect(section()).toContain(
      '**From `local` or `keychain`, `migrate` finds no MCP entry.** With `local`, `protect-mcp` keeps what it stores under `~/.secretless-ai/mcp-vault`, and with `keychain` it keeps the list of what it stored there. `migrate` reads `~/.secretless-ai/store`, where `secret set` writes.',
    );
    expect(section()).toContain(
      '**To go back,** select the old backend again before you run `protect-mcp`. The servers start as before.',
    );
  });

  it('from `vault`, `migrate` finds no MCP entry and nothing to copy', async () => {
    writeBackendConfig('vault');
    await protectMcp({ wrapperPath: WRAPPER, projectDir: project });
    expect([...held.keys()].sort()).toEqual(['mcp-binding/cursor/weather', 'mcp/cursor/weather/WEATHER_API_KEY']);
    expect(await starts(wrapperStore('vault'))).toBe(true);

    expect(await runMigrate(['--from', 'vault', '--to', 'local'])).toBe(0);
    expect(await new LocalBackend().resolve('mcp')).toEqual({});
    expect(await new LocalBackend().resolve('mcp-binding')).toEqual({});
    // Nothing found, so the setting is as it was.
    expect(readBackendConfig()).toBe('vault');

    expect(section()).toContain(
      "**From `vault`, `migrate` finds no MCP entry.** It reads one level below `mcp/`, and a server's secrets are three levels below.",
    );
  });

  it("where `migrate` finds a server's secrets, it copies them without the binding, and no server starts without one", async () => {
    // A source that answers a read of `mcp` with a server's secrets, as `1password` and `gcp-sm` do.
    writeBackendConfig('local');
    const source = new LocalBackend();
    await source.store('mcp/cursor/weather/WEATHER_API_KEY', key);
    await source.store('mcp-binding/cursor/weather', 'a binding record');
    expect(await runMigrate(['--from', 'local', '--to', 'vault'])).toBe(0);
    expect([...held.keys()]).toEqual(['mcp/cursor/weather/WEATHER_API_KEY']);

    // A protected server whose store holds its secrets and no binding is not started.
    held.clear();
    await protectMcp({ wrapperPath: WRAPPER, projectDir: project });
    expect(await starts(wrapperStore('vault'))).toBe(true);
    held.delete('mcp-binding/cursor/weather');
    // The value cache answered for the binding a moment ago: the store is read again.
    clearCacheFile();
    expect(await wrapperStore('vault').getServerSecrets('cursor', 'weather')).toEqual({ WEATHER_API_KEY: key });
    expect(await starts(wrapperStore('vault'))).toBe(false);

    expect(section()).toContain(
      "For each server it protects, `protect-mcp` stores the server's secrets under `mcp/` and a binding under `mcp-binding/`. Without its binding the wrapper does not start a server.",
    );
    expect(section()).toContain(
      "**`migrate` reads `secret/` and `mcp/`, and never `mcp-binding/`.** Where it finds a server's secrets it copies them without the binding.",
    );
  });

  it('an entry carries --backend only when `protect-mcp` was given the flag with a name other than `local`', async () => {
    // Written under a backend chosen with `backend set`: no --backend, so it follows the next switch.
    writeBackendConfig('vault');
    await protectMcp({ wrapperPath: WRAPPER, projectDir: project });
    expect(entry().args).not.toContain('--backend');
    writeBackendConfig('local');
    const run = startEntry();
    expect(run.status).toBe(1);
    expect(run.stderr).toContain(`Vault directory not found: ${path.join(home, '.secretless-ai', 'mcp-vault')}`);

    expect(page()).not.toContain('names that backend and keeps reading it');
    expect(section()).toContain(
      '`protect-mcp` writes `--backend <name>` into an entry only when it was itself run with `--backend` and a name other than `local`. Every other entry names no backend, whichever one was configured when it was written: its wrapper reads the configured backend, so after `backend set` or `migrate` it looks in the new one, finds no binding there and does not start the server. An entry that carries `--backend` keeps reading the backend it names.',
    );
  });

  it('`protect-mcp --backend vault` writes --backend vault into the entry, and --backend local writes none', async () => {
    writeBackendConfig('local');
    await protectMcp({ wrapperPath: WRAPPER, projectDir: project, backendType: 'vault' });
    const args = entry().args;
    expect(args.slice(args.indexOf('--backend'), args.indexOf('--backend') + 2)).toEqual(['--backend', 'vault']);
    // It reads Vault whatever is configured.
    expect(readBackendConfig()).toBe('local');
    expect(await starts(wrapperStore('vault'))).toBe(true);

    fs.writeFileSync(path.join(home, '.cursor', 'mcp.json'), unprotectedConfig());
    held.clear();
    await protectMcp({ wrapperPath: WRAPPER, projectDir: project, backendType: 'local' });
    expect(entry().args).toContain('--binding');
    expect(entry().args).not.toContain('--backend');
  });

  it('`protect-mcp` run alone after a switch brings no secret across, and the old backend no longer starts the server', async () => {
    writeBackendConfig('local');
    await protectMcp({ wrapperPath: WRAPPER, projectDir: project });
    writeBackendConfig('vault');
    await protectMcp({ wrapperPath: WRAPPER, projectDir: project });

    // A binding in the new backend, and no secret.
    expect([...held.keys()]).toEqual(['mcp-binding/cursor/weather']);
    expect(await starts(wrapperStore('vault'))).toBe(false);

    // The entry carries the new binding, so the old backend's does not match it.
    writeBackendConfig('local');
    expect(await starts(wrapperStore('local'))).toBe(false);
    const run = startEntry();
    expect(run.status).toBe(1);
    expect(run.stderr).toContain('does not match the one stored for its secrets');

    expect(section()).toContain(
      "`backend set` and `migrate` both end with a line that suggests `protect-mcp`. Run alone after the switch, `protect-mcp` does not bring a server's secrets across: they are no longer in the client's config, and it does not read the backend you left. It stores a new binding in the new backend and writes that binding into the entry, so the server still does not start, and it no longer starts when you select the old backend again either.",
    );
  });

  describe('`mcp-unprotect` and then `protect-mcp` with the new backend selected move the server', () => {
    const SENTENCE =
      "**To move the servers,** run `mcp-unprotect` and then `protect-mcp` with the new backend selected. `mcp-unprotect` puts each client's config back from its backup, with the keys in it, and `protect-mcp` stores them in the backend in use. This works before the switch, after it, and after a `protect-mcp` that was run alone.";

    /** `mcp-unprotect`, then `protect-mcp` under `vault`: whether the server then starts from Vault. */
    async function moved(): Promise<boolean> {
      expect(await runMcpUnprotect()).toBe(0);
      expect(fs.readFileSync(path.join(home, '.cursor', 'mcp.json'), 'utf-8')).toContain(key);
      writeBackendConfig('vault');
      await protectMcp({ wrapperPath: WRAPPER, projectDir: project });
      expect([...held.keys()].sort()).toEqual(['mcp-binding/cursor/weather', 'mcp/cursor/weather/WEATHER_API_KEY']);
      return starts(wrapperStore('vault'));
    }

    it('before the switch', async () => {
      writeBackendConfig('local');
      await protectMcp({ wrapperPath: WRAPPER, projectDir: project });
      expect(await moved()).toBe(true);
      expect(section()).toContain(SENTENCE);
    });

    it('after the switch', async () => {
      writeBackendConfig('local');
      await protectMcp({ wrapperPath: WRAPPER, projectDir: project });
      writeBackendConfig('vault');
      expect(await moved()).toBe(true);
    });

    it('after a `protect-mcp` that was run alone', async () => {
      writeBackendConfig('local');
      await protectMcp({ wrapperPath: WRAPPER, projectDir: project });
      writeBackendConfig('vault');
      await protectMcp({ wrapperPath: WRAPPER, projectDir: project });
      expect(await starts(wrapperStore('vault'))).toBe(false);
      expect(await moved()).toBe(true);
    });
  });

  it('`migrate` leaves the configured backend as it was when the source holds nothing', async () => {
    writeBackendConfig('local');
    expect(await runMigrate(['--from', 'local', '--to', 'vault'])).toBe(0);
    expect(readBackendConfig()).toBe('local');
    expect([...held.keys()]).toEqual([]);

    expect(copyRow('Changes the backend in use')[0]).toBe(
      'yes, to the one given with `--to`, unless it found nothing to copy: then it prints `No secrets found to migrate.`, exits 0 and leaves the setting as it was',
    );
    expect(page()).toContain(
      '`migrate` sets the new backend itself once it has found something to copy, so you can run it in place of `backend set` or after it:',
    );
  });
});
