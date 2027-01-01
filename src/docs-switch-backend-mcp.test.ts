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
 * It said three of those things of every entry, and the code does them only
 * for an entry in a config under the home directory:
 *
 * - `protect-mcp` run alone after a switch gives a home entry a new binding.
 *   A `.mcp.json` entry is left not bound and its file is not written
 *   (bindWrapped), so the old backend still starts it. An entry that carries
 *   another `--backend` is left too (storeMismatchReason).
 * - Where `migrate` copied a server's secrets into `vault`, they are where
 *   the wrapper looks: `protect-mcp` run alone binds the entry to them, and
 *   `mcp-unprotect` leaves them in the store, which other machines read
 *   (clearRestoredPairs), so `protect-mcp` then leaves a `.mcp.json`
 *   server's key in its file (projectStoredReason).
 * - `mcp-unprotect` writes back the whole file as it was before the first
 *   `protect-mcp` (restoreConfig), a server added since and a setting
 *   changed since included. A server is moved without it by its keys put
 *   back into its entry's env.
 *
 * It then said one server can be moved that way and the rest of its file left
 * as it is. `protect-mcp` handles every wrapped entry of the files it
 * rewrites (bindWrapped): with no binding stored in the new backend, a home
 * entry whose keys were not put back is bound anew with no secret, and starts
 * from neither backend afterwards. A `.mcp.json` entry whose keys were not put
 * back is left as it is. The page now says to put back the keys of every
 * protected server in the home configs and run `protect-mcp` once.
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
/** The key a config of two servers gives `maps`, made for this test. */
let mapsKey: string;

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

type Entry = { command: string; args: string[]; env?: Record<string, string> };

/** The entry of `server` in a config file as it is now. */
function entryIn(file: string, server: string): Entry {
  const config = JSON.parse(fs.readFileSync(file, 'utf-8')) as { mcpServers: Record<string, Entry> };
  return config.mcpServers[server];
}

/** The config under the home directory every test starts with. */
function homeFile(): string {
  return path.join(home, '.cursor', 'mcp.json');
}

/** The project's `.mcp.json`, which a test that reads it writes first. */
function projectFile(): string {
  return path.join(project, '.mcp.json');
}

/** The `weather` entry of the home config as it is now. */
function entry(): Entry {
  return entryIn(homeFile(), 'weather');
}

/** `protect-mcp` as the tests here run it: this HOME, this project directory, the configured backend. */
function protect() {
  return protectMcp({ wrapperPath: WRAPPER, projectDir: project });
}

/** `mcp-unprotect` run in the project directory, with what it printed. */
async function unprotect(): Promise<string> {
  const cwd = vi.spyOn(process, 'cwd').mockReturnValue(project);
  const log = vi.mocked(console.log);
  const from = log.mock.calls.length;
  try {
    expect(await runMcpUnprotect()).toBe(0);
  } finally {
    cwd.mockRestore();
  }
  return log.mock.calls.slice(from).map((call) => call.join(' ')).join('\n');
}

/** A file's JSON with `change` made to it, written back. */
function edit(file: string, change: (config: { mcpServers: Record<string, Entry> } & Record<string, unknown>) => void): void {
  const config = JSON.parse(fs.readFileSync(file, 'utf-8')) as { mcpServers: Record<string, Entry> } & Record<string, unknown>;
  change(config);
  fs.writeFileSync(file, JSON.stringify(config, null, 2));
}

/** The store the wrapper builds for an entry whose args name no --vault-dir and no --vault-key. */
function wrapperStore(backendType: 'local' | 'vault'): McpVault {
  return new McpVault({ storeDir: path.join(home, '.secretless-ai', 'mcp-vault'), backendType });
}

/** The binding id an entry carries in its args. */
function bindingIn(of: Entry): string {
  return of.args[of.args.indexOf('--binding') + 1];
}

/**
 * Whether the wrapper would start the entry of `server` in `file` (the home
 * config unless given) from `store`: the check it runs before it reads a
 * secret.
 */
async function starts(store: McpVault, server: string, file: string = homeFile()): Promise<boolean> {
  const of = entryIn(file, server);
  const args = of.args;
  const at = args.indexOf('--');
  const client = args[args.indexOf('--client') + 1];
  const verdict = await checkLaunch(store, {
    client,
    server,
    binding: bindingIn(of),
    command: args[at + 1],
    args: args.slice(at + 2),
  });
  return verdict.refused === false && Object.keys(await store.getServerSecrets(client, server)).length > 0;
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
  mapsKey = ['mp', 'plain', crypto.randomBytes(8).toString('hex')].join('-');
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

/** A config of two unprotected servers: `weather` as above, and `maps` with its own key in `env`. */
function twoServerConfig(): string {
  const config = JSON.parse(unprotectedConfig()) as { mcpServers: Record<string, Entry> };
  config.mcpServers.maps = { command: 'node', args: [path.join(root, 'maps.js')], env: { MAPS_API_KEY: mapsKey, MAPS_UNITS: 'metric' } };
  return JSON.stringify(config, null, 2);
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
    expect(await starts(wrapperStore('local'), 'weather')).toBe(true);

    expect(await runMigrate(['--from', 'local', '--to', 'vault'])).toBe(0);
    expect([...held.keys()]).toEqual(['secret/DEMO_SWITCH_NAME']);

    // The entry names no backend, so its wrapper now reads the new one, which holds nothing for it.
    expect(readBackendConfig()).toBe('vault');
    expect(entry().args).not.toContain('--backend');
    expect(await starts(wrapperStore('vault'), 'weather')).toBe(false);

    // The old backend selected again, with no protect-mcp in between: the entry starts as before.
    writeBackendConfig('local');
    expect(await starts(wrapperStore('local'), 'weather')).toBe(true);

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
    expect(await starts(wrapperStore('vault'), 'weather')).toBe(true);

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
    expect(await starts(wrapperStore('vault'), 'weather')).toBe(true);
    held.delete('mcp-binding/cursor/weather');
    // The value cache answered for the binding a moment ago: the store is read again.
    clearCacheFile();
    expect(await wrapperStore('vault').getServerSecrets('cursor', 'weather')).toEqual({ WEATHER_API_KEY: key });
    expect(await starts(wrapperStore('vault'), 'weather')).toBe(false);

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
      '`protect-mcp` writes `--backend <name>` into an entry only when it was itself run with `--backend` and a name other than `local`. Every other entry names no backend, whichever one was configured when it was written: its wrapper reads the configured backend, so after `backend set` or `migrate` it looks in the new one, and does not start the server unless that backend holds the binding the entry carries. An entry that carries `--backend` keeps reading the backend it names, and a `protect-mcp` that stores in another backend stores nothing for it and leaves its binding as it is.',
    );
  });

  it('`protect-mcp --backend vault` writes --backend vault into the entry, and --backend local writes none', async () => {
    writeBackendConfig('local');
    await protectMcp({ wrapperPath: WRAPPER, projectDir: project, backendType: 'vault' });
    const args = entry().args;
    expect(args.slice(args.indexOf('--backend'), args.indexOf('--backend') + 2)).toEqual(['--backend', 'vault']);
    // It reads Vault whatever is configured.
    expect(readBackendConfig()).toBe('local');
    expect(await starts(wrapperStore('vault'), 'weather')).toBe(true);

    fs.writeFileSync(path.join(home, '.cursor', 'mcp.json'), unprotectedConfig());
    held.clear();
    await protectMcp({ wrapperPath: WRAPPER, projectDir: project, backendType: 'local' });
    expect(entry().args).toContain('--binding');
    expect(entry().args).not.toContain('--backend');
  });

  /** The keys `migrate` copies for the two `weather` servers from a source that answers a read of `mcp` with them. */
  const COPIED = ['mcp/claude-code/weather/WEATHER_API_KEY', 'mcp/cursor/weather/WEATHER_API_KEY'];

  /**
   * `migrate` into `vault` from a source that answers a read of `mcp` with the
   * two servers' secrets, as `1password` and `gcp-sm` do: the encrypted file
   * `secret set` writes, holding them and their bindings.
   */
  async function copiedByMigrate(): Promise<void> {
    const source = new LocalBackend();
    for (const name of COPIED) await source.store(name, key);
    await source.store('mcp-binding/cursor/weather', 'a binding record');
    await source.store('mcp-binding/claude-code/weather', 'a binding record');
    expect(await runMigrate(['--from', 'local', '--to', 'vault'])).toBe(0);
    expect([...held.keys()].sort()).toEqual(COPIED);
    expect(readBackendConfig()).toBe('vault');
  }

  describe('`protect-mcp` run alone after a switch', () => {
    const LEAD =
      "`backend set` and `migrate` both end with a line that suggests `protect-mcp`. Run alone after the switch, `protect-mcp` does not bring a server's secrets across: they are no longer in the client's config, and it does not read the backend you left. What it does to an entry depends on the file the entry is in and on what the new backend holds for the server, and it prints a `not bound:` line with the reason for each server it leaves not bound.";

    it('gives an entry in a home config a new binding and no secret, and the old backend no longer starts the server', async () => {
      writeBackendConfig('local');
      await protect();
      writeBackendConfig('vault');
      await protect();

      // A binding in the new backend, and no secret.
      expect([...held.keys()]).toEqual(['mcp-binding/cursor/weather']);
      expect(await starts(wrapperStore('vault'), 'weather')).toBe(false);

      // The entry carries the new binding, so the old backend's does not match it.
      writeBackendConfig('local');
      expect(await starts(wrapperStore('local'), 'weather')).toBe(false);
      const run = startEntry();
      expect(run.status).toBe(1);
      expect(run.stderr).toContain('does not match the one stored for its secrets');

      expect(section()).toContain(LEAD);
      expect(section()).toContain('Where the new backend holds nothing for the server: - **An entry in a config under your home directory,**');
      expect(section()).toContain(
        '**An entry in a config under your home directory,** such as `~/.cursor/mcp.json`, gets a new binding: `protect-mcp` stores one in the new backend and writes it into the entry. No secret is stored with it, so the server still does not start, and it no longer starts when you select the old backend again either.',
      );
    });

    it("leaves an entry in a project's `.mcp.json` as it is, and the old backend still starts the server", async () => {
      fs.writeFileSync(projectFile(), unprotectedConfig());
      writeBackendConfig('local');
      await protect();
      const written = fs.readFileSync(projectFile(), 'utf-8');
      expect(written).not.toContain(key);
      expect(await starts(wrapperStore('local'), 'weather', projectFile())).toBe(true);

      writeBackendConfig('vault');
      const result = await protect();

      // Nothing is stored for it and its file is not written: the one binding is the home entry's.
      expect([...held.keys()]).toEqual(['mcp-binding/cursor/weather']);
      expect(fs.readFileSync(projectFile(), 'utf-8')).toBe(written);
      expect(result.unbound.map((left) => left.filePath)).toEqual([projectFile()]);
      expect(result.unbound[0].reason).toContain("are not in protect-mcp's backup of this file");
      expect(await starts(wrapperStore('vault'), 'weather', projectFile())).toBe(false);

      // The old backend selected again: it starts as before, and the home entry of the same run does not.
      writeBackendConfig('local');
      expect(await starts(wrapperStore('local'), 'weather', projectFile())).toBe(true);
      expect(await starts(wrapperStore('local'), 'weather')).toBe(false);

      expect(section()).toContain(
        "**An entry in a project's `.mcp.json`** is left not bound: no binding is stored for it, and the one its entry carries is not changed. The server does not start from the new backend, and it starts as before when you select the old one again.",
      );
      expect(section()).not.toContain('It stores a new binding in the new backend and writes that binding into the entry, so the server still does not start');
    });

    it('leaves an entry that carries another --backend as it is, and that backend still starts the server', async () => {
      writeBackendConfig('local');
      await protectMcp({ wrapperPath: WRAPPER, projectDir: project, backendType: 'vault' });
      const written = fs.readFileSync(homeFile(), 'utf-8');
      const stored = [...held.keys()].sort();

      // A run that stores in the configured backend, `local`.
      const result = await protect();
      expect(fs.readFileSync(homeFile(), 'utf-8')).toBe(written);
      expect([...held.keys()].sort()).toEqual(stored);
      expect(result.unbound.map((left) => left.filePath)).toEqual([homeFile()]);
      expect(result.unbound[0].reason).toContain('its --backend argument is');
      expect(await starts(wrapperStore('vault'), 'weather')).toBe(true);

      expect(section()).toContain(
        'An entry that carries `--backend` keeps reading the backend it names, and a `protect-mcp` that stores in another backend stores nothing for it and leaves its binding as it is.',
      );
    });

    it("binds an entry to the secrets `migrate` copied into `vault`, a `.mcp.json` entry from its file's backup", async () => {
      fs.writeFileSync(projectFile(), unprotectedConfig());
      writeBackendConfig('local');
      await protect();
      await copiedByMigrate();

      // Where the wrapper looks, and with no binding there it starts neither server.
      expect(await wrapperStore('vault').getServerSecrets('cursor', 'weather')).toEqual({ WEATHER_API_KEY: key });
      expect(await starts(wrapperStore('vault'), 'weather')).toBe(false);
      expect(await starts(wrapperStore('vault'), 'weather', projectFile())).toBe(false);

      const result = await protect();
      expect(result.unbound).toEqual([]);
      expect([...held.keys()].sort()).toEqual([...COPIED, 'mcp-binding/claude-code/weather', 'mcp-binding/cursor/weather'].sort());
      expect(await starts(wrapperStore('vault'), 'weather')).toBe(true);
      expect(await starts(wrapperStore('vault'), 'weather', projectFile())).toBe(true);

      expect(section()).toContain(
        '**From `1password` or `gcp-sm`, `migrate` finds the secrets under `mcp/` and copies them without the bindings.** Copied into `local` or `keychain`, they are filed under `~/.secretless-ai/store`, where no wrapper looks. Copied into `vault`, `1password` or `gcp-sm`, they are filed where the wrapper looks, and with no binding there it still does not start the server.',
      );
      expect(section()).toContain(
        "Where `migrate` copied the server's secrets into `vault`, `1password` or `gcp-sm`, `protect-mcp` finds them there, binds the entry to them, and the server starts from the new backend. It binds a `.mcp.json` entry only when its backup of that file on this machine holds the same values.",
      );
    });
  });

  describe('`mcp-unprotect` and then `protect-mcp` with the new backend selected move the servers', () => {
    const SENTENCE =
      "**To move every server at once,** run `mcp-unprotect` and then `protect-mcp` with the new backend selected, in the project directory if the project has a `.mcp.json`. `mcp-unprotect` puts each client's config back from its backup, with the keys in it, and `protect-mcp` stores them in the backend in use. This works before the switch, after it, and after a `protect-mcp` that was run alone, within the two limits below.";

    /** `mcp-unprotect`, then `protect-mcp` under `vault`: whether the server then starts from Vault. */
    async function moved(): Promise<boolean> {
      await unprotect();
      expect(fs.readFileSync(homeFile(), 'utf-8')).toContain(key);
      writeBackendConfig('vault');
      await protect();
      expect([...held.keys()].sort()).toEqual(['mcp-binding/cursor/weather', 'mcp/cursor/weather/WEATHER_API_KEY']);
      return starts(wrapperStore('vault'), 'weather');
    }

    it('before the switch', async () => {
      writeBackendConfig('local');
      await protect();
      expect(await moved()).toBe(true);
      expect(section()).toContain(SENTENCE);
      expect(section()).toContain('These are for an entry that names no backend, which is every entry unless `protect-mcp` was run with `--backend`.');
      expect(section()).not.toContain('**To move the servers,**');
      // Run before the switch, `mcp-unprotect` deleted what the old backend held.
      expect(await wrapperStore('local').getServerSecrets('cursor', 'weather')).toEqual({});
    });

    it('after the switch, and the old backend keeps what it held', async () => {
      writeBackendConfig('local');
      await protect();
      writeBackendConfig('vault');
      expect(await moved()).toBe(true);

      expect(await wrapperStore('local').getServerSecrets('cursor', 'weather')).toEqual({ WEATHER_API_KEY: key });
      expect(await wrapperStore('local').getBinding('cursor', 'weather')).toBeDefined();
      expect(section()).toContain(
        'Run after the switch, neither way of moving a server deletes what the old backend holds for it: its secrets and its binding stay there.',
      );
    });

    it('after a `protect-mcp` that was run alone', async () => {
      writeBackendConfig('local');
      await protect();
      writeBackendConfig('vault');
      await protect();
      expect(await starts(wrapperStore('vault'), 'weather')).toBe(false);
      expect(await moved()).toBe(true);
    });

    it('a `.mcp.json` entry, from its project directory', async () => {
      fs.writeFileSync(projectFile(), unprotectedConfig());
      writeBackendConfig('local');
      await protect();
      writeBackendConfig('vault');
      await protect();

      await unprotect();
      expect(fs.readFileSync(projectFile(), 'utf-8')).toBe(unprotectedConfig());
      const result = await protect();
      expect(result.unmoved).toEqual([]);
      expect(fs.readFileSync(projectFile(), 'utf-8')).not.toContain(key);
      expect(await starts(wrapperStore('vault'), 'weather', projectFile())).toBe(true);
    });

    it('`mcp-unprotect` writes back the whole file as it was before the first `protect-mcp`', async () => {
      // ~/.claude.json holds Claude Code's own state beside its servers.
      const claudeFile = path.join(home, '.claude.json');
      const claudeBefore = JSON.stringify({ numStartups: 1, mcpServers: JSON.parse(unprotectedConfig()).mcpServers }, null, 2);
      fs.writeFileSync(claudeFile, claudeBefore);
      writeBackendConfig('local');
      await protect();
      expect(fs.readFileSync(claudeFile, 'utf-8')).not.toContain(key);

      // Since then: a server added, another server's entry edited, and Claude Code's state moved on.
      edit(homeFile(), (config) => {
        config.mcpServers.later = { command: 'node', args: ['later.js'] };
        config.mcpServers.weather.env = { ...config.mcpServers.weather.env, WEATHER_REGION: 'us-east' };
      });
      edit(claudeFile, (config) => {
        config.numStartups = 2;
        config.mcpServers.later = { command: 'node', args: ['later.js'] };
      });

      await unprotect();
      expect(fs.readFileSync(homeFile(), 'utf-8')).toBe(unprotectedConfig());
      expect(fs.readFileSync(claudeFile, 'utf-8')).toBe(claudeBefore);

      expect(section()).toContain(
        "**`mcp-unprotect` writes back the whole of each file as it was before `protect-mcp` first changed it.** Every change made to the file since then is undone: a server added later is gone, and a later edit to an entry is lost. `~/.claude.json` also holds Claude Code's own settings and state, and they go back to what they were as well. For a file that has changed since it was first protected, put the keys back and run `protect-mcp` once, as described above.",
      );
    });

    it("after a `migrate` that copied the secrets into `vault`, the copies stay in the store and a `.mcp.json` server's key stays in its file", async () => {
      fs.writeFileSync(projectFile(), unprotectedConfig());
      writeBackendConfig('local');
      await protect();
      await copiedByMigrate();

      const printed = await unprotect();
      expect(printed).toContain('No binding is stored for them, and the vault backend is read from other machines as well');
      expect([...held.keys()].sort()).toEqual(COPIED);

      const result = await protect();
      // The home server's key is stored again, and the project's is left in its file.
      expect(await starts(wrapperStore('vault'), 'weather')).toBe(true);
      expect(fs.readFileSync(homeFile(), 'utf-8')).not.toContain(key);
      expect(result.unmoved.map((left) => left.filePath)).toEqual([projectFile()]);
      expect(result.unmoved[0].reason).toContain('a value from a project-level config is stored only under a name that holds no stored secret');
      expect(fs.readFileSync(projectFile(), 'utf-8')).toBe(unprotectedConfig());

      expect(section()).toContain(
        "**After a `migrate` that copied a server's secrets into `vault`, `1password` or `gcp-sm`, `mcp-unprotect` leaves those copies in the store:** it holds no binding for them, and other machines read it too. `protect-mcp` then stores the key of a server in a home config again, and leaves the key of a `.mcp.json` server in its file in plain text, since a value from a project's file is stored only under a name that holds no stored secret. It prints a `secrets not moved:` line with that reason. For such a server, run `protect-mcp` alone after the `migrate`, as described above.",
      );
    });
  });

  describe('keys put back into the `env` of protected entries, and `protect-mcp` run once with the new backend selected', () => {
    const SENTENCE =
      "**To move servers and leave the rest of each file as it is,** select the new backend, put the keys of every protected server in the configs under your home directory back into the `env` of its entry, and run `protect-mcp` once. It stores the keys in the backend in use, binds each entry to them and takes them out of the file again. A protected entry in a home config whose keys you did not put back is handled as \"`protect-mcp` run alone after the switch\" says: where the new backend holds nothing for its server it gets a new binding with no secret, and it starts from neither backend. A `.mcp.json` entry is moved this way too, and one whose keys you did not put back is left as it is. Where the new backend already holds a secret under the server's name, `protect-mcp` leaves the keys of a `.mcp.json` entry in the file, and prints a `secrets not moved:` line with the reason.";
    const LATER: Entry = { command: 'node', args: ['later.js'] };
    const files = () => [homeFile(), projectFile()];

    /**
     * `weather` and `maps` protected under `local` in the home config and in
     * the project's `.mcp.json`, a server added to each file since, and
     * `vault` selected.
     */
    async function twoProtectedInEachFile(): Promise<void> {
      for (const file of files()) fs.writeFileSync(file, twoServerConfig());
      writeBackendConfig('local');
      await protect();
      for (const file of files()) {
        for (const server of ['weather', 'maps']) expect(await starts(wrapperStore('local'), server, file)).toBe(true);
        edit(file, (config) => {
          config.mcpServers.later = { ...LATER };
        });
      }
      writeBackendConfig('vault');
    }

    /** A server's key written back into the `env` of its entry, as a person does it by hand. */
    function putBack(file: string, server: string, name: string, value: string): void {
      edit(file, (config) => {
        config.mcpServers[server].env = { ...config.mcpServers[server].env, [name]: value };
      });
    }

    /** What is left of each file beside its protected entries: the server added later is as it was, and no key is in the file. */
    function restOfEachFileIsAsItWas(): void {
      for (const file of files()) {
        const text = fs.readFileSync(file, 'utf-8');
        expect(text).not.toContain(key);
        expect(text).not.toContain(mapsKey);
        expect(entryIn(file, 'later')).toEqual(LATER);
      }
    }

    it('moves the entries whose keys were put back; a home entry without them gets a new binding and no secret, and a `.mcp.json` one is left as it is', async () => {
      await twoProtectedInEachFile();
      for (const file of files()) putBack(file, 'weather', 'WEATHER_API_KEY', key);
      const homeMapsBefore = entryIn(homeFile(), 'maps');
      const projectMapsBefore = entryIn(projectFile(), 'maps');

      const result = await protect();

      // `weather` is moved in both files.
      expect(result.unmoved).toEqual([]);
      restOfEachFileIsAsItWas();
      for (const file of files()) {
        expect(entryIn(file, 'weather').env).toEqual({ WEATHER_REGION: 'eu-west' });
        expect(await starts(wrapperStore('vault'), 'weather', file)).toBe(true);
      }

      // The home `maps`, keys not put back: a new binding in the new backend and in the entry, and no secret.
      expect([...held.keys()].sort()).toEqual(
        [...COPIED, 'mcp-binding/claude-code/weather', 'mcp-binding/cursor/weather', 'mcp-binding/cursor/maps'].sort(),
      );
      const homeMaps = entryIn(homeFile(), 'maps');
      expect(bindingIn(homeMaps)).not.toBe(bindingIn(homeMapsBefore));
      expect((await wrapperStore('vault').getBinding('cursor', 'maps'))?.id).toBe(bindingIn(homeMaps));
      expect(await wrapperStore('vault').getServerSecrets('cursor', 'maps')).toEqual({});
      expect(await starts(wrapperStore('vault'), 'maps')).toBe(false);

      // The `.mcp.json` `maps`, keys not put back: its entry is what it was, and it is named as left not bound.
      expect(entryIn(projectFile(), 'maps')).toEqual(projectMapsBefore);
      expect(result.unbound.map((left) => [left.filePath, left.server])).toEqual([[projectFile(), 'maps']]);
      expect(result.unbound[0].reason).toContain("are not in protect-mcp's backup of this file");
      expect(await starts(wrapperStore('vault'), 'maps', projectFile())).toBe(false);

      // The old backend selected again: it keeps what it held, starts the `.mcp.json` `maps` as before and the home one no longer.
      writeBackendConfig('local');
      expect(await wrapperStore('local').getServerSecrets('cursor', 'weather')).toEqual({ WEATHER_API_KEY: key });
      expect(await wrapperStore('local').getServerSecrets('cursor', 'maps')).toEqual({ MAPS_API_KEY: mapsKey });
      expect(await starts(wrapperStore('local'), 'maps', projectFile())).toBe(true);
      expect(await starts(wrapperStore('local'), 'maps')).toBe(false);

      expect(section()).toContain(SENTENCE);
      expect(section()).not.toContain('**To move one server and leave the rest of its file as it is,**');
    });

    it('with the keys of every protected entry put back, each of them starts from the new backend', async () => {
      await twoProtectedInEachFile();
      for (const file of files()) {
        putBack(file, 'weather', 'WEATHER_API_KEY', key);
        putBack(file, 'maps', 'MAPS_API_KEY', mapsKey);
      }

      const result = await protect();

      expect(result.unbound).toEqual([]);
      expect(result.unmoved).toEqual([]);
      expect([...held.keys()].sort()).toEqual(
        ['claude-code', 'cursor']
          .flatMap((client) => [
            `mcp/${client}/weather/WEATHER_API_KEY`,
            `mcp/${client}/maps/MAPS_API_KEY`,
            `mcp-binding/${client}/weather`,
            `mcp-binding/${client}/maps`,
          ])
          .sort(),
      );
      restOfEachFileIsAsItWas();
      for (const file of files()) {
        expect(entryIn(file, 'weather').env).toEqual({ WEATHER_REGION: 'eu-west' });
        expect(entryIn(file, 'maps').env).toEqual({ MAPS_UNITS: 'metric' });
        expect(await starts(wrapperStore('vault'), 'weather', file)).toBe(true);
        expect(await starts(wrapperStore('vault'), 'maps', file)).toBe(true);
      }

      expect(section()).toContain(SENTENCE);
    });
  });

  it("where the new backend holds a secret under the server's name, the keys put back into a `.mcp.json` entry stay in its file", async () => {
    fs.writeFileSync(projectFile(), unprotectedConfig());
    writeBackendConfig('local');
    await protect();
    await copiedByMigrate();
    edit(projectFile(), (config) => {
      config.mcpServers.weather.env = { ...config.mcpServers.weather.env, WEATHER_API_KEY: key };
    });

    const result = await protect();
    expect(result.unmoved.map((left) => left.filePath)).toEqual([projectFile()]);
    expect(result.unmoved[0].reason).toContain('a value from a project-level config is stored only under a name that holds no stored secret');
    expect(entryIn(projectFile(), 'weather').env).toEqual({ WEATHER_REGION: 'eu-west', WEATHER_API_KEY: key });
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
