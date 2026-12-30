// `run --only` and `env --only` match names against `listKeyNames` and then
// read the named entries alone. Vault, GCP Secret Manager and 1Password each
// name their entries by a request that returns no value (the KV v2 metadata
// LIST, the listing of secret names and labels, `op item list`), so each has a
// `listKeyNames`. These tests put a stand-in behind each backend that refuses
// one entry and records every entry whose value it is asked for. No request
// leaves the process, and no `op` is started.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const op = vi.hoisted(() => ({ run: undefined as undefined | ((args: string[]) => string) }));
vi.mock('child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('child_process')>();
  const execFileSync = (cmd: string, args: string[], ...rest: unknown[]) => {
    if (cmd !== 'op') return (actual.execFileSync as (...a: unknown[]) => unknown)(cmd, args, ...rest);
    if (!op.run) throw new Error('op stand-in: no vault is set up for this test');
    return op.run(args);
  };
  return { ...actual, execFileSync };
});

import { VaultBackend } from './vault';
import { GCPSecretManagerBackend, encodeStoreKey } from './gcp-sm';
import { OnePasswordBackend } from './onepassword';
import { CachedBackend } from './cache';
import { SecretStore } from '../secret-store';
import { fakeSecretManager } from './gcp-sm-fake.test-support';
import type { WritableSecretBackend } from './types';

const A = 'REMOTE_A';
const B = 'REMOTE_B';
const REFUSED = 'REMOTE_REFUSED';
const OTHER = 'REMOTE_OTHER';
const NAMES = [A, B, OTHER, REFUSED];
const key = (name: string) => `secret/${name}`;
/** An MCP server's entry: stored beside the others, and not under `secret/`. */
const SERVER_KEY = 'mcp/client/server/REMOTE_D';

/** A made-up word, built when the test runs. It is no credential. */
const word = (label: string) => [label, 'dummy', crypto.randomBytes(5).toString('hex')].join('-');

interface StandIn {
  backend: WritableSecretBackend;
  /** The key of every entry whose value was asked for, in order. */
  valueReads: string[];
}

interface Remote {
  label: string;
  /** What the store says when the refused entry's value is asked for. */
  refusal: RegExp;
  /** Whether a read of every entry stops at the refused one. Vault's leaves it out. */
  wholeReadStops: boolean;
  make(values: Record<string, string>): StandIn;
}

const answer = (status: number, body: unknown = {}) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => body,
  text: async () => JSON.stringify(body),
});

const VAULT_ADDR = 'http://127.0.0.1:8200';

const vault: Remote = {
  label: 'Vault',
  refusal: new RegExp(`Vault: permission denied reading "${key(REFUSED)}"`),
  wholeReadStops: false,
  make(values) {
    const valueReads: string[] = [];
    const data = `${VAULT_ADDR}/v1/secret/data/`;
    vi.stubGlobal('fetch', async (url: string, init?: { method?: string }) => {
      const method = init?.method ?? 'GET';
      if (method === 'LIST' && url === `${VAULT_ADDR}/v1/secret/metadata/secret`) {
        return answer(200, { data: { keys: [...NAMES, 'folder/'] } });
      }
      if (method === 'GET' && url.startsWith(data)) {
        const entry = url.slice(data.length);
        if (!Object.prototype.hasOwnProperty.call(values, entry)) return answer(404);
        valueReads.push(entry);
        if (entry === key(REFUSED)) return answer(403);
        return answer(200, { data: { data: { value: values[entry] } } });
      }
      throw new Error(`Vault stand-in: no route for ${method} ${url}`);
    });
    return { backend: new VaultBackend({ addr: VAULT_ADDR, token: word('vault-token') }), valueReads };
  },
};

const GCP_PROJECT = 'remote-names-project';

const gcp: Remote = {
  label: 'GCP Secret Manager',
  refusal: new RegExp(`GCP Secret Manager: insufficient IAM permissions on .* to read ${REFUSED}\\.`),
  wholeReadStops: true,
  make(values) {
    const valueReads: string[] = [];
    const project = fakeSecretManager(GCP_PROJECT);
    for (const name of NAMES) project.put(name, values[key(name)]);
    project.put(encodeStoreKey(SERVER_KEY), values[SERVER_KEY], { 'secretless-ai': 'store-key' });
    vi.stubGlobal('fetch', async (url: string, init?: { method?: string; body?: string }) => {
      const access = /\/secrets\/([^/]+)\/versions\/latest:access$/.exec(new URL(url).pathname);
      if (access) {
        valueReads.push(access[1] === encodeStoreKey(SERVER_KEY) ? SERVER_KEY : key(access[1]));
        if (access[1] === REFUSED) return answer(403, { error: { code: 403, status: 'PERMISSION_DENIED' } });
      }
      return project.fetch(url, init);
    });
    const backend = new GCPSecretManagerBackend({ projectId: GCP_PROJECT });
    // A token already held, so no credential is looked for.
    const held = backend as unknown as { accessToken: string; tokenExpiry: number };
    held.accessToken = word('gcp-token');
    held.tokenExpiry = Date.now() + 3600_000;
    return { backend, valueReads };
  },
};

const onePassword: Remote = {
  label: '1Password',
  refusal: /1Password command failed \(op item get\)\.\n\s+\[ERROR\] the stand-in refused this item/,
  wholeReadStops: true,
  make(values) {
    const valueReads: string[] = [];
    const items = Object.keys(values).map((title, index) => ({ id: `item-${index}`, title }));
    op.run = (args) => {
      const sub = `${args[0]} ${args[1]}`;
      if (sub === 'vault get') return JSON.stringify({ id: 'vault-remote-names' });
      if (sub === 'item list') return JSON.stringify(items);
      if (sub === 'item get') {
        const item = items.find((i) => i.id === args[2]);
        if (!item) throw new Error('op stand-in: no such item');
        valueReads.push(item.title);
        if (item.title === key(REFUSED)) {
          throw Object.assign(new Error('Command failed: op item get'), { stderr: '[ERROR] the stand-in refused this item\n' });
        }
        return JSON.stringify({ value: values[item.title] });
      }
      throw new Error(`op stand-in: no answer for op ${sub}`);
    };
    return { backend: new OnePasswordBackend(), valueReads };
  },
};

describe.each([vault, gcp, onePassword])('$label: --only reads the named entries and no other', (remote) => {
  let values: Record<string, string>;
  let standIn: StandIn;
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-remote-names-'));
    values = Object.fromEntries([...NAMES.map(key), SERVER_KEY].map((k) => [k, word('value')]));
    standIn = remote.make(values);
  });

  afterEach(() => {
    op.run = undefined;
    vi.unstubAllGlobals();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const refusalOf = (loading: Promise<unknown>) => loading.then(() => 'not refused', (err: Error) => err.message);

  it('listKeyNames names the entries under the prefix, the refused one too, and asks for no value', async () => {
    const names = await standIn.backend.listKeyNames!('secret');

    expect([...names].sort()).toEqual(NAMES.map(key).sort());
    expect(standIn.valueReads).toEqual([]);
  });

  it('a load of two names returns both, whatever the store says of a third, and asks for those two values alone', async () => {
    const loaded = await new SecretStore({ backend: standIn.backend }).loadScoped([A, B.toLowerCase()]);

    expect(loaded.secrets).toEqual({ [A]: values[key(A)], [B]: values[key(B)] });
    expect([...loaded.unrequested].sort()).toEqual([OTHER, REFUSED]);
    expect(standIn.valueReads).toEqual([key(A), key(B)]);
  });

  it('the same load through the value cache asks for the same two values', async () => {
    const cached = new CachedBackend(standIn.backend, { storeDir: path.join(dir, 'cache') });

    const loaded = await new SecretStore({ backend: cached }).loadScoped([A, B]);

    expect(loaded.secrets).toEqual({ [A]: values[key(A)], [B]: values[key(B)] });
    expect(standIn.valueReads).toEqual([key(A), key(B)]);
  });

  it('a refused entry that is named stops the load, with the store\'s own words', async () => {
    const refusal = await refusalOf(new SecretStore({ backend: standIn.backend }).loadScoped([A, REFUSED]));

    expect(refusal).toMatch(remote.refusal);
    expect(standIn.valueReads).not.toContain(key(OTHER));
    expect(standIn.valueReads).not.toContain(key(B));
  });

  it('a name that is not stored is refused with its near miss, before any value is asked for', async () => {
    const refusal = await refusalOf(new SecretStore({ backend: standIn.backend }).loadScoped([A, 'REMOTE_OTHR']));

    expect(refusal).toContain('Requested secret not found in the store: REMOTE_OTHR');
    expect(refusal).toContain(`Did you mean:  REMOTE_OTHR -> ${OTHER}`);
    expect(standIn.valueReads).toEqual([]);
  });

  it('CONTROL: a load of everything asks for every value under the prefix, the refused one too', async () => {
    const refusal = await refusalOf(new SecretStore({ backend: standIn.backend }).loadSecrets());

    if (remote.wholeReadStops) {
      expect(refusal).toMatch(remote.refusal);
      expect(standIn.valueReads).toContain(key(REFUSED));
    } else {
      expect(refusal).toBe('not refused');
      expect([...standIn.valueReads].sort()).toEqual(NAMES.map(key).sort());
    }
    expect(standIn.valueReads).not.toContain(SERVER_KEY);
  });
});

describe('what each listing names, and what it is refused for', () => {
  afterEach(() => {
    op.run = undefined;
    vi.unstubAllGlobals();
  });

  const all = () => Object.fromEntries([...NAMES.map(key), SERVER_KEY].map((k) => [k, word('value')]));

  it('GCP Secret Manager and 1Password name an MCP server\'s entry under its own prefix only', async () => {
    for (const remote of [gcp, onePassword]) {
      const { backend, valueReads } = remote.make(all());

      expect(await backend.listKeyNames!('mcp')).toEqual([SERVER_KEY]);
      expect(await backend.listKeyNames!('mcp/client/server')).toEqual([SERVER_KEY]);
      expect(await backend.listKeyNames!('secret/REMOTE')).toEqual([]);
      expect(valueReads).toEqual([]);
    }
  });

  it('Vault names one level, as its prefix read goes: a folder is left out, and an empty prefix is no key', async () => {
    const { backend, valueReads } = vault.make(all());
    vi.stubGlobal('fetch', async (url: string, init?: { method?: string }) => {
      expect(init?.method).toBe('LIST');
      return url.endsWith('/metadata/mcp') ? answer(200, { data: { keys: ['client/'] } }) : answer(404);
    });

    expect(await backend.listKeyNames!('mcp')).toEqual([]);
    expect(await backend.listKeyNames!('nothing-here')).toEqual([]);
    expect(valueReads).toEqual([]);
  });

  it('a listing the store refuses is an error, not an empty store', async () => {
    const vaultBackend = vault.make(all()).backend;
    vi.stubGlobal('fetch', async () => answer(403));
    await expect(vaultBackend.listKeyNames!('secret')).rejects.toThrow('Vault: permission denied listing "secret"');
    await expect(new SecretStore({ backend: vaultBackend }).loadScoped([A])).rejects.toThrow('Vault: permission denied listing "secret"');

    const gcpBackend = gcp.make(all()).backend;
    vi.stubGlobal('fetch', async () => answer(403, { error: { code: 403, status: 'PERMISSION_DENIED' } }));
    await expect(gcpBackend.listKeyNames!('secret')).rejects.toThrow(/insufficient IAM permissions on .*\. Grant 'Secret Manager Viewer' role\./);

    const opBackend = onePassword.make(all()).backend;
    const answered = op.run!;
    op.run = (args) => {
      if (args[0] === 'item' && args[1] === 'list') {
        throw Object.assign(new Error('Command failed: op item list'), { stderr: '[ERROR] the stand-in refused the list\n' });
      }
      return answered(args);
    };
    await expect(opBackend.listKeyNames!('secret')).rejects.toThrow(/1Password command failed \(op item list\)/);
  });

  it('1Password with no vault of this name holds no names', async () => {
    op.run = (args) => {
      if (args[0] === 'vault' && args[1] === 'get') throw new Error('op stand-in: no such vault');
      if (args[0] === 'vault' && args[1] === 'list') return JSON.stringify([{ id: 'vault-other', name: 'Other' }]);
      throw new Error(`op stand-in: no answer for op ${args[0]} ${args[1]}`);
    };

    expect(await new OnePasswordBackend().listKeyNames('secret')).toEqual([]);
  });
});
