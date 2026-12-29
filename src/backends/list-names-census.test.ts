/**
 * `secret list` prints the stored names and asks the store for no value. These
 * cells run the command over every backend that can list names, on the same
 * stand-ins `exact-read-census.test.ts` uses, and record what the store was
 * asked. The Linux keyring and the local file have no way to list without
 * their values (`KeyListing` in ./types), so they are not here.
 *
 * No cell reaches a real store: `security` is a recorder program, `op` is
 * answered through execFileSync, and Vault and Secret Manager through fetch.
 * Every stored value is made when the test runs.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as child_process from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { WritableSecretBackend } from './types';
import { MacOSKeychainBackend } from './keychain-macos';
import { OnePasswordBackend } from './onepassword';
import { VaultBackend } from './vault';
import { GCPSecretManagerBackend } from './gcp-sm';
import { CachedBackend } from './cache';
import { makeSecurityRecorder, type Recorder } from './child-recorder.test-support';
import { fakeSecretManager, type FakeSecretManager } from './gcp-sm-fake.test-support';
import { SecretStore } from '../secret-store';
import { runSecret } from '../commands/secrets';

// As in exact-read-census.test.ts: only `op` is answered here.
vi.mock('child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('child_process')>();
  return { ...actual, execFileSync: vi.fn(actual.execFileSync) };
});

/** A value made for this run, so no file holds one. */
const madeValue = () => crypto.randomBytes(12).toString('hex');

/** `secret list` over `backend`: what it printed on each stream, and its exit. */
async function list(backend: WritableSecretBackend, ...flags: string[]): Promise<{ exit: number; out: string; err: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const log = vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { out.push(a.join(' ')); });
  const error = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { err.push(a.join(' ')); });
  try {
    const exit = await runSecret(['list', ...flags], { createStore: () => new SecretStore({ backend }) });
    return { exit, out: out.join('\n'), err: err.join('\n') };
  } finally {
    log.mockRestore();
    error.mockRestore();
  }
}

/** What `secret list` prints for `names` on a store that answers, before any note. */
function listed(backendName: string, names: string[]): string {
  return [
    `\n  ${names.length} secret(s):\n`,
    ...names.map((name) => `    ${name}`),
    '',
    `  Scope: global (${backendName} backend) — shared across all projects on this machine`,
  ].join('\n');
}

describe('`secret list` asks the store for names and for no value', () => {
  describe('keychain-macos', () => {
    let dir: string;
    let recorder: Recorder;

    beforeEach(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-list-census-'));
      recorder = makeSecurityRecorder();
    });
    afterEach(() => {
      fs.rmSync(dir, { recursive: true, force: true });
      recorder.cleanup();
    });

    const over = (program: string) => new MacOSKeychainBackend({ storeDir: dir }, { securityProgram: program });
    const indexOf = (keys: string[]) => fs.writeFileSync(path.join(dir, 'keychain-index.json'), JSON.stringify(keys));

    /** The backend over the recorder holding `names`, and the argv of each call made after they were stored. */
    async function holding(names: string[]) {
      const backend = over(recorder.program);
      for (const name of names) await backend.store(`secret/${name}`, madeValue());
      const from = recorder.calls().length;
      return { backend, calls: () => recorder.calls().slice(from).map((c) => c.argv) };
    }
    const asksForAValue = (argv: string[]) => argv.some((arg) => ['-w', '-g', '-i'].includes(arg));

    it('starts no child whose arguments ask for a password, and prints the names sorted', async () => {
      const { backend, calls } = await holding(['CHARLIE', 'ALPHA', 'BRAVO']);
      const { exit, out } = await list(backend);
      expect(calls().filter(asksForAValue)).toEqual([]);
      expect(calls().map((argv) => argv[0])).toEqual(Array(3).fill('find-generic-password'));
      expect(out.startsWith(listed('keychain-macos', ['ALPHA', 'BRAVO', 'CHARLIE']))).toBe(true);
      expect(out).not.toContain('Not listed:');
      expect(exit).toBe(0);
    });

    it('prints the names and exits 0 where every value is refused with exit status 36', async () => {
      const { backend, calls } = await holding(['ALPHA', 'BRAVO']);
      recorder.setMode({ kind: 'values-refused' });
      const { exit, out, err } = await list(backend);
      expect({ exit, err }).toEqual({ exit: 0, err: '' });
      expect(out.startsWith(listed('keychain-macos', ['ALPHA', 'BRAVO']))).toBe(true);
      expect(calls().filter(asksForAValue)).toEqual([]);
      // CONTROL: this stand-in does refuse a value.
      await expect(backend.resolve('secret/ALPHA', { exact: true })).rejects.toThrow('security exit status: 36');
    });

    it('counts a name of the index that has no entry on one line after the list, and does not print it', async () => {
      const { backend } = await holding(['ALPHA']);
      indexOf(['secret/GONE', 'secret/ALPHA', 'mcp/client/server/ELSEWHERE']);
      const one = await list(backend);
      expect(one.exit).toBe(0);
      expect(one.out.startsWith(listed('keychain-macos', ['ALPHA']))).toBe(true);
      expect(one.out.split('\n').filter((l) => l.includes('Not listed:')))
        .toEqual(['  Not listed: 1 name of the key index with no entry in the Keychain.']);
      expect(one.out).not.toContain('GONE');
      expect(one.err).toBe('');

      indexOf(['secret/GONE', 'secret/ALPHA', 'secret/GONE_TOO']);
      expect((await list(backend)).out).toContain('  Not listed: 2 names of the key index with no entry in the Keychain.');
      const json = JSON.parse((await list(backend, '--json')).out) as { count: number; indexedWithoutEntry?: number };
      expect([json.count, json.indexedWithoutEntry]).toEqual([1, 2]);
    });

    it('--all-profiles counts them for each profile', async () => {
      const { backend } = await holding(['ALPHA']);
      indexOf(['secret/GONE', 'secret/ALPHA']);
      const savedHome = process.env.HOME;
      process.env.HOME = dir;
      fs.mkdirSync(path.join(dir, '.secretless-ai'));
      fs.writeFileSync(path.join(dir, '.secretless-ai', 'config.json'), JSON.stringify({
        profiles: { home: { backend: 'keychain' }, work: { backend: 'keychain' } },
      }));
      const out: string[] = [];
      const log = vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { out.push(a.join(' ')); });
      const openProfile = () => new SecretStore({ backend });
      try {
        expect(await runSecret(['list', '--all-profiles'], { openProfile })).toBe(0);
        expect(out.join('\n')).toContain('  Not listed: 2 names of the key index with no entry in the Keychain (home 1, work 1).');
        out.length = 0;
        expect(await runSecret(['list', '--all-profiles', '--json'], { openProfile })).toBe(0);
      } finally {
        log.mockRestore();
        if (savedHome === undefined) delete process.env.HOME;
        else process.env.HOME = savedHome;
      }
      const { profiles } = JSON.parse(out.join('\n')) as { profiles: Array<{ indexedWithoutEntry?: number }> };
      expect(profiles.map((p) => p.indexedWithoutEntry)).toEqual([1, 1]);
    });

    it('prints the empty-store text for an empty store, and the count under it when the index names entries that are gone', async () => {
      const empty = await list(over(recorder.program));
      expect(empty.exit).toBe(0);
      expect(empty.out).toBe([
        '\n  No secrets stored.',
        '  Scope: global (keychain-macos backend) — shared across all projects on this machine',
        '  Store one:    npx secretless-ai secret set MY_KEY   (prompts, input hidden)',
        '  Import .env:  npx secretless-ai import .env\n',
      ].join('\n'));
      expect(recorder.calls()).toEqual([]);

      indexOf(['secret/GONE']);
      const gone = await list(over(recorder.program));
      expect(gone.exit).toBe(0);
      expect(gone.out).toContain('No secrets stored.');
      expect(gone.out).toContain('  Not listed: 1 name of the key index with no entry in the Keychain.');
    });

    it.each([
      ['security cannot be started', () => path.join(dir, 'no-such-security'), 'security could not be started: ENOENT'],
      ['security answers for nothing', () => {
        recorder.setMode({ kind: 'fail', status: 50, stderr: 'security: no answer\n' });
        return recorder.program;
      }, 'security exit status: 50'],
    ])('where %s it says so, exits 1 and prints no empty list', async (_label, program, reason) => {
      indexOf(['secret/ALPHA', 'secret/BRAVO']);
      const { exit, out, err } = await list(over(program()));
      expect(exit).toBe(1);
      expect(err).toContain('Error: Could not read 2 entries from the keychain-macos store:');
      expect(err).toContain(reason);
      expect(out).toBe('');
    });
  });

  describe('1password', () => {
    const ran: string[] = [];
    let titles: string[] = [];
    let signedIn = true;

    beforeEach(() => {
      ran.length = 0;
      signedIn = true;
      vi.mocked(child_process.execFileSync).mockImplementation(((cmd: string, args: string[]) => {
        if (cmd !== 'op') throw new Error(`census stub: refused ${cmd}`);
        const sub = `${args[0]} ${args[1]}`;
        ran.push(sub);
        if (!signedIn) throw Object.assign(new Error('Command failed: op'), { stderr: '[ERROR] you are not currently signed in' });
        if (sub === 'vault get') return JSON.stringify({ id: 'census-vault' });
        if (sub === 'item list') return JSON.stringify(titles.map((title, i) => ({ id: `item-${i}`, title })));
        if (sub === 'item get') return JSON.stringify({ value: madeValue() });
        throw new Error(`census stub: no answer for op ${sub}`);
      }) as unknown as typeof child_process.execFileSync);
    });
    afterEach(() => {
      vi.mocked(child_process.execFileSync).mockReset();
    });

    it('runs no item get, and prints the names sorted, a title two items carry once', async () => {
      titles = ['secret/BRAVO', 'mcp/client/server/ELSEWHERE', 'secret/ALPHA', 'secret/BRAVO'];
      const { exit, out } = await list(new OnePasswordBackend());
      expect(ran).toEqual(['vault get', 'item list']);
      expect(out).toBe(`${listed('1password', ['ALPHA', 'BRAVO'])}\n`);
      expect(exit).toBe(0);
    });

    it('where op is not signed in it says so, exits 1 and prints no empty list', async () => {
      signedIn = false;
      const { exit, out, err } = await list(new OnePasswordBackend());
      expect({ exit, out }).toEqual({ exit: 1, out: '' });
      expect(err).toContain('1Password command failed (op vault list).');
      expect(err).toContain('you are not currently signed in');
    });
  });

  describe('vault', () => {
    const ADDR = 'http://127.0.0.1:8200';
    /** Entries under `secret/`, each with its value and whether its latest version was deleted. */
    let held: Map<string, { value: string; deletionTime: string }>;
    let requests: string[];
    let metadataStatus: number;

    const answer = (status: number, body: unknown = {}) => ({
      ok: status < 300, status, json: async () => body, text: async () => JSON.stringify(body),
    });

    beforeEach(() => {
      held = new Map();
      requests = [];
      metadataStatus = 200;
      vi.stubGlobal('fetch', vi.fn(async (input: string, init?: { method?: string }) => {
        const url = new URL(input);
        if (url.origin !== ADDR) throw new Error(`census stub: refused a request to ${url.origin}`);
        const method = init?.method ?? 'GET';
        requests.push(`${method} ${url.pathname}`);
        if (method === 'LIST') return held.size === 0 ? answer(404) : answer(200, { data: { keys: [...held.keys(), 'nested/'] } });
        const [, section, name] = /^\/v1\/secret\/(data|metadata)\/secret(?:\/(.+))?$/.exec(url.pathname) ?? [];
        const entry = held.get(name);
        if (!entry) return answer(404);
        if (section === 'data' && method === 'DELETE') {
          entry.deletionTime = new Date(Date.now() - 1000).toISOString();
          return answer(204);
        }
        if (section === 'data') return entry.deletionTime ? answer(404) : answer(200, { data: { data: { value: entry.value } } });
        if (metadataStatus !== 200) return answer(metadataStatus);
        return answer(200, { data: { current_version: 1, versions: { 1: { deletion_time: entry.deletionTime, destroyed: false } } } });
      }));
    });
    afterEach(() => {
      vi.unstubAllGlobals();
    });

    function holding(names: string[]): VaultBackend {
      held = new Map(names.map((name) => [name, { value: madeValue(), deletionTime: '' }]));
      return new VaultBackend({ addr: ADDR, token: madeValue() });
    }
    const valueRequests = () => requests.filter((r) => r.startsWith('GET /v1/secret/data/'));

    it('sends no request to the data path, and prints the names sorted', async () => {
      const { exit, out } = await list(holding(['BRAVO', 'ALPHA']));
      expect(valueRequests()).toEqual([]);
      expect(out).toBe(`${listed('vault', ['ALPHA', 'BRAVO'])}\n`);
      expect(exit).toBe(0);
    });

    it('does not print a name `secret rm` removed, which the metadata LIST still names', async () => {
      const backend = holding(['ALPHA', 'BRAVO']);
      expect(await new SecretStore({ backend }).removeSecret('BRAVO')).toBe(true);
      const { out } = await list(backend);
      expect(out).toBe(`${listed('vault', ['ALPHA'])}\n`);
      expect(valueRequests()).toEqual([]);
    });

    it('prints an entry whose deletion time is still to come', async () => {
      const backend = holding(['ALPHA']);
      held.get('ALPHA')!.deletionTime = new Date(Date.now() + 3_600_000).toISOString();
      expect((await list(backend)).out).toContain('1 secret(s):');
    });

    it('prints every listed name for a token that may list and may not read metadata', async () => {
      const backend = holding(['ALPHA', 'BRAVO']);
      metadataStatus = 403;
      const { exit, out } = await list(backend);
      expect(out).toBe(`${listed('vault', ['ALPHA', 'BRAVO'])}\n`);
      expect(exit).toBe(0);
      expect(valueRequests()).toEqual([]);
    });

    it('names an entry whose metadata read fails, and exits 1', async () => {
      const backend = holding(['ALPHA']);
      metadataStatus = 500;
      const { exit, err } = await list(backend);
      expect(exit).toBe(1);
      expect(err).toContain('Error: Could not read 1 entry from the vault store:');
      expect(err).toContain('Vault: metadata read failed (HTTP 500)');
    });

    it('behind the value cache it still asks for names only', async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-list-census-cache-'));
      try {
        const { exit } = await list(new CachedBackend(holding(['ALPHA']), { storeDir: dir }));
        expect(exit).toBe(0);
        expect(valueRequests()).toEqual([]);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });

    it('prints the empty-store text for an empty store', async () => {
      const { exit, out } = await list(holding([]));
      expect(exit).toBe(0);
      expect(out).toContain('No secrets stored.');
    });

    it('where Vault cannot be reached it says so, exits 1 and prints no empty list', async () => {
      const backend = holding(['ALPHA']);
      vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('connect ECONNREFUSED 127.0.0.1:8200'); }));
      const { exit, out, err } = await list(backend);
      expect({ exit, out }).toEqual({ exit: 1, out: '' });
      expect(err).toContain('ECONNREFUSED');
    });
  });

  describe('gcp-sm', () => {
    const PROJECT = 'census-project';
    let project: FakeSecretManager;

    beforeEach(() => {
      project = fakeSecretManager(PROJECT);
      vi.stubGlobal('fetch', vi.fn(project.fetch));
    });
    afterEach(() => {
      vi.unstubAllGlobals();
    });

    /** A backend over the fake project whose token is already held, so no sign-in runs. */
    function backend(): GCPSecretManagerBackend {
      const b = new GCPSecretManagerBackend({ projectId: PROJECT });
      Object.assign(b, { accessToken: madeValue(), tokenExpiry: Date.now() + 3_600_000 });
      return b;
    }

    it('accesses no version, sends the list request alone, and prints the plain names sorted', async () => {
      const writer = backend();
      for (const key of ['secret/BRAVO', 'secret/ALPHA', 'mcp/client/server/ELSEWHERE']) await writer.store(key, madeValue());
      project.requests.length = 0;
      project.valueReads.length = 0;
      const { exit, out } = await list(backend());
      expect(project.valueReads).toEqual([]);
      expect(project.requests).toEqual([`GET /v1/projects/${PROJECT}/secrets?pageSize=100`]);
      expect(out).toContain('\n  2 secret(s):\n\n    ALPHA\n    BRAVO\n');
      expect(out).not.toContain('Values not checked');
      expect(exit).toBe(0);
    });

    it('where the project cannot be listed it says so, exits 1 and prints no empty list', async () => {
      vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false, status: 403, json: async () => ({}), text: async () => '' })));
      const { exit, out, err } = await list(backend());
      expect({ exit, out }).toEqual({ exit: 1, out: '' });
      expect(err).toContain(`insufficient IAM permissions on project ${PROJECT}`);
    });
  });
});
