// `listKeyNames` is what `run --only` and `env --only` match names against
// before they read the named entries. It answers from the backend's own
// record of its keys: these tests hold that no OS-keychain program is started
// for it, and that a scoped load then asks the keychain for the named entries
// alone. The `security` and `secret-tool` programs are recorders (see
// child-recorder.test-support.ts); nothing here touches a real keychain.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { MacOSKeychainBackend } from './keychain-macos';
import { LinuxKeychainBackend } from './keychain-linux';
import { LocalBackend } from './local';
import { CachedBackend } from './cache';
import { SecretStore } from '../secret-store';
import type { WritableSecretBackend } from './types';
import { makeSecurityRecorder, makeSecretToolRecorder, randomValue, type Recorder } from './child-recorder.test-support';

const KEYS = ['secret/NAMES_A', 'secret/NAMES_B', 'secret/NAMES_C', 'mcp/client/server/NAMES_D'];
const UNDER_SECRET = KEYS.slice(0, 3);

let dir: string;
let values: Record<string, string>;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-key-names-'));
  values = Object.fromEntries(KEYS.map((key) => [key, randomValue(20)]));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

async function fill(backend: WritableSecretBackend): Promise<void> {
  for (const key of KEYS) await backend.store(key, values[key]);
}

/** The recorded calls that name `key` among their arguments. */
const callsFor = (recorder: Recorder, from: number, key: string) =>
  recorder.calls().slice(from).filter((call) => call.argv.includes(key));

describe.each([
  {
    label: 'macOS Keychain',
    recorder: makeSecurityRecorder,
    make: (storeDir: string, program: string): WritableSecretBackend =>
      new MacOSKeychainBackend({ storeDir }, { securityProgram: program }),
  },
  {
    label: 'Linux keyring',
    recorder: makeSecretToolRecorder,
    make: (storeDir: string, program: string): WritableSecretBackend =>
      new LinuxKeychainBackend({ storeDir }, { secretToolProgram: program }),
  },
])('$label: names come from the index, values from the named entries', ({ recorder: makeRecorder, make }) => {
  let recorder: Recorder;
  let backend: WritableSecretBackend;

  beforeEach(async () => {
    recorder = makeRecorder();
    backend = make(dir, recorder.program);
    await fill(backend);
  });

  afterEach(() => {
    recorder.cleanup();
  });

  it('listKeyNames names the keys under the prefix and starts no program', async () => {
    const before = recorder.calls().length;
    expect(before).toBeGreaterThan(0);

    expect(await backend.listKeyNames!('secret')).toEqual(UNDER_SECRET);
    expect(await backend.listKeyNames!('mcp')).toEqual([KEYS[3]]);
    expect(await backend.listKeyNames!('secret/NAMES')).toEqual([]);

    expect(recorder.calls().length).toBe(before);
  });

  it('a load of two names asks the keychain for those two entries and no other', async () => {
    const before = recorder.calls().length;

    const loaded = await new SecretStore({ backend }).loadScoped(['NAMES_A', 'names_b']);

    expect(loaded.secrets).toEqual({ NAMES_A: values[KEYS[0]], NAMES_B: values[KEYS[1]] });
    expect(loaded.unrequested).toEqual(['NAMES_C']);
    expect(callsFor(recorder, before, KEYS[0]).length).toBeGreaterThan(0);
    expect(callsFor(recorder, before, KEYS[1]).length).toBeGreaterThan(0);
    expect(callsFor(recorder, before, KEYS[2])).toEqual([]);
    expect(callsFor(recorder, before, KEYS[3])).toEqual([]);
  });

  it('CONTROL: a load of everything asks the keychain for every entry under the prefix', async () => {
    const before = recorder.calls().length;

    const all = await new SecretStore({ backend }).loadSecrets();

    expect(Object.keys(all)).toEqual(['NAMES_A', 'NAMES_B', 'NAMES_C']);
    for (const key of UNDER_SECRET) expect(callsFor(recorder, before, key).length).toBeGreaterThan(0);
  });
});

describe('local file: names are the keys of the file', () => {
  it('listKeyNames names the keys under the prefix', async () => {
    const backend = new LocalBackend({ storeDir: dir, key: randomValue(16) });
    await fill(backend);

    expect(await backend.listKeyNames('secret')).toEqual(UNDER_SECRET);
    expect(await backend.listKeyNames('mcp')).toEqual([KEYS[3]]);
    expect(await backend.listKeyNames('secret/NAMES')).toEqual([]);
    expect(await new LocalBackend({ storeDir: path.join(dir, 'empty'), key: randomValue(16) }).listKeyNames('secret')).toEqual([]);
  });
});

describe('value cache: names are the store\'s, never the cache\'s', () => {
  it('passes listKeyNames to the store it wraps, and has none when the store has none', async () => {
    const inner = new LocalBackend({ storeDir: path.join(dir, 'store'), key: randomValue(16) });
    await fill(inner);
    const cached = new CachedBackend(inner, { storeDir: path.join(dir, 'cache') });
    await cached.resolve('secret');
    // Removed behind the cache's back: the cache still holds the value.
    await inner.delete(KEYS[2]);

    expect(await cached.listKeyNames!('secret')).toEqual(UNDER_SECRET.slice(0, 2));

    const bare: WritableSecretBackend = {
      name: 'no-names',
      resolve: async () => ({}),
      store: async () => {},
      delete: async () => false,
      healthCheck: async () => ({ healthy: true, latencyMs: 0 }),
    };
    expect(new CachedBackend(bare, { storeDir: path.join(dir, 'cache-2') }).listKeyNames).toBeUndefined();
  });
});
