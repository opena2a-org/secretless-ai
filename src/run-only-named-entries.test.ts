// `run --only A,B` and `env --only A,B` read the whole store and kept A and B.
// So an entry the store refused stopped a command that had not named it, and
// every stored value was held in memory to hand over two. These tests put a
// stand-in store behind the two commands: it refuses one entry, and it records
// every key whose value it is asked for.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { BackendHealth, ResolveOptions, WritableSecretBackend } from './backends/types';

const standIn = vi.hoisted(() => ({ backend: undefined as unknown }));
vi.mock('./backends/factory', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./backends/factory')>()),
  createBackend: () => standIn.backend,
}));

import { runRun, runEnv } from './commands/env-run';
import { SecretStore } from './secret-store';

// Made-up words, joined when the test runs. None is a credential.
const word = (...parts: string[]) => parts.join('-');
const FIRST = 'ONLY_FIRST';
const SECOND = 'ONLY_SECOND';
const REFUSED = 'ONLY_REFUSED';
const OTHER = 'ONLY_OTHER';
const MIXED = 'Only_Mixed';
const VALUES: Record<string, string> = {
  [FIRST]: word('first', 'dummy', 'word'),
  [SECOND]: word('second', 'dummy', 'word'),
  [REFUSED]: word('refused', 'dummy', 'word'),
  [OTHER]: word('other', 'dummy', 'word'),
  [MIXED]: word('mixed', 'dummy', 'word'),
};
const REFUSAL = `the stand-in store refused secret/${REFUSED}`;

/** A store that refuses one entry and records each key whose value it is asked for. */
class CountingStore implements WritableSecretBackend {
  readonly name = 'stand-in';
  /** Every key whose value was asked for, in order. */
  readonly valueRequests: string[] = [];
  /** How many reads were of a prefix and not of one entry. */
  prefixReads = 0;
  nameListings = 0;
  private readonly entries = new Map<string, string>();

  constructor(values: Record<string, string>, private readonly refused: string) {
    for (const [name, value] of Object.entries(values)) this.entries.set(`secret/${name}`, value);
  }

  async resolve(secretPath: string, options?: ResolveOptions): Promise<Record<string, string>> {
    if (!options?.exact) this.prefixReads++;
    const found: Record<string, string> = {};
    for (const [key, value] of this.entries) {
      if (options?.exact ? key !== secretPath : key !== secretPath && !key.startsWith(`${secretPath}/`)) continue;
      this.valueRequests.push(key);
      if (key === `secret/${this.refused}`) throw new Error(REFUSAL);
      found[key] = value;
    }
    return found;
  }

  async listKeyNames(prefix: string): Promise<string[]> {
    this.nameListings++;
    return [...this.entries.keys()].filter((key) => key === prefix || key.startsWith(`${prefix}/`));
  }

  async store(key: string, value: string): Promise<void> { this.entries.set(key, value); }
  async delete(key: string): Promise<boolean> { return this.entries.delete(key); }
  async healthCheck(): Promise<BackendHealth> { return { healthy: true, latencyMs: 0 }; }
}

describe('--only reads the named entries and no other', () => {
  let home: string;
  let seenFile: string;
  let backend: CountingStore;
  let stdout: string;
  let stderr: string;

  /** A command that writes the variables it holds, of the names above, to `seenFile`. */
  const report = () => ['node', '-e', `
    const seen = {};
    for (const name of ${JSON.stringify(Object.keys(VALUES))}) {
      if (process.env[name] !== undefined) seen[name] = process.env[name];
    }
    require('fs').writeFileSync(${JSON.stringify(seenFile)}, JSON.stringify(seen));
  `];
  const seen = (): Record<string, string> | null =>
    (fs.existsSync(seenFile) ? JSON.parse(fs.readFileSync(seenFile, 'utf-8')) : null);
  const key = (name: string) => `secret/${name}`;

  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-only-named-'));
    seenFile = path.join(home, 'seen.json');
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
    vi.stubEnv('SECRETLESS_PROFILE', '');
    // `env` refuses inside an AI tool's runtime; these tests are not about that.
    for (const marker of ['CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'CURSOR_TRACE_ID', 'AIDER_MODEL']) vi.stubEnv(marker, '');
    // The shell these tests run in exports none of the stored names.
    for (const name of Object.keys(VALUES)) vi.stubEnv(name, undefined as unknown as string);
    backend = new CountingStore(VALUES, REFUSED);
    standIn.backend = backend;
    stdout = '';
    stderr = '';
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk: unknown) => { stdout += String(chunk); return true; });
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => { stderr += String(chunk); return true; });
    vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => { stderr += `${args.join(' ')}\n`; });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('CONTROL: the stand-in is the store the commands read, and it refuses its one entry', async () => {
    const store = new SecretStore();
    expect(store.backendName).toBe('stand-in');
    expect(await store.getSecret(FIRST)).toBe(VALUES[FIRST]);
    await expect(store.getSecret(REFUSED)).rejects.toThrow(REFUSAL);
  });

  it('run --only of two names runs the command with both values, whatever the store says of a third', async () => {
    const code = await runRun(['--only', `${FIRST},${SECOND}`, '--', ...report()]);

    expect(stderr).toBe('');
    expect(code).toBe(0);
    expect(seen()).toEqual({ [FIRST]: VALUES[FIRST], [SECOND]: VALUES[SECOND] });
  });

  it('env --only of two names prints both', async () => {
    const code = await runEnv(['--only', `${FIRST},${SECOND}`]);

    expect(stderr).toBe('');
    expect(code).toBe(0);
    expect(stdout).toBe(`export ${FIRST}='${VALUES[FIRST]}'\nexport ${SECOND}='${VALUES[SECOND]}'\n`);
  });

  it('run --only A,B asks the store for the values of A and B and nothing else', async () => {
    await runRun(['--only', `${FIRST},${SECOND}`, '--', ...report()]);

    expect(backend.valueRequests).toEqual([key(FIRST), key(SECOND)]);
    expect(backend.prefixReads).toBe(0);
    expect(backend.nameListings).toBe(1);
  });

  it('env --only A,B asks the store for the values of A and B and nothing else', async () => {
    await runEnv(['--only', `${FIRST},${SECOND}`]);

    expect(backend.valueRequests).toEqual([key(FIRST), key(SECOND)]);
    expect(backend.prefixReads).toBe(0);
  });

  it('CONTROL: without --only every entry is read, so the refused one stops the command', async () => {
    const code = await runRun(['--', ...report()]);

    expect(code).toBe(1);
    expect(stderr).toContain(REFUSAL);
    expect(seen()).toBeNull();
    expect(backend.prefixReads).toBe(1);
  });

  it('a refused entry that --only names stops run: exit 1, the store\'s own words, command not run', async () => {
    const code = await runRun(['--only', `${FIRST},${REFUSED}`, '--', ...report()]);

    expect(code).toBe(1);
    expect(stderr).toContain(REFUSAL);
    expect(seen()).toBeNull();
    // Stopped by the entry it named: no other entry was asked for.
    expect(backend.valueRequests).toEqual([key(FIRST), key(REFUSED)]);
  });

  it('a refused entry that --only names stops env: exit 1, nothing printed', async () => {
    const code = await runEnv(['--only', `${REFUSED},${SECOND}`]);

    expect(code).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toContain(REFUSAL);
    expect(backend.valueRequests).toEqual([key(SECOND), key(REFUSED)]);
  });

  it('a name that is not stored is refused as before, with its near miss, and no value is asked for', async () => {
    const code = await runRun(['--only', `${FIRST},ONLY_SECND`, '--', ...report()]);

    expect(code).toBe(1);
    expect(stderr).toContain('Requested secret not found in the store: ONLY_SECND');
    expect(stderr).toContain('Nothing was injected and the command was not run.');
    expect(stderr).toContain(`Did you mean:  ONLY_SECND -> ${SECOND}`);
    expect(stderr).toContain('Fix:     secretless-ai secret set ONLY_SECND');
    expect(seen()).toBeNull();
    expect(backend.valueRequests).toEqual([]);
  });

  it('an empty --only is refused as before, and nothing is asked of the store', async () => {
    for (const empty of ['', ',,']) {
      const code = await runRun(['--only', empty, '--', ...report()]);
      expect(code).toBe(1);
    }

    expect(stderr).toContain('--only was given but named no secrets.');
    expect(seen()).toBeNull();
    expect(backend.valueRequests).toEqual([]);
    expect(backend.nameListings).toBe(0);
  });

  it('a name is matched without case as before, and the command gets it under its stored name', async () => {
    const code = await runRun(['--only', `${MIXED.toUpperCase()},${FIRST.toLowerCase()}`, '--', ...report()]);

    expect(stderr).toBe('');
    expect(code).toBe(0);
    expect(seen()).toEqual({ [FIRST]: VALUES[FIRST], [MIXED]: VALUES[MIXED] });
    expect(backend.valueRequests).toEqual([key(FIRST), key(MIXED)]);
  });

  it('the names --only did not ask for are still known, so a shell that exports one does not pass it on', async () => {
    vi.stubEnv(OTHER, word('exported', 'dummy', 'word'));

    const code = await runRun(['--only', FIRST, '--', ...report()]);

    expect(code).toBe(0);
    expect(seen()).toEqual({ [FIRST]: VALUES[FIRST] });
    expect(stderr).toContain(`--only left ${OTHER} out of the command's environment`);
    expect(backend.valueRequests).toEqual([key(FIRST)]);
  });

  it('a name the listing holds and the store does not is not found, and is not offered as a near miss', async () => {
    // The record of names outlived the entry: the read of that one entry says so.
    backend.resolve = async (secretPath, options) => {
      backend.valueRequests.push(secretPath);
      return options?.exact && secretPath !== key(SECOND) ? { [secretPath]: VALUES[FIRST] } : {};
    };

    const store = new SecretStore();
    const refusal = await store.loadSecrets([FIRST, SECOND]).then(() => null, (err: Error) => err.message);

    expect(refusal).toContain(`Requested secret not found in the store: ${SECOND}`);
    expect(refusal).not.toContain('Did you mean');
    expect(backend.valueRequests).toEqual([key(FIRST), key(SECOND)]);
  });

  it('a store that cannot name its entries without their values is read whole, as before', async () => {
    const whole = new CountingStore({ [FIRST]: VALUES[FIRST], [SECOND]: VALUES[SECOND], [OTHER]: VALUES[OTHER] }, REFUSED);
    (whole as { listKeyNames?: unknown }).listKeyNames = undefined;

    const loaded = await new SecretStore({ backend: whole }).loadScoped([FIRST]);

    expect(loaded).toEqual({ secrets: { [FIRST]: VALUES[FIRST] }, unrequested: [SECOND, OTHER] });
    expect(whole.prefixReads).toBe(1);
    expect(whole.valueRequests).toEqual([key(FIRST), key(SECOND), key(OTHER)]);
  });
});
