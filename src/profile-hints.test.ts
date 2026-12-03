/**
 * Named profiles, part 3 (#181): `secret list --all-profiles`, and the hint
 * a miss gives when another profile holds the name.
 *
 * A name present only in profile b, asked for under profile a, gets a
 * message naming b; the value of b is never printed.
 *
 * Values are assembled at run time so the tree carries no credential literal.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { PROFILE_ENV, setProfileFlag } from './backends/profiles';
import { LocalBackend } from './backends/local';
import { SecretStore } from './secret-store';
import { runSecret } from './commands/secrets';
import { runWithSecrets } from './run';
import type { OpenProfileStore } from './profile-hints';

const CLI = path.resolve(__dirname, '..', 'dist', 'cli.js');

/** A value held only by profile b, of no catalog format. */
const ONLY_B = ['held', 'only', 'by', 'profile', 'b', '5531'].join('-');
/** A value held only by profile a. */
const ONLY_A = ['held', 'only', 'by', 'profile', 'a', '9047'].join('-');

let home: string;
let repo: string;
let savedHome: string | undefined;
let savedCwd: string;
let savedEnv: string | undefined;

function writeConfig(config: Record<string, unknown>): void {
  fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), JSON.stringify(config));
}

/** Profile a is this machine's local store; b and c are opened through `open`. */
const PROFILES = {
  backend: 'local',
  profiles: {
    a: { backend: 'local' },
    b: { backend: 'local' },
    c: { backend: 'local' },
  },
};

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-hints-home-'));
  repo = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-hints-repo-'));
  fs.mkdirSync(path.join(repo, '.git'));
  savedHome = process.env.HOME;
  savedCwd = process.cwd();
  savedEnv = process.env[PROFILE_ENV];
  process.env.HOME = home;
  delete process.env[PROFILE_ENV];
  process.chdir(repo);
  setProfileFlag(undefined);
});

afterEach(() => {
  process.chdir(savedCwd);
  if (savedHome === undefined) delete process.env.HOME;
  else process.env.HOME = savedHome;
  if (savedEnv === undefined) delete process.env[PROFILE_ENV];
  else process.env[PROFILE_ENV] = savedEnv;
  setProfileFlag(undefined);
  vi.restoreAllMocks();
  fs.rmSync(home, { recursive: true, force: true });
  fs.rmSync(repo, { recursive: true, force: true });
});

/** A store on its own local file, holding `secrets`. */
async function localStore(name: string, secrets: Record<string, string>): Promise<SecretStore> {
  const store = new SecretStore({
    backend: new LocalBackend({ storeDir: path.join(home, 'stores', name), key: `hints-test-${name}` }),
    annotationsPath: path.join(home, 'annotations.json'),
  });
  for (const [k, v] of Object.entries(secrets)) await store.setSecret(k, v);
  return store;
}

/**
 * Profile a is the store `--profile a` opens. b holds B_KEY, c holds nothing,
 * and a profile named in `unreadable` throws when opened. `opened` records
 * every profile asked.
 */
async function setup(unreadable: string[] = []): Promise<{ open: OpenProfileStore; opened: string[] }> {
  writeConfig(PROFILES);
  setProfileFlag('a');
  await new SecretStore({ profile: 'a' }).setSecret('A_KEY', ONLY_A);
  const stores: Record<string, SecretStore> = {
    b: await localStore('b', { B_KEY: ONLY_B }),
    c: await localStore('c', {}),
  };
  const opened: string[] = [];
  const open: OpenProfileStore = (profile) => {
    opened.push(profile);
    if (unreadable.includes(profile)) throw new Error(`store of ${profile} is locked`);
    if (profile === 'a') return new SecretStore({ profile: 'a' });
    return stores[profile];
  };
  return { open, opened };
}

async function capture(fn: () => Promise<number>): Promise<{ code: number; stdout: string; stderr: string }> {
  const out: string[] = [];
  const err: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { out.push(a.join(' ')); });
  vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { err.push(a.join(' ')); });
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => { out.push(String(chunk)); return true; });
  try {
    const code = await fn();
    return { code, stdout: out.join('\n'), stderr: err.join('\n') };
  } finally {
    vi.restoreAllMocks();
  }
}

describe('a miss names the profile that holds the name (#181)', () => {
  it('secret get under profile a, of a name only b holds, names b and never its value', async () => {
    const { open, opened } = await setup();
    const res = await capture(() => runSecret(['get', 'B_KEY', '--force'], { openProfile: open, env: {} }));
    expect(res.code).toBe(1);
    expect(res.stderr).toContain('Secret not found: B_KEY');
    expect(res.stderr).toContain('B_KEY is stored in profile b, not in profile a.');
    expect(res.stderr).toContain('secret get B_KEY --profile b');
    expect(res.stdout + res.stderr).not.toContain(ONLY_B);
    // The selected profile's store is not asked a second time.
    expect(opened).not.toContain('a');
  });

  it('run --only under profile a, of a name only b holds, names b and runs nothing', async () => {
    const { open } = await setup();
    const marker = path.join(home, 'ran');
    const run = runWithSecrets(process.execPath, ['-e', `require('fs').writeFileSync(${JSON.stringify(marker)}, '')`], {
      only: ['b_key'],
      openProfile: open,
    });
    const err = await run.then(() => undefined, (e: unknown) => e as Error);
    expect(err).toBeInstanceOf(Error);
    expect(err!.message).toContain('Requested secret not found in the store: B_KEY');
    expect(err!.message).toContain('B_KEY is stored in profile b, not in profile a.');
    expect(err!.message).toContain('secretless-ai run --profile b --only B_KEY -- <command>');
    expect(err!.message).not.toContain(ONLY_B);
    // The hint comes before the store's own Verify and Fix lines.
    expect(err!.message.indexOf('profile b')).toBeLessThan(err!.message.indexOf('Verify:'));
    expect(fs.existsSync(marker)).toBe(false);
  });

  it('names no profile when none holds the name', async () => {
    const { open } = await setup();
    const res = await capture(() => runSecret(['get', 'NOWHERE_KEY', '--force'], { openProfile: open, env: {} }));
    expect(res.code).toBe(1);
    expect(res.stderr).toContain('Secret not found: NOWHERE_KEY');
    expect(res.stderr).not.toContain('is stored in profile');
  });

  it('a profile whose store cannot be read adds no hint, and the others are still asked', async () => {
    const { open, opened } = await setup(['b']);
    const res = await capture(() => runSecret(['get', 'B_KEY', '--force'], { openProfile: open, env: {} }));
    expect(res.code).toBe(1);
    expect(res.stderr).not.toContain('is stored in profile');
    expect(opened).toEqual(['b', 'c']);
  });

  it('a hit reads only the selected store', async () => {
    const { open, opened } = await setup();
    const res = await capture(() => runSecret(['get', 'A_KEY', '--force'], { openProfile: open, env: {} }));
    expect(res.code).toBe(0);
    expect(res.stdout).toContain(ONLY_A);
    expect(opened).toEqual([]);
  });

  it('with no profile selected, the miss names the store the config names', async () => {
    const { open } = await setup();
    setProfileFlag(undefined);
    const res = await capture(() => runSecret(['get', 'B_KEY', '--force'], { openProfile: open, env: {} }));
    expect(res.stderr).toContain('B_KEY is stored in profile b, not in the store the config names.');
  });
});

describe('secret list --all-profiles (#181)', () => {
  it('lists the names of every profile, marks the selected one, and prints no value', async () => {
    const { open } = await setup();
    setProfileFlag(undefined);
    process.env[PROFILE_ENV] = 'a';
    const res = await capture(() => runSecret(['list', '--all-profiles'], { openProfile: open }));
    expect(res.code).toBe(0);
    expect(res.stdout).toContain('Profile a (local backend, selected): 1 secret(s)');
    expect(res.stdout).toContain('A_KEY');
    expect(res.stdout).toContain('Profile b (local backend): 1 secret(s)');
    expect(res.stdout).toContain('B_KEY');
    expect(res.stdout).toContain('Profile c (local backend): no secrets stored');
    expect(res.stdout).not.toContain(ONLY_A);
    expect(res.stdout).not.toContain(ONLY_B);
  });

  it('names a profile it cannot read, lists the rest, and exits 1', async () => {
    const { open } = await setup(['b']);
    setProfileFlag(undefined);
    const res = await capture(() => runSecret(['list', '--all-profiles'], { openProfile: open }));
    expect(res.code).toBe(1);
    expect(res.stdout).toContain('Profile b (local backend): NOT READ: store of b is locked');
    expect(res.stdout).toContain('A_KEY');
    expect(res.stdout).toContain('incomplete');
  });

  it('gives each profile its names in JSON', async () => {
    const { open } = await setup();
    setProfileFlag(undefined);
    const res = await capture(() => runSecret(['list', '--all-profiles', '--json'], { openProfile: open, json: true }));
    expect(res.code).toBe(0);
    const parsed = JSON.parse(res.stdout) as { scope: string; profiles: Array<{ name: string; secrets: string[] | null }> };
    expect(parsed.scope).toBe('all-profiles');
    expect(parsed.profiles.map((p) => [p.name, p.secrets])).toEqual([['a', ['A_KEY']], ['b', ['B_KEY']], ['c', []]]);
  });

  it('refuses --long, --app, --needs-rotation and --profile beside it, listing nothing', async () => {
    const { open, opened } = await setup();
    for (const args of [['--long'], ['--app', 'x'], ['--needs-rotation']]) {
      const res = await capture(() => runSecret(['list', '--all-profiles', ...args], { openProfile: open }));
      expect(res.code, args.join(' ')).toBe(2);
      expect(res.stderr).toContain(args[0]);
    }
    // setup() gave --profile a.
    const res = await capture(() => runSecret(['list', '--all-profiles'], { openProfile: open }));
    expect(res.code).toBe(2);
    expect(res.stderr).toContain('--profile');
    expect(opened).toEqual([]);
  });

  it('says so when no profile is defined', async () => {
    writeConfig({ backend: 'local' });
    const res = await capture(() => runSecret(['list', '--all-profiles']));
    expect(res.code).toBe(0);
    expect(res.stdout).toContain('No profile is defined');
  });
});

describe('the built CLI (#181)', () => {
  function cli(args: string[]): { status: number | null; stdout: string; stderr: string } {
    const res = spawnSync(process.execPath, [CLI, ...args], {
      cwd: repo,
      env: { ...process.env, HOME: home, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', GOOGLE_APPLICATION_CREDENTIALS: '' },
      encoding: 'utf-8',
      timeout: 20_000,
    });
    return { status: res.status, stdout: res.stdout, stderr: res.stderr };
  }

  it('secret list --all-profiles lists a readable profile and names one it cannot reach', async () => {
    writeConfig({ backend: 'local', profiles: { a: { backend: 'local' }, b: { backend: 'gcp-sm', gcp: { projectId: 'proj-bbbbbb' } } } });
    await new SecretStore({ profile: 'a' }).setSecret('A_KEY', ONLY_A);
    const res = cli(['secret', 'list', '--all-profiles']);
    expect(res.status, res.stderr).toBe(1);
    expect(res.stdout).toContain('Profile a (local backend): 1 secret(s)');
    expect(res.stdout).toContain('A_KEY');
    expect(res.stdout).toContain('Profile b (gcp-sm backend): NOT READ');
    expect(res.stdout).not.toContain(ONLY_A);
  });

  it('refuses --profile beside --all-profiles', () => {
    writeConfig(PROFILES);
    const res = cli(['secret', 'list', '--all-profiles', '--profile', 'a']);
    expect(res.status).toBe(2);
    expect(res.stderr).toContain('--profile');
  });
});
