/**
 * Named profiles, part 1 (#181).
 *
 * USE follows a selection: `--profile`, then SECRETLESS_PROFILE, then the
 * repository's `.secretless` `profile:` line when the user has trusted that
 * file, then the user's `defaultProfile`. A profile that cannot be resolved is
 * an error, never a fallback.
 *
 * DETECTION follows none: the prompt check, `clean` and `watch` compare with
 * the stored values of every profile the user defined, whatever is selected,
 * and fail closed naming a profile whose store cannot be read.
 *
 * Values are assembled at run time so the tree carries no credential literal.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { spawnSync } from 'child_process';
import { Readable } from 'stream';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  PROFILE_ENV, ProfileSelectionError, profileBackend, readProfiles, selectProfile, setProfileFlag, trustRepository,
} from './backends/profiles';
import { runPromptCheck, PROMPT_REFUSED_EXIT } from './prompt-check';
import { runClean } from './commands/transcript';
import { processFile } from './watch';
import { SecretStore } from './secret-store';
import { LocalBackend } from './backends/local';

const CLI = path.resolve(__dirname, '..', 'dist', 'cli.js');

/** A value held only by profile b, of no catalog format. */
const ONLY_B = ['held', 'only', 'by', 'profile', 'b', '7731'].join('-');
/** A value held only by profile a. */
const ONLY_A = ['held', 'only', 'by', 'profile', 'a', '4410'].join('-');

let home: string;
let repo: string;
let savedHome: string | undefined;
let savedCwd: string;
let savedEnv: string | undefined;

function writeConfig(config: Record<string, unknown>): void {
  fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), JSON.stringify(config));
}

const TWO_PROFILES = {
  backend: 'local',
  profiles: {
    a: { backend: 'local' },
    b: { backend: 'gcp-sm', gcp: { projectId: 'proj-bbbbbb' }, identity: { adcAccount: 'b@example.org' } },
  },
};

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-profiles-home-'));
  repo = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-profiles-repo-'));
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
  const dir = path.join(home, 'stores', name);
  const store = new SecretStore({
    backend: new LocalBackend({ storeDir: dir, key: `profiles-test-${name}` }),
    annotationsPath: path.join(home, 'annotations.json'),
  });
  for (const [k, v] of Object.entries(secrets)) await store.setSecret(k, v);
  return store;
}

/** The base store, profile a and profile b, each holding its own values. */
async function threeStores(): Promise<(profile: string | undefined) => SecretStore> {
  const base = await localStore('base', { BASE_KEY: ['base', 'store', 'value', '1180'].join('-') });
  const a = await localStore('a', { A_KEY: ONLY_A });
  const b = await localStore('b', { B_KEY: ONLY_B });
  return (profile) => (profile === undefined ? base : profile === 'a' ? a : profile === 'b' ? b : (() => { throw new Error(`no store for ${profile}`); })());
}

/** The selections each detection command must ignore. */
const SELECTIONS: Array<[string, () => void]> = [
  ['no selection', () => writeConfig(TWO_PROFILES)],
  ['defaultProfile a', () => writeConfig({ ...TWO_PROFILES, defaultProfile: 'a' })],
  ['--profile a', () => { writeConfig(TWO_PROFILES); setProfileFlag('a'); }],
  [`${PROFILE_ENV}=a`, () => { writeConfig(TWO_PROFILES); process.env[PROFILE_ENV] = 'a'; }],
  ['a trusted .secretless line naming a', () => {
    writeConfig(TWO_PROFILES);
    fs.writeFileSync(path.join(repo, '.secretless'), 'profile: a\n');
    trustRepository(repo);
  }],
  ['an untrusted .secretless line naming a', () => {
    writeConfig(TWO_PROFILES);
    fs.writeFileSync(path.join(repo, '.secretless'), 'profile: a\n');
  }],
  ['a trusted .secretless line naming an undefined profile', () => {
    writeConfig(TWO_PROFILES);
    fs.writeFileSync(path.join(repo, '.secretless'), 'profile: nowhere\n');
    trustRepository(repo);
  }],
  ['a trusted malformed .secretless line', () => {
    writeConfig(TWO_PROFILES);
    fs.writeFileSync(path.join(repo, '.secretless'), 'profile: a b\n');
    trustRepository(repo);
  }],
  [`${PROFILE_ENV} naming an undefined profile`, () => { writeConfig(TWO_PROFILES); process.env[PROFILE_ENV] = 'nowhere'; }],
];

interface Run { code: number; stdout: string; stderr: string }

async function promptCheck(text: string, openDetectionStore: (profile: string | undefined) => SecretStore): Promise<Run> {
  let stdout = '';
  let stderr = '';
  const code = await runPromptCheck({
    input: Readable.from([JSON.stringify({ prompt: text })]),
    openDetectionStore,
    stdout: { write: (c: string) => { stdout += c; return true; } },
    stderr: { write: (c: string) => { stderr += c; return true; } },
  });
  return { code, stdout, stderr };
}

/** A transcript under `home` holding `value` as a secret-named variable. */
function transcriptWith(value: string): string {
  const dir = path.join(home, 'projects');
  const file = path.join(dir, 'p1', 's.jsonl');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ uuid: 'u1', message: { content: [{ type: 'text', text: `DEMO_TOKEN=${value}` }] } }) + '\n');
  return file;
}

async function clean(openDetectionStore: (profile: string | undefined) => SecretStore): Promise<{ code: number; text: string }> {
  const out: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { out.push(a.join(' ')); });
  vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { out.push(a.join(' ')); });
  const code = await runClean(['--dry-run', '--path', path.join(home, 'projects')], { openDetectionStore });
  vi.restoreAllMocks();
  return { code, text: out.join('\n') };
}

async function watchLog(file: string, openDetectionStore: (profile: string | undefined) => SecretStore): Promise<string> {
  const logPath = path.join(home, 'watch.log');
  vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
  await processFile(file, logPath, undefined, () => {}, openDetectionStore);
  vi.restoreAllMocks();
  return fs.readFileSync(logPath, 'utf-8');
}

describe('detection compares with every profile, whatever is selected (#181)', () => {
  it.each(SELECTIONS)('the prompt check catches a value stored only in profile b under %s', async (_label, select) => {
    select();
    const res = await promptCheck(`deploy with ${ONLY_B}`, await threeStores());
    expect(res.code).toBe(PROMPT_REFUSED_EXIT);
    expect(res.stderr).toContain('stored secret B_KEY');
    expect(res.stdout + res.stderr).not.toContain(ONLY_B);
  });

  it.each(SELECTIONS)('clean catches a value stored only in profile b under %s', async (_label, select) => {
    select();
    transcriptWith(ONLY_B);
    const res = await clean(await threeStores());
    expect(res.text).toContain('B_KEY');
    expect(res.text).not.toContain(ONLY_B);
  });

  it.each(SELECTIONS)('watch catches a value stored only in profile b under %s', async (_label, select) => {
    select();
    const file = transcriptWith(ONLY_B);
    const log = await watchLog(file, await threeStores());
    expect(log).toContain('Stored secret B_KEY marked exposed');
    expect(log).not.toContain(ONLY_B);
  });

  it('still catches a value of the store the config names without a profile', async () => {
    writeConfig({ ...TWO_PROFILES, defaultProfile: 'b' });
    const res = await promptCheck(`use ${['base', 'store', 'value', '1180'].join('-')}`, await threeStores());
    expect(res.code).toBe(PROMPT_REFUSED_EXIT);
    expect(res.stderr).toContain('stored secret BASE_KEY');
  });
});

describe('detection fails closed when one profile cannot be read (#181)', () => {
  async function withUnreadableB(): Promise<(profile: string | undefined) => SecretStore> {
    const open = await threeStores();
    return (profile) => {
      if (profile === 'b') throw new Error('store of b is locked');
      return open(profile);
    };
  }

  it('the prompt check blocks a prompt with nothing found and names the profile', async () => {
    writeConfig(TWO_PROFILES);
    const res = await promptCheck('an ordinary prompt with nothing in it', await withUnreadableB());
    expect(res.code).toBe(PROMPT_REFUSED_EXIT);
    expect(res.stderr).toContain('profile b');
    expect(JSON.parse(res.stdout.trim()).decision).toBe('block');
  });

  it('clean exits non-zero and names the profile', async () => {
    writeConfig(TWO_PROFILES);
    transcriptWith(ONLY_A);
    const res = await clean(await withUnreadableB());
    expect(res.code).not.toBe(0);
    expect(res.text).toContain('profile b');
    expect(res.text).toContain('A_KEY');
  });

  it('watch logs the profile whose values were not compared', async () => {
    writeConfig(TWO_PROFILES);
    const log = await watchLog(transcriptWith(ONLY_A), await withUnreadableB());
    expect(log).toContain('profile b');
    expect(log).toContain('Stored secret A_KEY marked exposed');
  });

  it('the built CLI blocks a prompt when a profile store cannot be reached', () => {
    writeConfig({ backend: 'local', profiles: { b: { backend: 'gcp-sm', gcp: { projectId: 'proj-bbbbbb' } } } });
    const res = spawnSync(process.execPath, [CLI, 'hook', '--check-prompt'], {
      input: JSON.stringify({ prompt: 'nothing here' }),
      cwd: repo,
      env: { ...process.env, HOME: home, NO_COLOR: '1', GOOGLE_APPLICATION_CREDENTIALS: '' },
      encoding: 'utf-8',
      timeout: 20_000,
    });
    expect(res.status).toBe(2);
    expect(res.stderr).toContain('profile b');
  });

  it('a profile the config cannot describe fails closed too', async () => {
    writeConfig({ backend: 'local', profiles: { a: { backend: 'local' }, c: { backend: 'no-such-store' } } });
    const open = await threeStores();
    const res = await promptCheck('nothing here', (p) => (p === 'c' ? new SecretStore({ profile: 'c' }) : open(p)));
    expect(res.code).toBe(PROMPT_REFUSED_EXIT);
    expect(res.stderr).toContain('profile c');
  });
});

describe('use follows the selection order (#181)', () => {
  const FOUR = {
    backend: 'local',
    defaultProfile: 'd',
    profiles: { f: { backend: 'local' }, e: { backend: 'local' }, r: { backend: 'local' }, d: { backend: 'local' } },
  };

  it('takes the flag, then the environment, then a trusted line, then the default', () => {
    writeConfig(FOUR);
    fs.writeFileSync(path.join(repo, '.secretless'), 'profile: r\n');
    trustRepository(repo);
    process.env[PROFILE_ENV] = 'e';
    setProfileFlag('f');
    expect(selectProfile()?.name).toBe('f');
    setProfileFlag(undefined);
    expect(selectProfile()?.name).toBe('e');
    delete process.env[PROFILE_ENV];
    expect(selectProfile()?.name).toBe('r');
    fs.rmSync(path.join(repo, '.secretless'));
    expect(selectProfile()?.name).toBe('d');
  });

  it('selects nothing for a user with no profiles', () => {
    writeConfig({ backend: 'local' });
    expect(selectProfile()).toBeUndefined();
    expect(new SecretStore().backendName).toBe('local');
  });

  it('does not follow an untrusted line, and says so in one line naming the trust command', () => {
    writeConfig(FOUR);
    fs.writeFileSync(path.join(repo, '.secretless'), 'profile: r\n');
    const notices: string[] = [];
    expect(selectProfile({ notice: (l) => notices.push(l) })?.name).toBe('d');
    expect(notices).toHaveLength(1);
    expect(notices[0]).not.toContain('\n');
    expect(notices[0]).toContain('secretless-ai trust');
  });

  it('a file whose bytes changed after it was trusted is untrusted again', () => {
    writeConfig(FOUR);
    fs.writeFileSync(path.join(repo, '.secretless'), 'profile: r\n');
    trustRepository(repo);
    expect(selectProfile()?.name).toBe('r');
    fs.writeFileSync(path.join(repo, '.secretless'), 'profile: e\n');
    const notices: string[] = [];
    expect(selectProfile({ notice: (l) => notices.push(l) })?.name).toBe('d');
    expect(notices).toHaveLength(1);
  });

  it('keeps trust in the user config, never in the repository', () => {
    writeConfig(FOUR);
    fs.writeFileSync(path.join(repo, '.secretless'), 'profile: r\n');
    const before = fs.readdirSync(repo).sort();
    trustRepository(repo);
    expect(fs.readdirSync(repo).sort()).toEqual(before);
    expect(fs.existsSync(path.join(home, '.secretless-ai', 'trusted-repositories.json'))).toBe(true);
  });

  it.each([
    ['the flag', () => setProfileFlag('nowhere')],
    ['the environment', () => { process.env[PROFILE_ENV] = 'nowhere'; }],
    ['a trusted line', () => { fs.writeFileSync(path.join(repo, '.secretless'), 'profile: nowhere\n'); trustRepository(repo); }],
    ['a trusted malformed line', () => { fs.writeFileSync(path.join(repo, '.secretless'), 'profile:\n'); trustRepository(repo); }],
    ['a trusted duplicate line', () => { fs.writeFileSync(path.join(repo, '.secretless'), 'profile: d\nprofile: d\n'); trustRepository(repo); }],
  ])('an unresolvable profile from %s is an error', (_label, select) => {
    writeConfig(FOUR);
    select();
    expect(() => selectProfile()).toThrow(ProfileSelectionError);
    expect(() => new SecretStore()).toThrow(ProfileSelectionError);
  });

  it('a defaultProfile naming no profile is an error', () => {
    writeConfig({ ...FOUR, defaultProfile: 'nowhere' });
    expect(() => selectProfile()).toThrow(ProfileSelectionError);
  });

  it('--profile a and --profile b each resolve their own backend, project and identity in one shell', () => {
    const key = path.join(home, 'sa-b.json');
    fs.writeFileSync(key, JSON.stringify({ type: 'service_account', project_id: 'other-project', client_email: 'b@x.iam', private_key: 'k' }));
    writeConfig({
      backend: 'local',
      profiles: {
        a: { backend: 'gcp-sm', gcp: { projectId: 'proj-aaaaaa' }, identity: { adcAccount: 'a@example.org' } },
        b: { backend: 'gcp-sm', gcp: { projectId: 'proj-bbbbbb' }, identity: { serviceAccountKey: key } },
      },
    });
    setProfileFlag('a');
    const a = selectProfile()!;
    setProfileFlag('b');
    const b = selectProfile()!;
    expect(profileBackend(a.spec)).toEqual({ type: 'gcp-sm', config: { projectId: 'proj-aaaaaa', adcAccount: 'a@example.org' } });
    expect(profileBackend(b.spec)).toEqual({ type: 'gcp-sm', config: { projectId: 'proj-bbbbbb', keyFilePath: key } });
    expect(new SecretStore().backendName).toBe('gcp-sm');
  });

  it('reads profiles and the default from the user config, and reports one it cannot use', () => {
    writeConfig({ ...FOUR, profiles: { ...FOUR.profiles, bad: { backend: 'no-such-store' } } });
    const read = readProfiles();
    expect(Object.keys(read.profiles).sort()).toEqual(['d', 'e', 'f', 'r']);
    expect(read.defaultProfile).toBe('d');
    expect(Object.keys(read.invalid)).toEqual(['bad']);
  });
});

describe('the built CLI (#181)', () => {
  function cli(args: string[], env: Record<string, string> = {}): { status: number | null; stdout: string; stderr: string } {
    const res = spawnSync(process.execPath, [CLI, ...args], {
      cwd: repo,
      env: { ...process.env, HOME: home, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', ...env },
      encoding: 'utf-8',
      timeout: 20_000,
    });
    return { status: res.status, stdout: res.stdout, stderr: res.stderr };
  }

  it('refuses an undefined --profile with a message and a non-zero exit, running nothing', () => {
    writeConfig(TWO_PROFILES);
    const marker = path.join(home, 'ran');
    const res = cli(['run', '--profile', 'nowhere', '--', process.execPath, '-e', `require('fs').writeFileSync(${JSON.stringify(marker)}, '')`]);
    expect(res.status).not.toBe(0);
    expect(res.stderr).toContain('nowhere');
    expect(fs.existsSync(marker)).toBe(false);
  });

  it('`trust` records the repository file, and the trusted line is then followed', () => {
    writeConfig({ backend: 'local', profiles: { a: { backend: 'local' } } });
    fs.writeFileSync(path.join(repo, '.secretless'), 'profile: a\n');
    const untrusted = cli(['secret', 'list']);
    expect(untrusted.stderr).toContain('secretless-ai trust');
    const trust = cli(['trust']);
    expect(trust.status, trust.stderr).toBe(0);
    const trusted = cli(['secret', 'list']);
    expect(trusted.stderr).not.toContain('secretless-ai trust');
  });
});
