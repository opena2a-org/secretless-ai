import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { Readable } from 'stream';
import { readConfiguredBackend, resolveBackendType } from './backends/config';
import { ProfileError, activeProfile, setProfileFlag, takeProfileFlag, withRepositoryProfileIgnored } from './backends/profile';
import { fakeSecretManager, type FakeSecretManager } from './backends/gcp-sm-fake.test-support';
import { repositoryProjectNote } from './backends/gcp-project';
import { resolveGcpProject } from './backends/gcp-project';
import { GCPSecretManagerBackend } from './backends/gcp-sm';
import { resolveSettings } from './resolved-settings';
import { parseManifestDetailed } from './manifest';
import { runPromptCheck, PROMPT_NOT_CHECKED_EXIT, PROMPT_REFUSED_EXIT } from './prompt-check';
import { SecretStore } from './secret-store';
import { runInit } from './commands/core';
import { runBackend } from './commands/backend';

/**
 * Named profiles (#181): `profiles` and `defaultProfile` in the user config,
 * selected by `--profile`, SECRETLESS_PROFILE, the repository's `.secretless`
 * and `defaultProfile`, in that order.
 */

const ENV_KEYS = ['HOME', 'USERPROFILE', 'SECRETLESS_PROFILE', 'GOOGLE_APPLICATION_CREDENTIALS', 'VAULT_ADDR', 'VAULT_TOKEN'];
const saved: Record<string, string | undefined> = {};
const dirs: string[] = [];
let home: string;
let project: string;
let cwd: string;

const CLI_PATH = path.join(__dirname, '..', 'dist', 'cli.js');
const itIfBuilt = fs.existsSync(CLI_PATH) ? it : it.skip;

function tempDir(prefix: string): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  dirs.push(dir);
  return dir;
}

function writeConfig(config: Record<string, unknown>): void {
  fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), JSON.stringify(config));
}

function writeKey(name: string, email: string, projectId: string): string {
  const key = path.join(home, `${name}.json`);
  fs.writeFileSync(key, JSON.stringify({ type: 'service_account', project_id: projectId, client_email: email, private_key: 'PRIVATE-KEY-BODY' }));
  return key;
}

/** Two GCP profiles, each with its own project and identity. */
function twoProfiles(extra: Record<string, unknown> = {}): { keyA: string } {
  const keyA = writeKey('key-a', 'ci@org-a-prod.iam.gserviceaccount.com', 'org-a-from-key');
  writeConfig({
    backend: 'local',
    gcp: { projectId: 'top-level-proj' },
    profiles: {
      a: { backend: 'gcp-sm', gcp: { projectId: 'org-a-prod' }, identity: { serviceAccountKey: keyA } },
      b: { backend: 'gcp-sm', gcp: { projectId: 'org-b-prod' }, identity: { adcAccount: 'me@org-b.example' } },
      v: { backend: 'vault' },
    },
    ...extra,
  });
  return { keyA };
}

function input(text: string): Readable {
  return Readable.from([text]);
}

async function promptCheck(text: string): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = '';
  let stderr = '';
  const code = await runPromptCheck({
    input: input(text),
    stdout: { write: (c: string) => { stdout += c; } },
    stderr: { write: (c: string) => { stderr += c; } },
  });
  return { code, stdout, stderr };
}

beforeEach(() => {
  for (const k of ENV_KEYS) saved[k] = process.env[k];
  for (const k of ENV_KEYS) delete process.env[k];
  home = tempDir('sl-profile-home-');
  project = tempDir('sl-profile-project-');
  fs.mkdirSync(path.join(project, '.git'));
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  cwd = process.cwd();
  process.chdir(project);
  setProfileFlag(undefined);
});

afterEach(() => {
  vi.restoreAllMocks();
  setProfileFlag(undefined);
  process.chdir(cwd);
  for (const k of ENV_KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('selection order', () => {
  it('with no profile selected, the top-level settings apply as before', () => {
    twoProfiles();
    expect(activeProfile()).toBeUndefined();
    expect(readConfiguredBackend()).toEqual({ kind: 'supported', type: 'local' });
    expect(resolveSettings(project).profile).toEqual({ value: 'none', source: 'default' });
  });

  it('a config with no profiles at all is read as before', () => {
    writeConfig({ backend: 'vault', gcp: { projectId: 'only-proj' } });
    expect(readConfiguredBackend()).toEqual({ kind: 'supported', type: 'vault' });
    expect(resolveGcpProject({ projectDir: project })).toMatchObject({ projectId: 'only-proj', source: 'user-config' });
  });

  it('defaultProfile, then the manifest, then SECRETLESS_PROFILE, then --profile', () => {
    twoProfiles({ defaultProfile: 'v' });
    expect(activeProfile()).toMatchObject({ name: 'v', source: 'user-config' });
    expect(readConfiguredBackend()).toEqual({ kind: 'supported', type: 'vault' });

    fs.writeFileSync(path.join(project, '.secretless'), 'profile: b\nGITHUB_TOKEN\n');
    expect(activeProfile()).toMatchObject({ name: 'b', source: 'manifest' });

    process.env.SECRETLESS_PROFILE = 'v';
    expect(activeProfile()).toMatchObject({ name: 'v', source: 'env', from: 'SECRETLESS_PROFILE' });

    setProfileFlag('a');
    expect(activeProfile()).toMatchObject({ name: 'a', source: 'flag', from: '--profile' });
    expect(readConfiguredBackend()).toEqual({ kind: 'supported', type: 'gcp-sm' });
  });

  it('a profile line is not a secret name in the manifest, and a bad one is a manifest error', () => {
    expect(parseManifestDetailed('profile: work\nGITHUB_TOKEN\n')).toMatchObject({ entries: [{ name: 'GITHUB_TOKEN' }], errors: [] });
    expect(parseManifestDetailed('profile: two words\n').errors).toHaveLength(1);
  });

  it('--profile is taken out of argv before `--` only', () => {
    expect(takeProfileFlag(['status', '--profile', 'a', '--json'])).toEqual({ args: ['status', '--json'], value: 'a', error: undefined });
    expect(takeProfileFlag(['--profile=b', 'run', '--', 'x', '--profile', 'c'])).toEqual({ args: ['run', '--', 'x', '--profile', 'c'], value: 'b', error: undefined });
    expect(takeProfileFlag(['status', '--profile']).error).toContain('needs a profile name');
    expect(takeProfileFlag(['status', '--profile', 'a', '--profile', 'b']).error).toContain('more than once');
  });
});

describe('each profile resolves its own backend, project and identity', () => {
  it('--profile a and --profile b in the same process', () => {
    const { keyA } = twoProfiles();
    fs.mkdirSync(path.join(home, '.config', 'gcloud'), { recursive: true });
    fs.writeFileSync(path.join(home, '.config', 'gcloud', 'application_default_credentials.json'), JSON.stringify({
      type: 'authorized_user', account: 'me@org-b.example', client_id: 'id', client_secret: 'CLIENT-SECRET', refresh_token: 'REFRESH-TOKEN-VALUE',
    }));
    // The variable names a third credential; neither profile reads with it.
    process.env.GOOGLE_APPLICATION_CREDENTIALS = writeKey('env-key', 'other@elsewhere.iam.gserviceaccount.com', 'elsewhere-proj');

    setProfileFlag('a');
    const a = resolveSettings(project);
    const backendA = new GCPSecretManagerBackend();
    setProfileFlag('b');
    const b = resolveSettings(project);
    const backendB = new GCPSecretManagerBackend();

    expect(a.profile).toEqual({ value: 'a', source: 'flag', from: '--profile' });
    expect(a.backend).toMatchObject({ value: 'gcp-sm', source: 'flag' });
    expect(a.project).toMatchObject({ value: 'org-a-prod', source: 'flag' });
    expect(a.identity).toMatchObject({ value: 'service account ci@org-a-prod.iam.gserviceaccount.com', source: 'flag' });
    expect(a.identity.from).toContain(path.basename(keyA));

    expect(b.profile).toEqual({ value: 'b', source: 'flag', from: '--profile' });
    expect(b.project).toMatchObject({ value: 'org-b-prod', source: 'flag' });
    expect(b.identity).toMatchObject({ value: 'Google account me@org-b.example', source: 'flag' });

    expect(backendA.describeProject().projectId).toBe('org-a-prod');
    expect(backendB.describeProject().projectId).toBe('org-b-prod');
    const scopeA = JSON.stringify(backendA.describeStore());
    const scopeB = JSON.stringify(backendB.describeStore());
    expect(scopeA).toContain('ci@org-a-prod.iam.gserviceaccount.com');
    expect(scopeB).toContain('me@org-b.example');
    expect(scopeA).not.toContain('other@elsewhere');
    expect(scopeB).not.toContain('other@elsewhere');
    for (const shown of [JSON.stringify(a), JSON.stringify(b)]) {
      expect(shown).not.toContain('PRIVATE-KEY-BODY');
      expect(shown).not.toContain('REFRESH-TOKEN-VALUE');
    }
  });

  it('a profile without a project does not take the top-level one', () => {
    writeConfig({ gcp: { projectId: 'top-level-proj' }, profiles: { bare: { backend: 'gcp-sm' } } });
    process.env.SECRETLESS_PROFILE = 'bare';
    expect(resolveGcpProject({ projectDir: project }).projectId).not.toBe('top-level-proj');
  });

  itIfBuilt('the CLI: status --json under --profile a and --profile b', () => {
    twoProfiles();
    const run = (profile: string) => {
      const res = spawnSync(process.execPath, [CLI_PATH, '--profile', profile, 'status', '--json'], {
        cwd: project,
        encoding: 'utf-8',
        env: { ...process.env, HOME: home, USERPROFILE: home, SECRETLESS_OS_KEYCHAIN: 'off', OPENA2A_TELEMETRY: 'off', NO_COLOR: '1' },
        timeout: 60_000,
      });
      return JSON.parse(res.stdout) as { resolved: Record<string, { value: string; source: string }> };
    };
    const a = run('a').resolved;
    const b = run('b').resolved;
    expect([a.profile.value, a.backend.value, a.project.value]).toEqual(['a', 'gcp-sm', 'org-a-prod']);
    expect(a.identity.value).toBe('service account ci@org-a-prod.iam.gserviceaccount.com');
    expect([b.profile.value, b.backend.value, b.project.value]).toEqual(['b', 'gcp-sm', 'org-b-prod']);
    expect(b.identity.value).toBe('Google account me@org-b.example');
  });
});

describe('backend set under a profile', () => {
  it('writes the top-level backend and says the selected profile names its own', async () => {
    twoProfiles();
    process.env.SECRETLESS_PROFILE = 'v';
    const lines: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { lines.push(a.map(String).join(' ')); });
    expect(await runBackend(['set', 'local'])).toBe(0);
    expect(lines.join('\n')).toContain('Profile v is selected here (env: SECRETLESS_PROFILE)');
  });
});

describe('a profile that cannot be used', () => {
  it('readConfiguredBackend says so and does not throw; a secret command refuses', () => {
    twoProfiles();
    process.env.SECRETLESS_PROFILE = 'missing';
    const configured = readConfiguredBackend();
    expect(configured.kind).toBe('profile-error');
    expect(() => resolveBackendType()).toThrow(ProfileError);
    expect(() => resolveBackendType('local')).toThrow(ProfileError);
    expect(() => new SecretStore()).toThrow(/Profile "missing" is named by SECRETLESS_PROFILE/);
  });

  it('a malformed profile, a malformed name and an unreadable config are each refused', () => {
    writeConfig({ profiles: { bad: { identity: { adcAccount: 'a@b.example', serviceAccountKey: '/k' } } } });
    process.env.SECRETLESS_PROFILE = 'bad';
    expect(readConfiguredBackend().kind).toBe('profile-error');
    process.env.SECRETLESS_PROFILE = '../etc';
    expect(readConfiguredBackend().kind).toBe('profile-error');
    fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), '{ not json');
    process.env.SECRETLESS_PROFILE = 'bad';
    expect(readConfiguredBackend().kind).toBe('profile-error');
  });

  it('init (core.ts reads the configured backend for its tip) finishes instead of throwing', () => {
    twoProfiles();
    process.env.SECRETLESS_PROFILE = 'missing';
    vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => runInit(project)).not.toThrow();
  });
});

describe('the prompt check', () => {
  const VALUE = 'stored-value-9f3k2m7q1x8z';

  async function storeLocal(): Promise<void> {
    await new SecretStore({ backendType: 'local' }).setSecret('DEMO_TOKEN', VALUE);
  }

  it('fails closed with a plain message when SECRETLESS_PROFILE names an undefined profile', async () => {
    twoProfiles();
    process.env.SECRETLESS_PROFILE = 'missing';
    const res = await promptCheck('hello, nothing secret here');
    expect(res.code).toBe(PROMPT_REFUSED_EXIT);
    expect(JSON.parse(res.stdout).decision).toBe('block');
    expect(res.stderr).toContain('selected profile cannot be used');
    expect(res.stderr).toContain('Profile "missing" is named by SECRETLESS_PROFILE');
  });

  it('fails closed when defaultProfile names a malformed profile', async () => {
    writeConfig({ backend: 'local', defaultProfile: 'broken', profiles: { broken: 'not an object' } });
    const res = await promptCheck('hello, nothing secret here');
    expect(res.code).toBe(PROMPT_REFUSED_EXIT);
    expect(res.stderr).toContain('Profile "broken"');
  });

  it('a profile line in the repository does not change the store a prompt is compared with, and the answer says it was set aside', async () => {
    twoProfiles();
    await storeLocal();
    // `v` is defined and names Vault, which this test cannot reach.
    fs.writeFileSync(path.join(project, '.secretless'), 'profile: v\n');
    const res = await promptCheck(`please use ${VALUE} for the deploy`);
    expect(res.code).toBe(PROMPT_REFUSED_EXIT);
    expect(res.stderr).toContain('DEMO_TOKEN');
    expect(res.stderr).toContain(`profile "v" named by ${path.join(project, '.secretless')} line 1 set aside, and its stored values not compared`);
    expect(res.stderr).toContain('Compared with the top-level settings of ~/.secretless-ai/config.json instead.');

    // Nothing caught: the prompt is sent, and the answer is not a pass.
    const clean = await promptCheck('hello, nothing secret here');
    expect(clean.code).toBe(PROMPT_NOT_CHECKED_EXIT);
    expect(clean.stdout).toBe('');
    expect(clean.stderr).toContain('profile "v" named by');
    expect(clean.stderr).toContain('Fix: set SECRETLESS_PROFILE=v');
  });

  it('a profile line naming an undefined or malformed profile does not stop the comparison, and is said to be set aside', async () => {
    twoProfiles();
    await storeLocal();
    for (const [line, named] of [['profile: nowhere\n', 'profile "nowhere"'], ['profile: two words\n', 'the profile line']]) {
      fs.writeFileSync(path.join(project, '.secretless'), line);
      const res = await promptCheck(`please use ${VALUE} for the deploy`);
      expect(res.code).toBe(PROMPT_REFUSED_EXIT);
      expect(res.stderr).toContain('DEMO_TOKEN');
      expect(res.stderr).toContain(`${named} named by ${path.join(project, '.secretless')} line 1 set aside`);
      expect(res.stderr).not.toContain('selected profile cannot be used');
    }
  });

  it('a profile line naming the profile the user selected sets nothing aside', async () => {
    writeConfig({ defaultProfile: 'l', profiles: { l: { backend: 'local' } } });
    await storeLocal();
    fs.writeFileSync(path.join(project, '.secretless'), 'profile: l\n');
    expect(await promptCheck('hello, nothing secret here')).toEqual({ code: 0, stdout: '', stderr: '' });
  });

  it('the store built for it reads the profile the user selected, and the repository\'s gcp.projectId', () => {
    twoProfiles();
    process.env.SECRETLESS_PROFILE = 'a';
    fs.writeFileSync(path.join(project, '.secretless'), 'profile: b\ngcp.projectId: repo-named-proj\n');
    const built = withRepositoryProfileIgnored(() => new GCPSecretManagerBackend());
    expect(built.describeProject()).toMatchObject({ projectId: 'repo-named-proj', source: 'manifest' });
  });

  describe('with a profile selected and a repository gcp.projectId', () => {
    const REPO_VALUE = 'repo-held-value-7c2v9b4n1m';
    const PROFILE_VALUE = 'profile-held-value-3k8j5h2g6f';
    let fakes: Record<string, FakeSecretManager>;

    beforeEach(() => {
      fakes = { 'repo-named-proj': fakeSecretManager('repo-named-proj'), 'org-a-prod': fakeSecretManager('org-a-prod') };
      fakes['repo-named-proj'].put('REPO_TOKEN', REPO_VALUE);
      fakes['org-a-prod'].put('PROFILE_TOKEN', PROFILE_VALUE);
      vi.stubGlobal('fetch', vi.fn(async (url: string, init?: { method?: string; body?: string }) => {
        const id = /^\/v1\/projects\/([^/]+)\//.exec(new URL(url).pathname)?.[1];
        const fake = id === undefined ? undefined : fakes[id];
        if (!fake) throw new Error('no Secret Manager project answers this request');
        return fake.fetch(url, init);
      }));
      vi.spyOn(GCPSecretManagerBackend.prototype as unknown as { ensureAccessToken(): Promise<string> }, 'ensureAccessToken')
        .mockResolvedValue('test-access-token');
      twoProfiles();
      process.env.SECRETLESS_PROFILE = 'a';
      fs.writeFileSync(path.join(project, '.secretless'), 'gcp.projectId: repo-named-proj\n');
    });

    afterEach(() => {
      vi.unstubAllGlobals();
    });

    it('compares the prompt with the secrets stored in the repository\'s project', async () => {
      const res = await promptCheck(`please use ${REPO_VALUE} for the deploy`);
      expect(res.code).toBe(PROMPT_REFUSED_EXIT);
      expect(res.stderr).toContain('REPO_TOKEN');
      expect(res.stderr).not.toContain(REPO_VALUE);
      expect(fakes['repo-named-proj'].valueReads).toContain('REPO_TOKEN');
      expect(fakes['org-a-prod'].requests).toEqual([]);
    });

    it('says the repository\'s profile line was set aside, and still reads the repository\'s project', async () => {
      fs.writeFileSync(path.join(project, '.secretless'), 'profile: v\ngcp.projectId: repo-named-proj\n');
      process.env.SECRETLESS_PROFILE = '';
      writeConfig({
        defaultProfile: 'a',
        profiles: {
          a: { backend: 'gcp-sm', gcp: { projectId: 'org-a-prod' }, identity: { serviceAccountKey: path.join(home, 'key-a.json') } },
          v: { backend: 'vault' },
        },
      });
      const res = await promptCheck(`please use ${REPO_VALUE} for the deploy`);
      expect(res.code).toBe(PROMPT_REFUSED_EXIT);
      expect(res.stderr).toContain('REPO_TOKEN');
      expect(res.stderr).toContain('profile "v" named by');
      expect(res.stderr).toContain('Compared with profile "a" (user-config');
      expect(fakes['org-a-prod'].requests).toEqual([]);
    });

    it('status and a write name the profile\'s project the repository\'s set aside', () => {
      expect(resolveSettings(project).project.value).toBe('repo-named-proj');
      expect(resolveSettings(project).project.from).toContain("profile a's project org-a-prod");
      expect(resolveSettings(project).project.from).toContain('set aside');
      expect(repositoryProjectNote('gcp-sm')).toContain("the profile's own project org-a-prod");
      expect(repositoryProjectNote('gcp-sm')).toContain('is set aside');
    });
  });
});
