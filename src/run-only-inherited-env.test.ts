// `run --only NAME` handed the command a copy of the calling environment with
// NAME added. In a shell whose profile holds the hook that exports every
// stored secret, that copy already held the others, so the command received
// secrets `--only` did not name. These tests read the command's environment in
// both shells: one that exports nothing, and one that exports the whole store.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawnSync } from 'child_process';
import { runWithSecrets, withoutUnrequested } from './run';
import { LocalBackend } from './backends/local';
import { SecretStore } from './secret-store';
import { getShellHookLine, SHELL_HOOK_MARKER } from './env';

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');

// Made-up words, joined when the test runs. Neither is a credential.
const WANTED_VALUE = ['wanted', 'dummy', 'word'].join('-');
const OTHER_VALUE = ['other', 'dummy', 'word'].join('-');
const WANTED = 'RUN_ONLY_WANTED';
const OTHER = 'RUN_ONLY_OTHER';
const UNSTORED = 'RUN_ONLY_NOT_STORED';

/** A script that writes the named variables it holds to `file`, as JSON. */
function reportTo(file: string): string {
  return `
    const seen = {};
    for (const name of ${JSON.stringify([WANTED, OTHER, UNSTORED])}) {
      if (process.env[name] !== undefined) seen[name] = process.env[name];
    }
    require('fs').writeFileSync(${JSON.stringify(file)}, JSON.stringify(seen));
  `;
}

describe('runWithSecrets --only: what the command inherits', () => {
  let dir: string;
  let backend: LocalBackend;
  let seen: string;
  let stderr: string;

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-run-only-env-'));
    backend = new LocalBackend({ storeDir: path.join(dir, 'store'), key: 'test-key' });
    seen = path.join(dir, 'seen.json');
    const store = new SecretStore({ backend });
    await store.setSecret(WANTED, WANTED_VALUE);
    await store.setSecret(OTHER, OTHER_VALUE);
    stderr = '';
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => {
      stderr += String(chunk);
      return true;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const childSaw = (): Record<string, string> => JSON.parse(fs.readFileSync(seen, 'utf-8'));

  it('a shell that exports nothing: the command holds the named secret alone', async () => {
    const code = await runWithSecrets('node', ['-e', reportTo(seen)], { backend, only: [WANTED] });

    expect(code).toBe(0);
    expect(childSaw()).toEqual({ [WANTED]: WANTED_VALUE });
    expect(stderr).toBe('');
  });

  it('a shell that exports every stored secret: the one --only did not name is left out', async () => {
    vi.stubEnv(WANTED, WANTED_VALUE);
    vi.stubEnv(OTHER, OTHER_VALUE);
    vi.stubEnv(UNSTORED, 'plain-setting');

    const code = await runWithSecrets('node', ['-e', reportTo(seen)], { backend, only: [WANTED] });

    expect(code).toBe(0);
    // A variable that is not a stored name passes through as before.
    expect(childSaw()).toEqual({ [WANTED]: WANTED_VALUE, [UNSTORED]: 'plain-setting' });
    // The line names what was left out, and carries no value.
    expect(stderr).toContain(OTHER);
    expect(stderr).toContain('--only');
    expect(stderr).not.toContain(OTHER_VALUE);
    expect(stderr).not.toContain(WANTED_VALUE);
    // The calling process keeps its own variable.
    expect(process.env[OTHER]).toBe(OTHER_VALUE);
  });

  it('a stored name is left out whatever value the shell gave it', async () => {
    vi.stubEnv(OTHER, 'set-by-hand');

    const code = await runWithSecrets('node', ['-e', reportTo(seen)], { backend, only: [WANTED] });

    expect(code).toBe(0);
    expect(childSaw()).toEqual({ [WANTED]: WANTED_VALUE });
  });

  it('without --only every stored secret is injected, as before', async () => {
    vi.stubEnv(OTHER, 'stale-export');

    const code = await runWithSecrets('node', ['-e', reportTo(seen)], { backend });

    expect(code).toBe(0);
    expect(childSaw()).toEqual({ [WANTED]: WANTED_VALUE, [OTHER]: OTHER_VALUE });
    expect(stderr).toBe('');
  });
});

describe('withoutUnrequested', () => {
  it('compares names exactly, and without case on Windows', () => {
    const env = { Run_Only_Other: 'a', PATH: '/bin' };
    expect(withoutUnrequested(env, [OTHER], 'linux')).toEqual({ env, withheld: [] });
    expect(withoutUnrequested(env, [OTHER], 'win32')).toEqual({ env: { PATH: '/bin' }, withheld: ['Run_Only_Other'] });
    // The environment passed in is not changed.
    expect(env).toEqual({ Run_Only_Other: 'a', PATH: '/bin' });
  });
});

// The built CLI in a real bash, with and without the hook in ~/.bashrc.
describe.skipIf(process.platform === 'win32' || !fs.existsSync('/bin/bash'))(
  'run --only in a bash that read the profile hook',
  () => {
    let dir: string;
    let home: string;

    const cliEnv = (): NodeJS.ProcessEnv => ({
      HOME: home,
      PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin`,
      SECRETLESS_OS_KEYCHAIN: 'off',
      OPENA2A_TELEMETRY: 'off',
    });

    const cli = (args: string[], input?: string) =>
      spawnSync(process.execPath, [CLI_PATH, ...args], { env: cliEnv(), input, encoding: 'utf-8' });

    /** What `run --only WANTED` gives its command, in a bash that first read ~/.bashrc. */
    const runInBash = () =>
      spawnSync(
        '/bin/bash',
        [
          '-c',
          '. "$HOME/.bashrc"; printf "shell:%s\\n" "${#' + OTHER + '}"; ' +
            '"$NODE" "$CLI" run --only ' + WANTED + ' -- sh -c \'printf "command:%s:%s\\n" "${#' + WANTED + '}" "${#' + OTHER + '}"\'',
        ],
        { env: { ...cliEnv(), NODE: process.execPath, CLI: CLI_PATH }, encoding: 'utf-8' },
      );

    beforeEach(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-run-only-bash-'));
      home = path.join(dir, 'home');
      fs.mkdirSync(home);
      expect(cli(['backend', 'set', 'local']).status).toBe(0);
      expect(cli(['secret', 'set', WANTED, '--no-shell-hook'], WANTED_VALUE).status).toBe(0);
      expect(cli(['secret', 'set', OTHER, '--no-shell-hook'], OTHER_VALUE).status).toBe(0);
    });

    afterEach(() => {
      fs.rmSync(dir, { recursive: true, force: true });
    });

    it('without the hook, the shell and the command hold no other secret', () => {
      fs.writeFileSync(path.join(home, '.bashrc'), '');

      const res = runInBash();

      expect(res.status).toBe(0);
      expect(res.stdout).toBe(`shell:0\ncommand:${WANTED_VALUE.length}:0\n`);
      expect(res.stderr).toBe('');
    });

    it('with the hook, the shell holds every secret and the command the named one alone', () => {
      fs.writeFileSync(
        path.join(home, '.bashrc'),
        `\n${SHELL_HOOK_MARKER}\n${getShellHookLine([process.execPath, CLI_PATH])}\n`,
      );

      const res = runInBash();

      expect(res.status).toBe(0);
      expect(res.stdout).toBe(`shell:${OTHER_VALUE.length}\ncommand:${WANTED_VALUE.length}:0\n`);
      expect(res.stderr).toContain(OTHER);
      expect(res.stderr).not.toContain(OTHER_VALUE);
    });
  },
);
