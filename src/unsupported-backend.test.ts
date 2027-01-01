import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  readBackendConfig,
  resolveBackendType,
  unsupportedBackend,
  notReadLine,
  UnsupportedBackendError,
  installedVersion,
} from './backends/config';
import { processFile } from './watch';
import { CredentialResolver } from './broker/resolver';
import { resolveEnvRefs } from './phantom/resolver';
import { SecretStore } from './secret-store';
import { runPromptCheck, PROMPT_REFUSED_EXIT } from './prompt-check';
import { HOME_SOCKET_BYTES, makeSocketFolder } from './socket-folder.test-support';

/**
 * #182, part 1: the user's own config names a backend this version does not
 * implement. A SECRET command refuses (exit 1: the name, the installed
 * version, the first version that supports it); a REPORT command prints what
 * it can still work out, one line for what it did not read, and never exits
 * as a pass.
 *
 * Every test is named for a row of the caller table in the change's summary.
 * `nosuch-store` is a name no version implements.
 */

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');
const WRAPPER_PATH = path.resolve(__dirname, '..', 'dist', 'mcp-wrapper.js');
const itIfBuilt = fs.existsSync(CLI_PATH) ? it : it.skip;

const NAME = 'nosuch-store';
const VERSION = JSON.parse(fs.readFileSync(path.resolve(__dirname, '..', 'package.json'), 'utf-8')).version as string;

// Joined at run time so that no source line has the shape of a provider token.
const PAT = ['gh', 'p_', 'R1T2Y3U4I5O6P7A8S9D0F1G2H3J4K5L6Z7X8'].join('');
const SLACK = ['xo', 'xb-', '1234567890-abcdefghijklmnop'].join('');

const made: string[] = [];
let home: string;
let project: string;

function tmp(prefix: string): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  made.push(dir);
  return dir;
}

function writeConfig(dir: string, config: unknown): void {
  fs.mkdirSync(path.join(dir, '.secretless-ai'), { recursive: true });
  fs.writeFileSync(path.join(dir, '.secretless-ai', 'config.json'), JSON.stringify(config));
}

beforeEach(() => {
  home = tmp('unsupported-backend-home-');
  project = tmp('unsupported-backend-project-');
  writeConfig(home, { backend: NAME });
});

afterEach(() => {
  while (made.length) fs.rmSync(made.pop()!, { recursive: true, force: true });
});

interface Run { status: number | null; out: string; stdout: string; stderr: string }

function run(args: string[], options: { input?: string; env?: Record<string, string>; cwd?: string } = {}): Run {
  const env: Record<string, string | undefined> = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    SECRETLESS_OS_KEYCHAIN: 'off',
    OPENA2A_TELEMETRY: 'off',
    NO_COLOR: '1',
    CLAUDECODE: undefined,
    CLAUDE_CODE_ENTRYPOINT: undefined,
    CURSOR_TRACE_ID: undefined,
    AIDER_MODEL: undefined,
    ...options.env,
  };
  for (const key of Object.keys(env)) if (env[key] === undefined) delete env[key];
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf-8',
    input: options.input ?? '',
    cwd: options.cwd ?? project,
    env: env as NodeJS.ProcessEnv,
    timeout: 60_000,
  });
  return { status: res.status, out: `${res.stdout}${res.stderr}`, stdout: res.stdout, stderr: res.stderr };
}

/** The three facts a refusal carries, and that it is not a pass. */
function expectRefusal(res: Run): void {
  expect(res.status).toBe(1);
  expect(res.out).toContain(`"${NAME}"`);
  expect(res.out).toContain(`secretless-ai ${VERSION}`);
  expect(res.out).toContain('First version that supports it:');
  expect(res.out).toContain('will not use a different one in its place');
}

function expectNotReadLine(res: Run, what: string): void {
  expect(res.out).toContain(`${what}: backend ${NAME} is not supported by this version`);
}

function writeWrappedMcpConfig(): void {
  fs.mkdirSync(path.join(home, '.cursor'), { recursive: true });
  fs.writeFileSync(path.join(home, '.cursor', 'mcp.json'), JSON.stringify({
    mcpServers: {
      github: { command: WRAPPER_PATH, args: ['--server', 'github', '--client', 'cursor', '--', process.execPath, '-e', 'x'], env: {} },
      slack: { command: 'npx', args: ['x'], env: { SLACK_TOKEN: SLACK } },
    },
  }));
}

describe('row: src/backends/config.ts resolveBackendType, readBackendConfig, unsupportedBackend', () => {
  it('one function answers, and every other reader throws the same error', () => {
    const saved = process.env.HOME;
    process.env.HOME = home;
    try {
      const info = unsupportedBackend();
      expect(info).toEqual({ name: NAME, installed: VERSION, firstSupportedIn: undefined });
      expect(installedVersion()).toBe(VERSION);
      expect(() => resolveBackendType()).toThrow(UnsupportedBackendError);
      expect(() => readBackendConfig()).toThrow(UnsupportedBackendError);
      // A flag that names a supported backend is the user's explicit choice for the run.
      expect(resolveBackendType('local')).toBe('local');
      expect(notReadLine(info!, 'stored values not compared', 3)).toBe(
        `stored values not compared: backend ${NAME} is not supported by this version (3 entries)`,
      );
      expect(notReadLine(info!, 'x', 1)).toContain('(1 entry)');
    } finally {
      if (saved === undefined) delete process.env.HOME; else process.env.HOME = saved;
    }
  });

  it('names no backend for a config that names none, or a supported one', () => {
    const saved = process.env.HOME;
    process.env.HOME = home;
    try {
      writeConfig(home, { backend: 'gcp-sm' });
      expect(unsupportedBackend()).toBeUndefined();
      expect(resolveBackendType()).toBe('gcp-sm');
      writeConfig(home, { cacheTtl: 5 });
      expect(unsupportedBackend()).toBeUndefined();
      expect(readBackendConfig()).toBeUndefined();
    } finally {
      if (saved === undefined) delete process.env.HOME; else process.env.HOME = saved;
    }
  });

  it('escapes a name that holds a control character', () => {
    const saved = process.env.HOME;
    process.env.HOME = home;
    try {
      writeConfig(home, { backend: 'bad\u001b[2Jname' });
      const info = unsupportedBackend()!;
      expect(new UnsupportedBackendError(info).message).not.toContain('\u001b');
      expect(notReadLine(info, 'x')).not.toContain('\u001b');
    } finally {
      if (saved === undefined) delete process.env.HOME; else process.env.HOME = saved;
    }
  });
});

describe('SECRET rows: refuse with exit 1 and the three facts', () => {
  itIfBuilt('row: src/secret-store.ts SecretStore constructor, via src/commands/secrets.ts runSecret: secret list', () => {
    expectRefusal(run(['secret', 'list']));
  });

  itIfBuilt('row: src/commands/secrets.ts runSecret: secret set, show, rm and get --force', () => {
    expectRefusal(run(['secret', 'set', 'DEMO', '--force'], { input: 'a-long-enough-demo-value\n' }));
    expectRefusal(run(['secret', 'show', 'DEMO']));
    expectRefusal(run(['secret', 'rm', 'DEMO']));
    expectRefusal(run(['secret', 'get', 'DEMO', '--force']));
  });

  itIfBuilt('row: src/commands/secrets.ts secret sync and secret push', () => {
    fs.writeFileSync(path.join(project, '.secretless'), 'API_KEY\nOTHER\n');
    expectRefusal(run(['secret', 'sync', '--from', 'vault', '--only', 'API_KEY']));
    expectRefusal(run(['secret', 'push', 'API_KEY', '--to', 'azure-kv', '--vault', 'kv-demo']));
  });

  itIfBuilt('row: src/run.ts runWithSecrets: run', () => {
    const res = run(['run', '--', process.execPath, '-e', 'process.stdout.write("RAN")']);
    expectRefusal(res);
    expect(res.stdout).not.toContain('RAN');
  });

  itIfBuilt('row: src/env.ts generateEnvExports, via src/commands/env-run.ts runEnv: env', () => {
    const res = run(['env']);
    expectRefusal(res);
    // Nothing for a shell to eval.
    expect(res.stdout).toBe('');
  });

  itIfBuilt('row: src/env-import.ts importEnvFile: import <env file>', () => {
    const file = path.join(project, '.env');
    fs.writeFileSync(file, 'DEMO_TOKEN=a-long-enough-demo-value\n');
    const res = run(['import', file]);
    expectRefusal(res);
    expect(fs.readFileSync(file, 'utf-8')).toContain('DEMO_TOKEN');
  });

  itIfBuilt('row: src/bundle-transfer.ts exportBundle and importBundle: export, import <bundle>', () => {
    const out = path.join(project, 'demo.secretless-bundle');
    const passphrase = 'correct horse battery staple demo';
    const exported = run(['export', '--out', out], { env: { SECRETLESS_EXPORT_PASSPHRASE: passphrase } });
    expectRefusal(exported);
    expect(fs.existsSync(out)).toBe(false);
  });

  itIfBuilt('row: src/setup.ts and src/manifest.ts checkManifest: setup and setup --check', () => {
    fs.writeFileSync(path.join(project, '.secretless'), 'API_KEY\n');
    expectRefusal(run(['setup']));
    expectRefusal(run(['setup', '--check']));
  });

  itIfBuilt('row: src/commands/scope.ts runScope: scope discover', () => {
    expectRefusal(run(['scope', 'discover', 'DEMO']));
  });

  itIfBuilt('row: src/vault-core.ts vaultMigrate: vault migrate', () => {
    expectRefusal(run(['vault', 'migrate']));
  });

  itIfBuilt('row: src/commands/git-credential.ts runGitCredential: git-credential get', () => {
    const res = run(['git-credential', 'get', '--host', 'example.test', '--name', 'DEMO_TOKEN'], {
      input: 'protocol=https\nhost=example.test\n\n',
    });
    expectRefusal(res);
    // git is given no credential.
    expect(res.stdout).toBe('');
    expect(res.stderr).toContain('git was given no credential');
  });

  itIfBuilt('row: src/broker/resolver.ts CredentialResolver, built by src/broker/server.ts', () => {
    const saved = process.env.HOME;
    process.env.HOME = home;
    try {
      expect(() => new CredentialResolver()).toThrow(UnsupportedBackendError);
      expect(() => new SecretStore()).toThrow(UnsupportedBackendError);
    } finally {
      if (saved === undefined) delete process.env.HOME; else process.env.HOME = saved;
    }
    // `broker start --policy-file` turns /resolve on, which builds the resolver.
    // The file is one the broker can apply: a start validates the policy file before it builds
    // the resolver, so a file it refuses would be the refusal reported here.
    const policy = path.join(project, 'policy.json');
    fs.writeFileSync(policy, JSON.stringify({ version: 1, rules: [] }));
    // It also measures the path of broker.sock, under HOME, before that: one too long for this
    // platform would be the refusal reported here.
    home = makeSocketFolder('slub-', HOME_SOCKET_BYTES);
    made.push(home);
    writeConfig(home, { backend: NAME });
    const res = run(['broker', 'start', '--policy-file', policy]);
    expectRefusal(res);
    expect(res.out).not.toContain('Broker is running');
  });

  itIfBuilt('row: src/phantom/resolver.ts resolveFromLocal: a secret://local reference is an error, not the env fallback', async () => {
    const saved = { HOME: process.env.HOME, DEMO_REF: process.env.DEMO_REF };
    process.env.HOME = home;
    process.env.DEMO_REF = 'from-the-environment';
    try {
      const { resolved, errors } = await resolveEnvRefs({ TOKEN: 'secret://local/DEMO_REF' });
      expect(errors).toHaveLength(1);
      expect(errors[0].message).toContain(`"${NAME}"`);
      expect(resolved.TOKEN).toBe('secret://local/DEMO_REF');
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k]; else process.env[k] = v;
      }
    }
  });

  itIfBuilt('row: src/commands/backend.ts runBackend: backend list and backend purge', () => {
    expectRefusal(run(['backend', 'list']));
    expectRefusal(run(['backend', 'purge', '--yes']));
  });

  itIfBuilt('row: src/commands/backend.ts runMigrate: migrate leaves the config as it is', () => {
    const before = fs.readFileSync(path.join(home, '.secretless-ai', 'config.json'), 'utf-8');
    expectRefusal(run(['migrate', '--from', 'local', '--to', 'vault'], { env: { VAULT_ADDR: 'http://127.0.0.1:1', VAULT_TOKEN: 'demo' } }));
    expect(fs.readFileSync(path.join(home, '.secretless-ai', 'config.json'), 'utf-8')).toBe(before);
  });

  itIfBuilt('row: src/commands/session.ts runWarm, src/session/warm.ts warm and preloadCache: warm', () => {
    expectRefusal(run(['warm', '--no-broker']));
  });

  itIfBuilt('row: src/commands/mcp.ts runProtectMcp, src/mcp/protect.ts, src/mcp/vault.ts McpVault: protect-mcp', () => {
    writeWrappedMcpConfig();
    expectRefusal(run(['protect-mcp']));
    // Nothing was written over the config.
    expect(JSON.parse(fs.readFileSync(path.join(home, '.cursor', 'mcp.json'), 'utf-8')).mcpServers.slack.env.SLACK_TOKEN).toBe(SLACK);
  });

  itIfBuilt('row: src/commands/mcp.ts runMcpUnprotect: mcp-unprotect with a wrapped entry', () => {
    writeWrappedMcpConfig();
    const res = run(['mcp-unprotect']);
    expectRefusal(res);
    expect(res.out).not.toContain('Restored');
  });

  itIfBuilt('row: src/mcp-wrapper.ts main (secretless-mcp): the server is not started', () => {
    const res = spawnSync(process.execPath, [WRAPPER_PATH, '--server', 'github', '--client', 'cursor', '--', process.execPath, '-e', 'process.stdout.write("STARTED")'], {
      encoding: 'utf-8',
      cwd: project,
      env: { ...process.env, HOME: home, USERPROFILE: home, SECRETLESS_OS_KEYCHAIN: 'off', OPENA2A_TELEMETRY: 'off' },
      timeout: 60_000,
    });
    expect(res.status).toBe(1);
    expect(res.stdout).not.toContain('STARTED');
    expect(res.stderr).toContain(`"${NAME}"`);
    expect(res.stderr).toContain(`secretless-ai ${VERSION}`);
    expect(res.stderr).toContain('First version that supports it:');
    expect(res.stderr).toContain('The server was not started.');
  });

  itIfBuilt('row: src/commands/backend.ts runBackend set: replaces the config, and says what it leaves', () => {
    const res = run(['backend', 'set', 'local']);
    expect(res.status).toBe(0);
    expect(res.out).toContain('Backend set to: local');
    expect(res.out).toContain(`${NAME} (unsupported by ${VERSION})`);
    expect(res.out).toContain('not migrated');
    expect(res.out).not.toContain('migrate --from');
    expect(JSON.parse(fs.readFileSync(path.join(home, '.secretless-ai', 'config.json'), 'utf-8')).backend).toBe('local');
  });

  itIfBuilt('row: src/commands/core.ts runInit tip: init does not throw', () => {
    const res = run(['init', project]);
    expect(res.out).not.toContain('is not supported by secretless-ai');
    expect(res.stderr).not.toContain('Error:');
  });
});

describe('REPORT rows: everything still found, one not-read line, never a pass', () => {
  itIfBuilt('row: src/commands/core.ts runStatus: backend: <name> (unsupported by <version>), exit 1', () => {
    const res = run(['status']);
    expect(res.status).toBe(1);
    expect(res.out).toContain(`backend: ${NAME} (unsupported by ${VERSION})`);
    expectNotReadLine(res, 'secret store not read');
    // The rest of the report is still there.
    expect(res.out).toContain('Observations');
    expect(res.out).toContain('Claude Code hook not installed');
    expect(res.out).toContain('Verdict');
  });

  itIfBuilt('row: src/commands/core.ts runStatus --json: the name, the version and the first supporting version', () => {
    const res = run(['status', '--json']);
    expect(res.status).toBe(1);
    const json = JSON.parse(res.stdout);
    expect(json.backend).toBe(`${NAME} (unsupported by ${VERSION})`);
    expect(json.configuredBackend).toBe(NAME);
    expect(json.unsupportedBackend).toEqual({ name: NAME, installed: VERSION, firstSupportedIn: null });
    expect(json.resolved.backend.value).toBe(`${NAME} (unsupported by ${VERSION})`);
    expect(json.session.relevant).toBe(false);
    expect(json.hookInstalled).toBe(false);
  });

  itIfBuilt('row: src/commands/core.ts runVerify, printGcpProjectPerName and src/resolved-settings.ts: exposure findings still listed, FAIL, count of manifest names', () => {
    fs.writeFileSync(path.join(project, 'CLAUDE.md'), `token = ${PAT}\n`);
    fs.writeFileSync(path.join(project, '.secretless'), 'API_KEY\nOTHER\n');
    const res = run(['verify']);
    expect(res.status).toBe(1);
    expect(res.out).toContain('Exposed in AI Context');
    expect(res.out).toContain('GitHub Token');
    expect(res.out).toContain('FAIL');
    expectNotReadLine(res, 'secret store not read');
    expect(res.out).toContain('(2 entries)');
    expect(res.out).toContain(`${NAME} (unsupported by ${VERSION})`);
  });

  itIfBuilt('row: runVerify with nothing exposed is not PASS', () => {
    const res = run(['verify']);
    expect(res.status).toBe(1);
    expect(res.out).not.toMatch(/\bPASS\b/);
    expectNotReadLine(res, 'secret store not read');
  });

  itIfBuilt('row: src/commands/core.ts runDoctor, countStoredSecrets: the store is not read, exit 1', () => {
    const res = run(['doctor'], { env: { SHELL: '/bin/zsh' } });
    expect(res.status).toBe(1);
    expect(res.out).toContain('Shell profiles:');
    expectNotReadLine(res, 'Stored secrets not read');
    expect(res.out).not.toContain('Store one:');
    expect(res.out).not.toContain('The secret store could not be read');
  });

  itIfBuilt('row: src/commands/mcp.ts runMcpStatus, wrapperVault and wrappedStatus: wrapped entry unread, plaintext secret still counted, exit 1', () => {
    writeWrappedMcpConfig();
    const res = run(['mcp-status']);
    expect(res.status).toBe(1);
    expect(res.out).toContain(`Backend: ${NAME} (unsupported by ${VERSION})`);
    expect(res.out).toContain('! slack: EXPOSED (1 plaintext secret(s))');
    expect(res.out).toContain('? github: protected, but its binding was not read');
    expectNotReadLine(res, 'stored bindings not read');
    expect(res.out).toContain('(1 entry)');
    expect(res.out).not.toContain('All protected servers use');
  });

  itIfBuilt('row: runMcpStatus with no MCP config at all is not a pass either', () => {
    const res = run(['mcp-status']);
    expect(res.status).toBe(1);
    expectNotReadLine(res, 'stored bindings not read');
    expect(res.out).toContain('(0 entries)');
  });

  itIfBuilt('row: src/prompt-check.ts runPromptCheck (hook --check-prompt): a prompt holding a value, "not compared" line, exit 1', () => {
    const res = run(['hook', '--check-prompt'], { input: JSON.stringify({ prompt: 'the value is Zq7!kLm29-demoValue-Xr41 please use it' }) });
    expect(res.status).toBe(1);
    expectNotReadLine(res, 'stored values not compared');
    expect(res.stdout).toBe('');
  });

  itIfBuilt('row: runPromptCheck with a catalog hit: refused, and the line is added to the reason', () => {
    const res = run(['hook', '--check-prompt'], { input: JSON.stringify({ prompt: `use ${PAT}` }) });
    expect(res.status).toBe(PROMPT_REFUSED_EXIT);
    expect(res.stderr).toContain('GitHub Token');
    expectNotReadLine(res, 'stored values not compared');
    expect(JSON.parse(res.stdout).reason).toContain('stored values not compared');
    expect(res.out).not.toContain(PAT);
  });

  it('row: runPromptCheck in process: the injected store that refuses is reported, not discarded', async () => {
    const saved = process.env.HOME;
    process.env.HOME = home;
    const err: string[] = [];
    try {
      const { Readable } = await import('stream');
      const code = await runPromptCheck({
        input: Readable.from(['some prompt with Zq7!kLm29-demoValue-Xr41']),
        stdout: { write: () => true },
        stderr: { write: (c: string) => { err.push(c); return true; } },
      });
      expect(code).toBe(1);
      expect(err.join('')).toContain(`stored values not compared: backend ${NAME} is not supported by this version`);
    } finally {
      if (saved === undefined) delete process.env.HOME; else process.env.HOME = saved;
    }
  });

  itIfBuilt('row: src/commands/backend.ts runBackend (no subcommand): Current names the backend as unsupported, exit 1', () => {
    const res = run(['backend']);
    expect(res.status).toBe(1);
    expect(res.out).toContain(`Current:      ${NAME} (unsupported by ${VERSION})`);
    expectNotReadLine(res, 'secret store not read');
    // The other lines are still there.
    expect(res.out).toContain('Keychain:');
    expect(res.out).toContain('Platform:');
  });

  itIfBuilt('row: src/commands/backend.ts runCache (no subcommand): TTL shown, status not read, exit 1', () => {
    const res = run(['cache']);
    expect(res.status).toBe(1);
    expect(res.out).toContain(`Backend:  ${NAME} (unsupported by ${VERSION})`);
    expect(res.out).toContain('TTL:      5m');
    expectNotReadLine(res, 'whether the cache applies was not read');
    expect(res.out).not.toContain('Not needed');
  });

  itIfBuilt('row: src/commands/transcript.ts runClean via src/secret-exposure.ts markRedactedSecretsExposed: redacted, not compared, exit 1', () => {
    const file = path.join(home, '.claude', 'projects', 'p1', 'session.jsonl');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify({ uuid: 'u1', message: { content: [{ type: 'text', text: 'DEMO_TOKEN=FAKE-demo-token-1234' }] } }) + '\n');
    const res = run(['clean', '--dry-run', '--path', file]);
    expect(res.out).toContain('Found:');
    expectNotReadLine(res, 'stored values not compared');
    expect(res.out).toContain('(1 entry)');
    expect(res.status).toBe(1);
  });

  it('row: src/watch.ts processFile: the watch log says the redacted value was not compared', async () => {
    const saved = process.env.HOME;
    process.env.HOME = home;
    try {
      const file = path.join(home, '.claude', 'projects', 'p1', 'session.jsonl');
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, JSON.stringify({ uuid: 'u1', message: { content: [{ type: 'text', text: 'DEMO_TOKEN=FAKE-demo-token-1234' }] } }) + '\n');
      const logPath = path.join(home, 'watch.log');
      const realWrite = process.stderr.write.bind(process.stderr);
      process.stderr.write = (() => true) as typeof process.stderr.write;
      try {
        await processFile(file, logPath);
      } finally {
        process.stderr.write = realWrite;
      }
      const log = fs.readFileSync(logPath, 'utf-8');
      expect(log).toContain('Redacted 1 credential(s)');
      expect(log).toContain(`stored values not compared: backend ${NAME} is not supported by this version`);
    } finally {
      if (saved === undefined) delete process.env.HOME; else process.env.HOME = saved;
    }
  });
});

describe('a supported backend is unchanged', () => {
  itIfBuilt('status without a backend in the config reports no unsupported backend', () => {
    writeConfig(home, { backend: 'local' });
    const res = run(['status', '--json']);
    const json = JSON.parse(res.stdout);
    expect(json.unsupportedBackend).toBeNull();
    expect(json.configuredBackend).toBe('local');
    expect(res.status).toBe(0);
  });
});
