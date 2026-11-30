import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { execFileSync, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  readBackendConfig, readConfiguredBackend, resolveBackendType, writeBackendConfig, UnsupportedBackendError,
} from './backends/config';
import { warm } from './session/warm';
import { escapeForDisplay } from './display-safe';

/**
 * #182, part 1: a config naming a backend this version does not implement is
 * refused, never read as the default.
 *
 * Every secret command exits 1 with the backend's name, the installed version
 * and the first version that supports it, and reads and writes no store.
 * `status`, `backend`, `cache` and `mcp-status` name the backend as
 * unsupported; what they cannot read for it is said, not left out. The CLI
 * and the wrapper run from the build (`dist/`), each in a home of its own.
 */

const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'dist', 'cli.js');
const WRAPPER_JS = path.join(ROOT, 'dist', 'mcp-wrapper.js');
const VERSION: string = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf-8')).version;
const UNSUPPORTED = 'aws-sm';
const SHOWN = `${UNSUPPORTED} (unsupported by secretless-ai ${VERSION})`;
const NAME = ['MY', 'SERVICE', 'API', 'KEY'].join('_');
const VALUE = ['stand', 'in', 'value', String(process.pid)].join('-');

let home: string;
let project: string;
let savedHome: string | undefined;

function writeConfig(content: unknown): void {
  fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), JSON.stringify(content));
}

/** Every file under ~/.secretless-ai, as paths relative to it. */
function secretlessFiles(): string[] {
  const dir = path.join(home, '.secretless-ai');
  return (fs.readdirSync(dir, { recursive: true }) as string[]).map(String).sort();
}

function childEnv(): NodeJS.ProcessEnv {
  return { PATH: process.env.PATH, HOME: home, SECRETLESS_OS_KEYCHAIN: 'off', OPENA2A_TELEMETRY: 'off' };
}

function cli(args: string[], input?: string) {
  const r = spawnSync(process.execPath, [CLI_PATH, ...args], { cwd: project, encoding: 'utf-8', env: childEnv(), input });
  return { code: r.status, out: r.stdout, err: r.stderr, all: r.stdout + r.stderr };
}

function cliOk(args: string[]): string {
  return execFileSync(process.execPath, [CLI_PATH, ...args], { cwd: project, encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'], env: childEnv() });
}

/** The refusal: the backend's name, the installed version and the first version that supports it. */
function expectRefusal(text: string): void {
  expect(text).toContain(`Configured backend "${UNSUPPORTED}" is not supported by secretless-ai ${VERSION}.`);
  expect(text).toContain(`installed ${VERSION}`);
  expect(text).toContain(`First version that supports "${UNSUPPORTED}": none up to ${VERSION}`);
  expect(text).toContain('Nothing was read from or written to any store.');
  expect(text).toContain('secretless-ai backend set <local|keychain|1password|vault|gcp-sm>');
}

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-unsupported-home-'));
  project = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-unsupported-proj-'));
  savedHome = process.env.HOME;
  process.env.HOME = home;
  writeConfig({ backend: UNSUPPORTED, cacheTtl: 0 });
});

afterEach(() => {
  if (savedHome === undefined) delete process.env.HOME;
  else process.env.HOME = savedHome;
  fs.rmSync(home, { recursive: true, force: true });
  fs.rmSync(project, { recursive: true, force: true });
});

describe('reading a config that names an unsupported backend', () => {
  it('is "unsupported", never "none": readBackendConfig and resolveBackendType throw', () => {
    expect(readConfiguredBackend()).toEqual({ kind: 'unsupported', name: UNSUPPORTED });
    expect(() => readBackendConfig()).toThrow(UnsupportedBackendError);
    expect(() => resolveBackendType()).toThrow(UnsupportedBackendError);
    try {
      resolveBackendType();
    } catch (err) {
      expect(err).toBeInstanceOf(UnsupportedBackendError);
      expect((err as UnsupportedBackendError).backendName).toBe(UNSUPPORTED);
      expect((err as UnsupportedBackendError).installedVersion).toBe(VERSION);
      expectRefusal((err as Error).message);
    }
  });

  it('a non-string backend is unsupported too, and a flag naming a supported backend is honoured', () => {
    writeConfig({ backend: 5 });
    expect(readConfiguredBackend()).toEqual({ kind: 'unsupported', name: '5' });
    expect(resolveBackendType('local')).toBe('local');
    expect(() => resolveBackendType('nope')).toThrow(UnsupportedBackendError);
  });

  it('a supported backend and no backend read as before', () => {
    writeConfig({ backend: 'vault' });
    expect(readConfiguredBackend()).toEqual({ kind: 'supported', type: 'vault' });
    expect(resolveBackendType()).toBe('vault');
    writeConfig({ cacheTtl: 0 });
    expect(readConfiguredBackend()).toEqual({ kind: 'none' });
    expect(resolveBackendType()).toBe('local');
  });

  it('writeBackendConfig replaces it and keeps the other keys', () => {
    writeBackendConfig('local');
    expect(readConfiguredBackend()).toEqual({ kind: 'supported', type: 'local' });
    expect(JSON.parse(fs.readFileSync(path.join(home, '.secretless-ai', 'config.json'), 'utf-8')).cacheTtl).toBe(0);
  });

  it('warm refuses before it authenticates or preloads anything', async () => {
    await expect(warm(60, false)).rejects.toThrow(UnsupportedBackendError);
  });
});

describe('secret commands with an unsupported backend configured', () => {
  it('secret set, secret list, run, env, backend list and backend purge exit 1 with the refusal, and no store is written', () => {
    const sentinel = path.join(project, 'child-ran');
    const cases: string[][] = [
      ['secret', 'set', `${NAME}=${VALUE}`],
      ['secret', 'list'],
      ['run', '--', process.execPath, '-e', `require('fs').writeFileSync(${JSON.stringify(sentinel)}, 'ran')`],
      ['env'],
      ['backend', 'list'],
      ['backend', 'purge', '--yes'],
    ];
    for (const args of cases) {
      const r = cli(args);
      expect(r.code, args.join(' ')).toBe(1);
      expectRefusal(r.all);
    }
    expect(fs.existsSync(sentinel)).toBe(false);
    expect(secretlessFiles()).toEqual(['config.json']);
  });

  it('secret set from stdin refuses too, and the value is nowhere under ~/.secretless-ai', () => {
    const r = cli(['secret', 'set', NAME], `${VALUE}\n`);
    expect(r.code).toBe(1);
    expectRefusal(r.all);
    expect(secretlessFiles()).toEqual(['config.json']);
  });

  it('after `backend set local` the same commands run against the local store', () => {
    const set = cliOk(['backend', 'set', 'local']);
    expect(set).toContain('Backend set to: local');
    expect(set).toContain(`It replaces ${SHOWN}. Nothing was read from that`);
    expect(set).not.toContain('migrate --from');
    expect(cli(['secret', 'set', `${NAME}=${VALUE}`]).code).toBe(0);
    expect(cliOk(['secret', 'list'])).toContain(NAME);
  });
});

describe('status, backend and cache with an unsupported backend configured', () => {
  it('status names the backend as unsupported, and says the biometric session was not checked', () => {
    const r = cli(['status']);
    expect(r.code).toBe(0);
    expect(r.out).toContain(`  Backend   ${SHOWN} (user-config: ~/.secretless-ai/config.json)`);
    expect(r.out).toContain(`  Project   not read, the backend is unsupported by secretless-ai ${VERSION} (default)`);
    expect(r.out).toContain(`  Identity  not read, the backend is unsupported by secretless-ai ${VERSION} (default)`);
    expect(r.out).toMatch(new RegExp(`⚠ Backend ${SHOWN.replace(/[()]/g, '\\$&')}: every secret command refuses +→ secretless-ai backend set <local\\|keychain\\|1password\\|vault\\|gcp-sm>`));
    expect(r.out).toContain(`⚠ Biometric session not checked: backend ${SHOWN}`);
    // Not the default it is not.
    expect(r.out).not.toMatch(/Backend {3}(local|keychain)/);
  });

  it('status --json gives the name, backendSupported false and session.relevant null', () => {
    const json = JSON.parse(cliOk(['status', '--json']));
    expect(json.backend).toBe(UNSUPPORTED);
    expect(json.configuredBackend).toBe(UNSUPPORTED);
    expect(json.backendSupported).toBe(false);
    expect(json.resolved.backend.value).toBe(SHOWN);
    expect(json.session.relevant).toBeNull();
  });

  it('status --json with a supported backend says backendSupported true', () => {
    writeConfig({ backend: 'local' });
    const json = JSON.parse(cliOk(['status', '--json']));
    expect(json.backend).toBe('local');
    expect(json.backendSupported).toBe(true);
    expect(typeof json.session.relevant).toBe('boolean');
  });

  it('backend and cache name it as unsupported', () => {
    const backend = cliOk(['backend']);
    expect(backend).toContain(`  Current:      ${SHOWN}\n`);
    expect(backend).toContain(`  Config file:  ${SHOWN}\n`);
    const cache = cliOk(['cache']);
    expect(cache).toContain(`  Backend:  ${SHOWN}\n`);
    expect(cache).toContain(`  Status:   Not known (the configured backend is unsupported by secretless-ai ${VERSION}`);
  });

  it('a name with a control character is shown escaped', () => {
    const hostile = 'aws\u001b[2Ksm';
    const escaped = escapeForDisplay(hostile);
    expect(escaped).not.toContain('\u001b');
    writeConfig({ backend: hostile });
    const r = cli(['status']);
    expect(r.out).toContain(`${escaped} (unsupported by`);
    expect(r.out).not.toContain('\u001b[2K');
    const refused = cli(['secret', 'list']);
    expect(refused.code).toBe(1);
    expect(refused.all).toContain(`Configured backend "${escaped}"`);
    expect(refused.all).not.toContain('\u001b[2K');
  });
});

describe('mcp-status and the wrapper with an unsupported backend configured', () => {
  const sentinel = () => path.join(project, 'server-started');
  const serverArgs = () => ['-e', `require('fs').writeFileSync(${JSON.stringify(sentinel())}, 'ran')`];

  /** Two servers protected under `local`, then the config switched to the unsupported backend. */
  function protectThenSwitch(): Record<string, { command: string; args: string[] }> {
    writeConfig({ backend: 'local', cacheTtl: 0 });
    const configPath = path.join(home, '.cursor', 'mcp.json');
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({
      mcpServers: {
        alpha: { command: process.execPath, args: serverArgs(), env: { [NAME]: VALUE } },
        beta: { command: process.execPath, args: serverArgs(), env: { [NAME]: VALUE } },
      },
    }));
    cliOk(['protect-mcp']);
    const before = cliOk(['mcp-status']);
    expect(before).toContain('    + alpha: protected and bound');
    expect(before).toContain('    + beta: protected and bound');
    const servers = JSON.parse(fs.readFileSync(configPath, 'utf-8')).mcpServers;
    // beta names its backend, so it does not read the configured one.
    servers.beta.args = ['--backend', 'local', ...servers.beta.args];
    fs.writeFileSync(configPath, JSON.stringify({ mcpServers: servers }));
    writeConfig({ backend: UNSUPPORTED, cacheTtl: 0 });
    return servers;
  }

  it('an entry reading the configured backend says its binding was not read and is counted; one with --backend is read', () => {
    protectThenSwitch();
    const out = cliOk(['mcp-status']);
    expect(out).toContain(`  Backend: ${SHOWN}\n`);
    expect(out).toContain(
      `    ? alpha: protected, but its binding was not read: it reads the configured backend ${SHOWN}, so the wrapper does not start it\n`,
    );
    expect(out).toContain('    + beta: protected and bound\n');
    expect(out).toContain(
      `  1 protected server(s) read the configured backend ${SHOWN}: their bindings were not read, and the wrapper does not start them.\n`,
    );
    expect(out).toContain('backend set <local|keychain|1password|vault|gcp-sm>');
    expect(out).not.toContain('All protected servers use');
  });

  it('the wrapper refuses an entry reading the configured backend, and does not start the server', () => {
    const servers = protectThenSwitch();
    const r = spawnSync(process.execPath, [WRAPPER_JS, ...servers.alpha.args], { cwd: project, encoding: 'utf-8', env: childEnv() });
    expect(r.status).toBe(1);
    expectRefusal(r.stderr);
    expect(r.stderr).toContain('secretless-mcp: The server was not started.');
    expect(fs.existsSync(sentinel())).toBe(false);

    // An entry that names a supported backend is started as before.
    const started = spawnSync(process.execPath, [WRAPPER_JS, ...servers.beta.args], { cwd: project, encoding: 'utf-8', env: childEnv() });
    expect(started.status, started.stderr).toBe(0);
    expect(fs.existsSync(sentinel())).toBe(true);
  });
});
