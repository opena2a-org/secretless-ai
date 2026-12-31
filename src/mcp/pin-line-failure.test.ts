import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * mcp-status with one entry whose program cannot be worked out, for a reason
 * no code here expects: the entry's own line says so, and every entry after
 * it is reported as it is. checkPin is made to throw for one server by name;
 * every other call is the real one.
 */

const failing = vi.hoisted(() => ({ server: '', calls: 0 }));

vi.mock('./pins', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./pins')>();
  const checkPin: typeof actual.checkPin = (dataDir, entry, command) => {
    if (entry.server === failing.server) {
      failing.calls++;
      throw new RangeError('Maximum call stack size exceeded');
    }
    return actual.checkPin(dataDir, entry, command);
  };
  return { ...actual, checkPin };
});

import { runMcpStatus } from '../commands/mcp';

const CLI = path.resolve(__dirname, '..', '..', 'dist', 'cli.js');
const NAME = ['DEMO', 'API', 'KEY'].join('_');

let root: string;
let home: string;
let saved: Record<'HOME' | 'USER', string | undefined>;

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-pin-line-')));
  home = path.join(root, 'home');
  fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
  // As `backend set local` leaves it: `local` is the encrypted file.
  fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), JSON.stringify({ backend: 'local' }));
  // The local store's key is made from HOME and USER: this process and the
  // command it starts get the same ones.
  saved = { HOME: process.env.HOME, USER: process.env.USER };
  process.env.HOME = home;
  delete process.env.USER;
  failing.server = '';
  failing.calls = 0;
});

afterEach(() => {
  vi.restoreAllMocks();
  for (const [name, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  fs.rmSync(root, { recursive: true, force: true });
});

describe('mcp-status, when the program of one entry cannot be worked out', () => {
  it('says so on that entry, by the kind of the error, and reports the entries after it', async () => {
    // Made here, and in no file of this repository.
    const value = ['stand', 'in', 'value', String(process.pid)].join('-');
    const servers = Object.fromEntries(['demo', 'later'].map((name) => {
      const file = path.join(root, `${name}.js`);
      fs.writeFileSync(file, `// ${name}\n`);
      return [name, { command: 'node', args: [file], env: { [NAME]: value } }];
    }));
    fs.mkdirSync(path.join(home, '.cursor'));
    fs.writeFileSync(path.join(home, '.cursor', 'mcp.json'), JSON.stringify({ mcpServers: servers }));
    execFileSync(process.execPath, [CLI, 'protect-mcp'], {
      cwd: root,
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { PATH: process.env.PATH, HOME: home, SECRETLESS_OS_KEYCHAIN: 'off', OPENA2A_TELEMETRY: 'off' },
    });

    failing.server = 'demo';
    const lines: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => { lines.push(args.join(' ')); });
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(root);
    const exit = await runMcpStatus();
    cwd.mockRestore();
    const out = lines.join('\n');

    expect(failing.calls).toBeGreaterThan(0);
    expect(exit).toBe(0);
    expect(out).toContain('        program not compared: what its command starts could not be worked out (RangeError)');
    expect(out).toContain('+ later: protected and bound');
    expect(out).toContain(`program pinned: ${path.join(root, 'later.js')} sha256:`);
    expect(out).not.toContain(value);
  });
});
