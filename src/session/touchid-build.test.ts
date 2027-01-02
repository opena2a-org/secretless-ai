/**
 * Why there is no Touch ID helper: the Xcode command line tools are missing,
 * or the compiler did not build it.
 *
 * `child_process` is mocked and no program is started, so the cases run on any
 * system. Without the tools `swiftc` is a stub that opens a window to install
 * them, so the first case holds that it is not started.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const child = vi.hoisted(() => ({
  started: [] as string[],
  tools: undefined as object | undefined,
  compiler: undefined as object | undefined,
}));
vi.mock('child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('child_process')>();
  return {
    ...actual,
    execFileSync: (program: string, args: readonly string[]) => {
      child.started.push([program, ...args].join(' '));
      if (child.tools) throw Object.assign(new Error('Command failed'), child.tools);
      return '';
    },
    execSync: (command: string) => {
      child.started.push(command.split(' ')[0]);
      if (child.compiler) throw Object.assign(new Error('spawnSync /bin/sh ETIMEDOUT'), child.compiler);
      return '';
    },
  };
});

describe('buildTouchIdBinary() where there is no helper to run', () => {
  const saved: Record<string, string | undefined> = {};
  let home: string;
  let build: typeof import('./touchid').buildTouchIdBinary;

  beforeEach(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-touchid-build-'));
    for (const name of ['HOME', 'USERPROFILE']) {
      saved[name] = process.env[name];
      process.env[name] = home;
    }
    child.started.length = 0;
    child.tools = undefined;
    child.compiler = undefined;
    // The helper's path is read from the home when the module loads.
    vi.resetModules();
    build = (await import('./touchid.js')).buildTouchIdBinary;
  });
  afterEach(() => {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('without the command line tools it gives the words of xcode-select and does not start swiftc', () => {
    child.tools = { status: 2, stdout: '', stderr: 'xcode-select: error: stand-in 5483\n' };
    expect(build()).toEqual({ failure: { reason: 'no-tools', said: 'xcode-select: error: stand-in 5483', exitCode: null } });
    expect(child.started).toEqual(['/usr/bin/xcode-select -p']);
  });

  it('a compiler that refuses the source gives its words and its exit code', () => {
    child.compiler = { status: 1, stdout: 'helper.swift:1:1: error: stand-in 5484\n', stderr: '' };
    expect(build()).toEqual({ failure: { reason: 'not-built', said: 'helper.swift:1:1: error: stand-in 5484', exitCode: 1 } });
    expect(child.started).toEqual(['/usr/bin/xcode-select -p', 'swiftc']);
  });

  it('a compiler that ran out of time has no exit code', () => {
    child.compiler = { status: null, stdout: '', stderr: '' };
    expect(build()).toEqual({ failure: { reason: 'not-built', said: 'spawnSync /bin/sh ETIMEDOUT', exitCode: null } });
  });
});
