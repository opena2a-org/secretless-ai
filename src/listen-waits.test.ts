import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';

/**
 * A test that waits for a server in a promise that cannot reject, as in
 *
 *     await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
 *
 * never settles where the system refuses the bind: the server raises `error`,
 * nothing rejects, and the test or hook waits out its 60 s limit. A file of
 * forty such tests runs past forty minutes, and the system's words ("listen
 * EPERM: operation not permitted") are printed only when the file ends.
 *
 * startListening of src/broker/start-listening.test-support.ts rejects with
 * the system's own error, so the test fails at once and its failure holds
 * those words. This file reads every test and test-support file under src/
 * and fails when one calls `.listen(` itself. A file that must is named in
 * LISTENS_ITSELF with its reason and the number of its calls.
 */

const SRC = __dirname;
const REPO_ROOT = path.resolve(SRC, '..');
const HELPER = 'src/broker/start-listening.test-support.ts';

/** A call of a server's listen, as it is written in a source text. */
const LISTEN_CALL = /\.listen\s*\(/g;

interface Named {
  /** How many times the file calls `.listen(`: one more is a call nobody gave a reason for. */
  calls: number;
  /** Why the helper does not fit, and why no wait there can outlast a refused listen. */
  reason: string;
}

const LISTENS_ITSELF: Record<string, Named> = {
  [HELPER]: {
    calls: 1,
    reason: 'the helper itself: it hears `error` before it starts the listen and rejects with what the server raises',
  },
  'src/broker/daemon.test.ts': {
    calls: 1,
    reason: 'a listen on a socket path, not on a loopback port, whose error code is the outcome the test reads: '
      + 'its `error` listener settles the promise with that code',
  },
  'src/release-artifact-review.test-support.ts': {
    calls: 1,
    reason: 'inside the source text of the stand-in registry, a child program the helper starts: it hears `error` '
      + 'before the listen and exits at once, and the helper rejects with the child\'s stderr',
  },
  'src/scan-egress.test.ts': {
    calls: 1,
    reason: 'inside the source text of a child program the test starts, which hears no `error`: a refused listen '
      + 'ends the child at once and the test fails with the child\'s stderr',
  },
};

/** This file names the call in its own words and samples. */
const THIS_FILE = path.relative(REPO_ROOT, __filename).split(path.sep).join('/');

function testFiles(dir: string): string[] {
  const found: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) found.push(...testFiles(full));
    else if (/\.test(-support)?\.ts$/.test(entry.name)) found.push(full);
  }
  return found;
}

/** The 1-based lines of `source` that call `.listen(`. */
function listenLines(source: string): number[] {
  const lines: number[] = [];
  source.split('\n').forEach((line, index) => {
    for (let n = (line.match(LISTEN_CALL) ?? []).length; n > 0; n--) lines.push(index + 1);
  });
  return lines;
}

const FILES = testFiles(SRC)
  .map((full) => ({ name: path.relative(REPO_ROOT, full).split(path.sep).join('/'), full }))
  .filter(({ name }) => name !== THIS_FILE)
  .sort((a, b) => a.name.localeCompare(b.name));

describe('a test waits for a listen through startListening, which rejects when the listen is refused', () => {
  it('finds the call in the forms the tests wrote it in', () => {
    const cannotReject = [
      'await new Promise<void>((resolve) => { server.listen(0, \'127.0.0.1\', resolve); });',
      'await new Promise<void>(r => server.listen(0, \'127.0.0.1\', r));',
      'return new Promise((resolve) => {',
      '  server.listen (0, \'127.0.0.1\', () => resolve(server.address()));',
      '});',
    ].join('\n');
    expect(listenLines(cannotReject)).toEqual([1, 2, 4]);
    expect(listenLines('const { port } = await startListening(server);\nawait listen(handler);\n')).toEqual([]);
  });

  it('reads the test files of src/, the helper among them', () => {
    expect(FILES.length).toBeGreaterThan(100);
    expect(FILES.map(({ name }) => name)).toContain(HELPER);
    expect(FILES.map(({ name }) => name)).toContain('src/broker/proxy.test.ts');
  });

  it('no test file calls `.listen(` itself, but the ones named here with a reason', () => {
    const unnamed: string[] = [];
    for (const { name, full } of FILES) {
      if (name in LISTENS_ITSELF) continue;
      for (const line of listenLines(fs.readFileSync(full, 'utf-8'))) unnamed.push(`${name}:${line}`);
    }
    expect(
      unnamed,
      'each of these calls `.listen(` itself. A wait on it that cannot reject holds the test for its whole time '
      + 'limit where the system refuses the bind. Await startListening(server) of ' + HELPER + ', which rejects '
      + 'with the system\'s error; or, where the helper does not fit, hear `error` first and name the file in '
      + 'LISTENS_ITSELF with the reason',
    ).toEqual([]);
  });

  it('each file named here still calls `.listen(` as many times as its reason covers', () => {
    const counted: Record<string, number> = {};
    const named: Record<string, number> = {};
    for (const [name, { calls, reason }] of Object.entries(LISTENS_ITSELF)) {
      expect(reason.length, `${name} is named without a reason`).toBeGreaterThan(20);
      const full = path.join(REPO_ROOT, name);
      counted[name] = fs.existsSync(full) ? listenLines(fs.readFileSync(full, 'utf-8')).length : 0;
      named[name] = calls;
    }
    expect(counted, 'a call was added to a named file, or a named file no longer needs its entry').toEqual(named);
  });

  it('the listen a named test file waits for in its own process is heard for `error` first', () => {
    // The child program of src/scan-egress.test.ts is not waited for in a promise of the
    // test's process; the other two set an `error` listener just above the call.
    for (const name of [HELPER, 'src/broker/daemon.test.ts']) {
      const lines = fs.readFileSync(path.join(REPO_ROOT, name), 'utf-8').split('\n');
      for (const line of listenLines(lines.join('\n'))) {
        const above = lines.slice(Math.max(0, line - 12), line - 1).join('\n');
        expect(above, `${name}:${line} starts a listen with no \`error\` listener set above it`)
          .toMatch(/\.once\('error',/);
      }
    }
  });
});
