/**
 * Loads the credential patterns of `@opena2a/credential-patterns` at run time.
 *
 * The package is an ES module with no CommonJS build. This tool is CommonJS
 * and its catalog is read synchronously: `CREDENTIAL_PATTERNS` is part of the
 * public API, and the hooks match against it as soon as the CLI starts. Two
 * ways in, tried in this order:
 *
 * 1. `require()`. Node loads an ES module this way from 20.19 on the 20 line
 *    and from 22.12 on. Node 21 and 22.0 to 22.11, which the `engines` field
 *    of package.json also admits, refuse with ERR_REQUIRE_ESM, as does any
 *    Node started with `--no-experimental-require-module`. Node 22.12 and
 *    23.0 to 23.4 load it but print an ExperimentalWarning on stderr, where a
 *    hook's own message goes, so on those `require()` is not tried.
 * 2. A worker thread that runs `import()`, which every Node can do, and posts
 *    the pattern list back while this thread waits. A `RegExp` crosses the
 *    thread boundary by structured clone with its source and flags intact.
 *
 * Both ways are exercised on the running Node by src/shared-catalog.test.ts.
 */
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { MessageChannel, Worker, receiveMessageOnPort } from 'node:worker_threads';

/** The package the catalog is read from. Its version is pinned in package.json. */
export const SHARED_PACKAGE = '@opena2a/credential-patterns';

/** One pattern as the package holds it. */
export interface SharedPattern {
  id: string;
  name: string;
  regex: RegExp;
  envPrefix: string;
  category?: string;
}

/** How the package was loaded: see the two ways at the top of this file. */
export type SharedCatalogSource = 'require' | 'worker';

/** How long this thread waits for the worker before it gives up. */
const WORKER_TIMEOUT_MS = 20_000;

/** The error codes of a `require()` that an `import()` can still satisfy. */
const NEEDS_IMPORT = new Set(['ERR_REQUIRE_ESM', 'ERR_REQUIRE_ASYNC_MODULE']);

// `createRequire` rather than the bare `require`, which the test runner does
// not hand to a module it loads from source.
const nodeRequire = createRequire(__filename);

/**
 * The patterns of a loaded module, or an error naming what is wrong with
 * them. A catalog that came back empty or misshapen must stop the tool: every
 * check that reads it would otherwise pass everything.
 */
function patternsOf(value: unknown, source: SharedCatalogSource): SharedPattern[] {
  const fail = (what: string): never => {
    throw new Error(`${SHARED_PACKAGE} (loaded by ${source}): ${what}`);
  };
  if (!Array.isArray(value) || value.length === 0) return fail('CREDENTIAL_PATTERNS is not a list of patterns');
  value.forEach((entry: unknown, index: number) => {
    const p = entry as Partial<SharedPattern> | null;
    const ok = p !== null && typeof p === 'object'
      && typeof p.id === 'string' && p.id !== ''
      && typeof p.name === 'string'
      && typeof p.envPrefix === 'string'
      && Object.prototype.toString.call(p.regex) === '[object RegExp]';
    if (!ok) fail(`pattern ${index} lacks an id, a name, an envPrefix or a regex`);
  });
  return value as SharedPattern[];
}

/**
 * The package's patterns by `require()`, or null where this Node refuses to
 * `require()` an ES module. Any other failure, a missing package among them,
 * is thrown.
 */
export function loadByRequire(): SharedPattern[] | null {
  let loaded: { CREDENTIAL_PATTERNS?: unknown };
  try {
    loaded = nodeRequire(SHARED_PACKAGE);
  } catch (err) {
    if (NEEDS_IMPORT.has(String((err as NodeJS.ErrnoException | null)?.code))) return null;
    throw err;
  }
  return patternsOf(loaded.CREDENTIAL_PATTERNS, 'require');
}

/**
 * What the worker runs. It always posts one message, the patterns or the
 * error, and only then wakes the waiting thread, so the message is on the
 * port by the time that thread looks.
 */
const WORKER_SOURCE = `
const { workerData } = require('node:worker_threads');
const { url, signal, port } = workerData;
function send(message) {
  try {
    port.postMessage(message);
  } catch (err) {
    port.postMessage({ error: String((err && err.stack) || err) });
  } finally {
    const flag = new Int32Array(signal);
    Atomics.store(flag, 0, 1);
    Atomics.notify(flag, 0);
  }
}
import(url).then(
  (loaded) => send({ patterns: loaded.CREDENTIAL_PATTERNS }),
  (err) => send({ error: String((err && err.stack) || err) }),
);
`;

/**
 * The package's patterns by `import()` in a worker thread, for a Node that
 * refuses `require()`. Blocks until the worker answers.
 */
export function loadByWorker(): SharedPattern[] {
  const url = pathToFileURL(nodeRequire.resolve(SHARED_PACKAGE)).href;
  const signal = new SharedArrayBuffer(4);
  const { port1, port2 } = new MessageChannel();
  const worker = new Worker(WORKER_SOURCE, {
    eval: true,
    workerData: { url, signal, port: port2 },
    transferList: [port2],
  });
  // The worker is ended below whatever happens; nothing here may keep the
  // process alive or fail it later for a worker that was told to stop.
  worker.unref();
  worker.on('error', () => undefined);
  try {
    Atomics.wait(new Int32Array(signal), 0, 0, WORKER_TIMEOUT_MS);
    const received = receiveMessageOnPort(port1) as { message: { patterns?: unknown; error?: string } } | undefined;
    if (received === undefined) {
      throw new Error(`${SHARED_PACKAGE} (loaded by worker): no answer within ${WORKER_TIMEOUT_MS} ms`);
    }
    if (typeof received.message.error === 'string') {
      throw new Error(`${SHARED_PACKAGE} (loaded by worker): ${received.message.error}`);
    }
    return patternsOf(received.message.patterns, 'worker');
  } finally {
    port1.close();
    void worker.terminate();
  }
}

/**
 * True for the Node releases whose `require()` of an ES module succeeds and
 * prints an ExperimentalWarning: 22.12, and 23.0 to 23.4. Releases 22.13 and
 * 23.5 dropped the warning, and the 20 line never had it.
 */
export function requireWarns(nodeVersion: string = process.versions.node): boolean {
  const [major, minor] = nodeVersion.split('.').map(Number);
  return (major === 22 && minor === 12) || (major === 23 && minor < 5);
}

/** The package's patterns in the package's order, and which way they came. */
export function loadSharedPatterns(): { patterns: SharedPattern[]; source: SharedCatalogSource } {
  const required = requireWarns() ? null : loadByRequire();
  if (required !== null) return { patterns: required, source: 'require' };
  return { patterns: loadByWorker(), source: 'worker' };
}

let loaded: { patterns: SharedPattern[]; source: SharedCatalogSource } | undefined;

/**
 * The package's patterns, loaded on the first call and kept: every caller
 * gets the same list. src/patterns.ts calls this when it is imported. A file
 * the MCP wrapper imports calls it where the list is used instead of
 * importing src/patterns.ts: `protect-mcp` installs the wrapper as a copy of
 * dist/ with no node_modules beside it, which must start without the package
 * (src/argv.test.ts starts one).
 */
export function sharedPatterns(): SharedPattern[] {
  if (loaded === undefined) loaded = loadSharedPatterns();
  return loaded.patterns;
}
