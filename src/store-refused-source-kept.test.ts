// Nothing is lost when the store refuses. Two commands take a value out of a
// file and put it in the store: `import <file>` (a .env file) and
// `protect-mcp` (a key in the env block of an MCP config). When the store
// refuses the value, the file is the person's only copy of it, so the file is
// left byte for byte as it was, the command does not exit 0, it does not say
// the value is stored, and no other file holds the value.
//
// src/store-refusal-writes.test.ts holds what these commands say over a store
// that refuses, and that the values are still somewhere in the file. Here the
// file is compared whole, and every other file of the home and of the project
// is read for the values.
//
// How the store is made to refuse. As in src/store-refusal-writes.test.ts:
// the last byte of each encrypted store file in the temporary home is changed.
// The file is authenticated (AES-256-GCM), so every read of it is refused, and
// a write reads it first.
//
// Each command is run in two homes built the same way, first over the store as
// it is. That run has to exit 0, change the store and say the values are
// stored, in words the patterns here recognise, and `protect-mcp` has to
// rewrite its file. Without it, a command line that never reached the store, a
// wording the patterns do not know, or a config the command leaves alone would
// pass every case.
//
// No file of this machine's own home is read: HOME and the project are
// folders made for the run, the OS keychain is off, and PATH names an empty
// folder, so no other program is started. No connection is opened.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, type ChildProcess } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'dist', 'cli.js');
const CHILD_TIMEOUT_MS = 60_000;
const SETUP_TIMEOUT_MS = 240_000;

/** In the store before each command, so that the store file is there to refuse. */
const SEED_NAME = 'KEPT_SEED';
const SEED_MCP_NAME = 'KEPT_SEED_MCP_TOKEN';
const ENV_NAMES = ['KEPT_ENV_ONE', 'KEPT_ENV_TWO'];
const MCP_NAME = 'KEPT_MCP_TOKEN';
const MCP_SERVER = 'kept';

// Made when the test runs.
const made = (kind: string): string => [kind, 'word', crypto.randomBytes(12).toString('hex')].join('-');
const SEED_VALUE = made('seed');
const SEED_MCP_VALUE = made('wrapped');
const ENV_VALUES = [made('first'), made('second')];
const MCP_VALUE = made('mcp');
const VALUES = [SEED_VALUE, SEED_MCP_VALUE, ...ENV_VALUES, MCP_VALUE];

/** The store said it could not be read, in the tool's own words. */
const SAYS_REFUSED = /store could not be (?:decrypted|read)/i;

interface Finished { code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }
const outputOf = (r: Finished): string => `${r.stdout}\n${r.stderr}`;
/** For a failure's message: what was printed, with the made values taken out. */
const report = (r: Finished): string =>
  VALUES.reduce((text, value) => text.split(value).join('<value>'), `exit ${r.code ?? r.signal}\n${outputOf(r)}`);

const children: ChildProcess[] = [];
const folders: string[] = [];

/** Every file under `dir`, by its path from `dir`. */
function filesUnder(dir: string, from = dir): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return filesUnder(full, from);
    return entry.isFile() ? [path.relative(from, full)] : [];
  });
}

const STORES = ['store', 'mcp-vault'] as const;

/** A temporary home and a temporary project, each a folder of its own, and the CLI run inside them. */
class World {
  readonly home = fs.mkdtempSync(path.join(os.tmpdir(), 'slsk-home-'));
  readonly project = fs.mkdtempSync(path.join(os.tmpdir(), 'slsk-project-'));

  constructor() {
    folders.push(this.home, this.project);
    fs.mkdirSync(path.join(this.home, 'no-programs'));
  }

  async run(args: string[], input = ''): Promise<Finished> {
    // Built from nothing: no setting, credential or agent variable of the
    // machine reaches the command.
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      cwd: this.project,
      env: {
        HOME: this.home,
        USERPROFILE: this.home,
        USER: 'source-kept-test',
        SHELL: '/bin/zsh',
        PATH: path.join(this.home, 'no-programs'),
        SECRETLESS_OS_KEYCHAIN: 'off',
        OPENA2A_TELEMETRY: 'off',
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    children.push(child);
    const out: Finished = { code: null, signal: null, stdout: '', stderr: '' };
    child.stdout!.on('data', (chunk) => { out.stdout += String(chunk); });
    child.stderr!.on('data', (chunk) => { out.stderr += String(chunk); });
    child.stdin!.on('error', () => {}); // It may exit without reading its input.
    const ended = new Promise<Finished>((resolve, reject) => {
      child.on('error', reject);
      child.on('close', (code, signal) => resolve(Object.assign(out, { code, signal })));
    });
    child.stdin!.end(input);
    const timer = setTimeout(() => child.kill('SIGKILL'), CHILD_TIMEOUT_MS);
    try {
      return await ended;
    } finally {
      clearTimeout(timer);
    }
  }

  async ok(args: string[], input?: string): Promise<void> {
    const result = await this.run(args, input);
    expect(result.code, `${args.join(' ')}: ${report(result)}`).toBe(0);
  }

  storeFile(store: typeof STORES[number]): string {
    return path.join(this.home, '.secretless-ai', store, 'secrets.enc');
  }

  /** Changes the last byte of each store file. */
  damage(): void {
    for (const store of STORES) {
      const bytes = fs.readFileSync(this.storeFile(store));
      bytes[bytes.length - 1] ^= 0xff;
      fs.writeFileSync(this.storeFile(store), bytes);
    }
  }

  /** The files of the home and of the project that hold one of `values`, but for `source`. */
  holdersOf(values: string[], source: string): string[] {
    return [this.home, this.project].flatMap((dir) => filesUnder(dir)
      .map((file) => path.join(dir, file))
      .filter((file) => file !== source)
      .filter((file) => {
        const bytes = fs.readFileSync(file);
        return values.some((value) => bytes.includes(value));
      })
      // Named by its folder and not by the run's temporary path.
      .map((file) => `${dir === this.home ? '<home>' : '<project>'}/${path.relative(dir, file)}`));
  }
}

const server = (env: Record<string, string>): object => ({ command: 'node', args: ['server.js'], env });

/**
 * A home whose two stores each hold a value: the secret store through `secret
 * set`, and the MCP store through `protect-mcp` over a server of a config in
 * the home. The project is empty.
 */
async function worldWithStores(): Promise<World> {
  const world = new World();
  await world.ok(['backend', 'set', 'local']);
  await world.ok(['secret', 'set', SEED_NAME], SEED_VALUE);
  fs.mkdirSync(path.join(world.home, '.cursor'));
  fs.writeFileSync(
    path.join(world.home, '.cursor', 'mcp.json'),
    JSON.stringify({ mcpServers: { seeded: server({ [SEED_MCP_NAME]: SEED_MCP_VALUE }) } }),
  );
  await world.ok(['protect-mcp']);
  for (const store of STORES) expect(fs.existsSync(world.storeFile(store)), `${store} has a file`).toBe(true);
  return world;
}

interface Case {
  /** The command as typed, for the test's name. */
  command: string;
  args: string[];
  /** The file the command takes the values from, by its path from the project. */
  source: string;
  /** What the file holds before the command. */
  text: string;
  /** The values the file holds. */
  values: string[];
  /** The store the command puts them in. */
  store: typeof STORES[number];
  /** The lines of the output that say the values are in the store. */
  claims: (output: string) => string[];
  /** Set where the command, when it worked, writes the file again without the values. */
  rewritesWhenWorking?: true;
}

/**
 * The lines of `output` that one of `patterns` matches. `Not stored`, `Nothing
 * was imported`: taken out of a line before it is read, and only these words.
 */
const linesSaying = (output: string, done: string, ...patterns: RegExp[]): string[] =>
  output.split('\n')
    .map((line) => line.replace(new RegExp(`\\b(?:not|nothing)(?: (?:is|are|was|were|been))? (?:${done})\\b`, 'gi'), '<not done>'))
    .filter((line) => [new RegExp(`\\b(?:${done})\\b`, 'i'), ...patterns].some((pattern) => pattern.test(line)));

const CASES: Case[] = [
  {
    command: 'import <.env file>',
    args: ['import', '.env'],
    source: '.env',
    text: ENV_NAMES.map((name, i) => `${name}=${ENV_VALUES[i]}\n`).join(''),
    values: ENV_VALUES,
    store: 'store',
    // `Imported 2 secret(s) from .env:`, and `+ NAME`, a row of the list under it.
    claims: (output) => linesSaying(output, 'imported|stored', new RegExp(`^\\s*\\+\\s+(?:${ENV_NAMES.join('|')})\\b`)),
  },
  {
    command: 'protect-mcp',
    args: ['protect-mcp'],
    // Claude Code's .mcp.json: the project-level config `protect-mcp` rewrites.
    source: '.mcp.json',
    text: `${JSON.stringify({ mcpServers: { [MCP_SERVER]: server({ [MCP_NAME]: MCP_VALUE }) } }, null, 2)}\n`,
    values: [MCP_VALUE],
    store: 'mcp-vault',
    // `+ client/server`, `NAME (encrypted)`, `1 secret(s) encrypted across 1
    // server(s).`, `Protected servers start as before.`
    claims: (output) => linesSaying(output, 'protected|encrypted|stored', new RegExp(`^\\s*\\+\\s+\\S+/${MCP_SERVER}\\b`)),
    rewritesWhenWorking: true,
  },
];

afterAll(() => {
  for (const child of children) {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  }
  for (const folder of folders) fs.rmSync(folder, { recursive: true, force: true });
});

describe.each(CASES)('$command, over a store that refuses', (c) => {
  let worked: Finished;
  let changedStoreWhenWorking: boolean;
  let workedSource: Buffer;
  let result: Finished;
  let world: World;
  let source: string;
  // Here and not in a test: a command that could not be run at all fails the
  // suite, and is never taken for an expected failure.
  beforeAll(async () => {
    const working = await worldWithStores();
    fs.writeFileSync(path.join(working.project, c.source), c.text);
    const whole = fs.readFileSync(working.storeFile(c.store));
    worked = await working.run(c.args);
    changedStoreWhenWorking = !fs.readFileSync(working.storeFile(c.store)).equals(whole);
    workedSource = fs.readFileSync(path.join(working.project, c.source));

    world = await worldWithStores();
    source = path.join(world.project, c.source);
    fs.writeFileSync(source, c.text);
    expect(world.holdersOf(c.values, source), 'the file is the only copy before the command').toEqual([]);
    world.damage();
    result = await world.run(c.args);
    expect(result.signal, report(result)).toBeNull();
  }, SETUP_TIMEOUT_MS);

  it('stores the values and says so when the store does not refuse', () => {
    expect(worked.code, report(worked)).toBe(0);
    expect(outputOf(worked)).not.toMatch(SAYS_REFUSED);
    expect(changedStoreWhenWorking, report(worked)).toBe(true);
    expect(c.claims(outputOf(worked)), report(worked)).not.toEqual([]);
  });

  if (c.rewritesWhenWorking) {
    it('writes the file again without the values when the store does not refuse', () => {
      // Booleans, here and below, so that a failure does not print a value.
      expect(workedSource.equals(Buffer.from(c.text))).toBe(false);
      expect(c.values.some((value) => workedSource.includes(value))).toBe(false);
    });
  }

  it('is refused by the store', () => {
    expect(SAYS_REFUSED.test(outputOf(result)), report(result)).toBe(true);
  });

  it('leaves the file byte for byte as it was', () => {
    expect(fs.readFileSync(source).equals(Buffer.from(c.text))).toBe(true);
  });

  it('does not exit 0', () => {
    expect(result.code, report(result)).not.toBe(0);
  });

  it('does not say the values are stored', () => {
    expect(c.claims(outputOf(result)), report(result)).toEqual([]);
  });

  it('leaves no other file of the home or of the project holding a value', () => {
    expect(world.holdersOf(c.values, source)).toEqual([]);
  });
});
