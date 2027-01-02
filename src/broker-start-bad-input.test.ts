import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, type ChildProcess } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as net from 'net';
import * as path from 'path';
import { startListening } from './broker/start-listening.test-support';
import { fencedBlocks } from './docs-pages.test-support';
import { HOME_SOCKET_BYTES, makeSocketFolder } from './socket-folder.test-support';

/**
 * What `broker start` tells a person whose policy file or grant file is
 * missing, unreadable or not valid.
 *
 * docs/use-cases/run-broker.md tells its reader to give the broker two files
 * at start: a policy file and a grant file, each at its default path in
 * `~/.secretless-ai` or at a path named on the command line. The agent
 * credential of `--agent-atx` is no part of this: the page says its content
 * is read on each call, and a start checks only that it exists and who can
 * read it.
 *
 * Each case makes one such file wrong in one way, starts the built broker in
 * a HOME of its own, on a port that was free, with the command the page
 * gives, and reads five things from that one run. A default path that does
 * not exist is the ordinary start without the file, so that case is run for
 * a named path only.
 *
 * The files are made from the page's own examples, so a broker that refuses
 * a case does so for the one fault the case put in.
 *
 * The run is in beforeAll, and every listen of the test goes through
 * startListening, so a machine that refuses the test's own listen fails the
 * case at once with the system's words. A broker that such a machine stops
 * at its own listen names no start file, and passes for none of these.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const BROKER_GUIDE = path.join(REPO_ROOT, 'docs', 'use-cases', 'run-broker.md');
const GUIDE = fs.readFileSync(BROKER_GUIDE, 'utf-8');

/** The broker ends by itself within this; on an idle machine it takes well under a second. */
const ENDS_WITHIN_MS = 20_000;

/** A line of a stack trace: spaces, "at ", and what was called. */
const STACK_LINE = /^\s+at\s/;

/** A row of the screen `broker start` prints once the broker runs. */
const START_SCREEN_ROW = /^\s*(PID|HTTP port|Socket|Token file|Grants|Resolve|Proxy):\s|Press Ctrl\+C/;

/** Mode 000 does not keep root from reading a file. */
const IS_ROOT = process.getuid?.() === 0;

interface Run {
  /** False when the broker was still running after ENDS_WITHIN_MS and the test ended it. */
  endedByItself: boolean;
  code: number | null;
  signal: NodeJS.Signals | null;
  output: string;
  /** Null when the test could listen on the broker's port after the run; the system's words when it could not. */
  portRefusal: string | null;
}

/** One file the guide tells its reader to give the broker at start. */
interface StartFile {
  name: string;
  /** The option the guide names the file's path with. */
  flag: string;
  /** The file's name in `~/.secretless-ai`, where the broker reads it when no path is named. */
  defaultName: string;
  /** The whole example of the guide, which the broker loads. */
  example: string;
  /** A field the broker's loader requires, and the line of the example that gives it. */
  required: { field: string; line: RegExp };
}

/** One way a start file is wrong. */
interface Fault {
  title: string;
  /** Makes `file` wrong in this way. */
  make(file: string, startFile: StartFile): void;
  /** What the broker's line about the file must say. */
  says(startFile: StartFile): RegExp;
  /** False for the fault that only a path named on the command line can have. */
  atDefaultPath: boolean;
  /** True for the fault root does not meet. */
  skipped?: boolean;
}

/** The arguments of the command the guide gives under "Start the broker". */
function documentedStart(): string[] {
  const { lines, blocks } = fencedBlocks(GUIDE);
  const heading = lines.indexOf('## Start the broker');
  const command = blocks.find((b) => b.start > heading)?.body.join('\n').trim();
  if (heading === -1 || command !== 'npx secretless-ai broker start') {
    throw new Error(`${BROKER_GUIDE} gives another command to start the broker: ${command}`);
  }
  return command.split(' ').slice(2);
}

/** The whole file the guide shows under the line that tells its reader to create `~/.secretless-ai/<name>`. */
function documentedFile(name: string): string {
  const { lines, blocks } = fencedBlocks(GUIDE);
  const line = lines.findIndex((text) => text.endsWith(`Create \`~/.secretless-ai/${name}\`:`));
  const block = blocks.find((b) => b.start > line);
  if (line === -1 || !block) throw new Error(`${BROKER_GUIDE} shows no ${name}`);
  return block.body.join('\n');
}

/** The option the guide names a start file's path with, which must be on the page as `<flag> <path>`. */
function documentedFlag(flag: string): string {
  if (!GUIDE.includes(`\`${flag} <path>\``)) throw new Error(`${BROKER_GUIDE} no longer names ${flag} <path>`);
  return flag;
}

/**
 * The guide prints `"publicKeyHex": "<...>"` where the operator writes the
 * issuer's key. A public key made for the run takes that place, so the grant
 * example is one the broker loads.
 */
function withIssuerKey(grantFile: string): string {
  const publicKeyHex = crypto
    .generateKeyPairSync('ed25519')
    .publicKey.export({ type: 'spki', format: 'der' })
    .subarray(-32)
    .toString('hex');
  const completed = grantFile.replace(/("publicKeyHex"\s*:\s*)"<[^"]*>"/g, `$1"${publicKeyHex}"`);
  if (completed === grantFile) throw new Error(`${BROKER_GUIDE} shows a grant file with no publicKeyHex to fill in`);
  return completed;
}

const START_FILES: StartFile[] = [
  {
    name: 'policy file',
    flag: documentedFlag('--policy-file'),
    defaultName: 'broker-policies.json',
    example: documentedFile('broker-policies.json'),
    required: { field: 'credentialSelector', line: /^\s*"credentialSelector": .*\n/m },
  },
  {
    name: 'grant file',
    flag: documentedFlag('--grant-file'),
    defaultName: 'broker-grants.json',
    example: withIssuerKey(documentedFile('broker-grants.json')),
    required: { field: 'providerId', line: /^\s*"providerId": .*\n/m },
  },
];

/** The first half of the example: it stops inside a value, as a file whose writing was interrupted does. */
function cutOff(example: string): string {
  const cut = example.slice(0, Math.floor(example.length / 2));
  let parses = true;
  try { JSON.parse(cut); } catch { parses = false; }
  if (parses) throw new Error(`half of the example still parses as JSON:\n${cut}`);
  return cut;
}

/** The example without the line of one required field: still JSON, and not a file the loader accepts. */
function lacking(startFile: StartFile): string {
  const changed = startFile.example.replace(startFile.required.line, '');
  if (changed === startFile.example) {
    throw new Error(`the ${startFile.name} of ${BROKER_GUIDE} has no line for ${startFile.required.field}`);
  }
  JSON.parse(changed);
  return changed;
}

const FAULTS: Fault[] = [
  {
    title: 'does not exist',
    make: () => { /* nothing is made at the path */ },
    says: () => /\b(does not exist|no such file|not found)\b/i,
    atDefaultPath: false,
  },
  {
    title: 'is a folder',
    make: (file) => fs.mkdirSync(file),
    says: () => /\b(directory|folder)\b|\bnot a (regular )?file\b/i,
    atDefaultPath: true,
  },
  {
    title: 'is empty',
    make: (file) => fs.writeFileSync(file, ''),
    says: () => /\bempty\b|\bnot a single well-formed JSON value\b/i,
    atDefaultPath: true,
  },
  {
    title: 'is cut off in the middle',
    make: (file, startFile) => fs.writeFileSync(file, cutOff(startFile.example)),
    says: () => /\bnot a single well-formed JSON value\b|\bnot valid JSON\b|\bcut off\b/i,
    atDefaultPath: true,
  },
  {
    title: 'is valid JSON that lacks a field the loader requires',
    make: (file, startFile) => fs.writeFileSync(file, lacking(startFile)),
    says: (startFile) => new RegExp(`\\b${startFile.required.field}\\b`),
    atDefaultPath: true,
  },
  {
    title: 'cannot be read (mode 000)',
    make: (file, startFile) => {
      fs.writeFileSync(file, startFile.example);
      fs.chmodSync(file, 0o000);
      let readable = true;
      try { fs.accessSync(file, fs.constants.R_OK); } catch { readable = false; }
      if (readable) throw new Error(`this machine lets the test read ${file} at mode 000, so the case cannot be made`);
    },
    says: () => /\bpermission denied\b|\b(cannot|could not) be read\b|\bnot readable\b|\bunreadable\b/i,
    atDefaultPath: true,
    skipped: IS_ROOT,
  },
];

/** Every broker the file started, so that one still running at the end is ended by its own handle. */
const started: ChildProcess[] = [];

/** Starts the broker and waits for its end, which the test brings about after ENDS_WITHIN_MS. */
function startBroker(args: string[], home: string): Promise<Omit<Run, 'portRefusal'>> {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, HOME: home, OPENA2A_TELEMETRY: 'off', NO_COLOR: '1' };
    const child = spawn(process.execPath, [CLI_PATH, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    started.push(child);
    let output = '';
    let endedByItself = true;
    child.stdout.on('data', (chunk: Buffer) => { output += chunk.toString('utf-8'); });
    child.stderr.on('data', (chunk: Buffer) => { output += chunk.toString('utf-8'); });
    const timer = setTimeout(() => {
      endedByItself = false;
      child.kill('SIGKILL');
    }, ENDS_WITHIN_MS);
    child.once('error', (err) => { clearTimeout(timer); reject(err); });
    child.once('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ endedByItself, code, signal, output });
    });
  });
}

function closed(server: net.Server): Promise<void> {
  return new Promise((resolve) => { server.close(() => resolve()); });
}

/** A port of 127.0.0.1 nothing listened on a moment ago. Rejects with the system's error where a listen is refused. */
async function freePort(): Promise<number> {
  const server = net.createServer();
  const { port } = await startListening(server, 0, '127.0.0.1');
  await closed(server);
  return port;
}

/** Null when the test can listen on `port` now, which nothing else holds then; else the system's words. */
async function refusalOf(port: number): Promise<string | null> {
  const server = net.createServer();
  try {
    await startListening(server, port, '127.0.0.1');
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
  await closed(server);
  return null;
}

beforeAll(() => {
  if (!fs.existsSync(CLI_PATH)) {
    throw new Error(`dist/cli.js is missing at ${CLI_PATH}; run \`npm run build\` before this suite`);
  }
});

afterAll(() => {
  for (const child of started) {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  }
});

for (const startFile of START_FILES) {
  const ways = [
    { title: `named with ${startFile.flag}`, named: true },
    { title: `at its default path ~/.secretless-ai/${startFile.defaultName}`, named: false },
  ];

  for (const way of ways) {
    for (const fault of FAULTS.filter((f) => way.named || f.atDefaultPath)) {
      const title = `broker start with a ${startFile.name} ${way.title} that ${fault.title} (built CLI)`;

      describe.skipIf(fault.skipped === true)(title, () => {
        let home: string | undefined;
        let file: string;
        let port: number;
        let run: Run;

        beforeAll(async () => {
          port = await freePort();

          home = makeSocketFolder('br-bad-', HOME_SOCKET_BYTES);
          const configDir = path.join(home, '.secretless-ai');
          fs.mkdirSync(configDir, { mode: 0o700 });
          const ownDir = path.join(home, 'my-files');
          fs.mkdirSync(ownDir);
          file = way.named ? path.join(ownDir, startFile.defaultName) : path.join(configDir, startFile.defaultName);
          fault.make(file, startFile);

          const args = [...documentedStart(), '--port', String(port), ...(way.named ? [startFile.flag, file] : [])];
          const ended = await startBroker(args, home);
          run = { ...ended, portRefusal: await refusalOf(port) };
        });

        afterAll(() => {
          // A file at mode 000 is removed like any other: removing asks the folder, not the file.
          if (home !== undefined) fs.rmSync(home, { recursive: true, force: true });
        });

        it(`ends by itself within ${ENDS_WITHIN_MS / 1000} seconds, with a code that is not 0`, () => {
          expect(run.endedByItself, `still running after ${ENDS_WITHIN_MS} ms:\n${run.output}`).toBe(true);
          expect(run.signal, run.output).toBeNull();
          expect(run.code, run.output).toEqual(expect.any(Number));
          expect(run.code, run.output).not.toBe(0);
        });

        it('prints a line that names the file and says what is wrong with it', () => {
          const named = run.output.split('\n').filter((line) => line.includes(file));
          expect(named, `no line names ${file}:\n${run.output}`).not.toEqual([]);
          expect(named.join('\n')).toMatch(fault.says(startFile));
        });

        it('prints no line of a stack trace', () => {
          // The pattern finds the lines of a real trace, so none found means none printed.
          expect(new Error('sample').stack!.split('\n').filter((line) => STACK_LINE.test(line))).not.toEqual([]);

          expect(run.output.split('\n').filter((line) => STACK_LINE.test(line))).toEqual([]);
          expect(run.output).not.toContain('node:internal');
        });

        it('never says the broker started, runs or listens', () => {
          const lines = run.output.split('\n');
          expect(run.output).not.toContain('Broker is running');
          expect(lines.filter((line) => START_SCREEN_ROW.test(line))).toEqual([]);
          expect(lines.filter((line) => /\b(is|now) (running|listening)\b|\blistening on\b/i.test(line))).toEqual([]);
          // "The broker was not started" is the one thing a refusal may say of a start.
          expect(lines.filter((line) => /\bstarted\b/i.test(line) && !/\bnot started\b/i.test(line))).toEqual([]);
        });

        it('leaves the port free', () => {
          expect(run.portRefusal, `port ${port} could not be listened on after the run`).toBeNull();
        });
      });
    }
  }
}
