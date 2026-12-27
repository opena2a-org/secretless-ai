/**
 * Which program an MCP server's command starts, as far as the command says:
 * the files it names, hashed, and for a package runner the package and exact
 * version. A pin (pins.ts) holds this, and the wrapper works it out again
 * before each start.
 *
 * A command that leaves the program open (a floating version, a module name,
 * a shell line) is `unpinnable`, with the reason. An option this module does
 * not know makes a command unpinnable too: guessing whether it takes a value
 * could pin the wrong file.
 *
 * No reason or name here quotes an argument it does not recognise: a server's
 * arguments can hold a credential, and a git or registry URL can too.
 */

import * as fs from 'fs';
import * as path from 'path';
import { hashFile } from '../file-hash';
import { isVersion } from './wrapper-version';

export interface ProgramFile {
  /** The absolute path the command reaches it by. A link is not resolved; the hash is of the file it leads to. */
  path: string;
  sha256: string;
}

export interface ProgramPackage {
  name: string;
  /** One exact version, or for a container image its `sha256:` digest. */
  version: string;
}

export interface McpProgram {
  /** The executable the wrapper starts, where it was found. For the start record; a pin compares `files`. */
  executable?: ProgramFile;
  /** The files a pin compares, in the order the command names them. */
  files: ProgramFile[];
  /** The packages a pin compares. */
  packages: ProgramPackage[];
  /** Parts of the command that run code and that a pin does not compare. */
  notCompared: string[];
  /** Why the command cannot be pinned. */
  unpinnable?: string;
}

export interface ProgramContext {
  /** The environment the server gets: PATH is where a bare command is looked for. */
  env: NodeJS.ProcessEnv;
  /** The directory the server starts in, where the config fixes one. Without it a relative path cannot be pinned. */
  baseDir?: string;
}

/** How a runtime or runner reads the options before its first plain argument. */
interface Options {
  /** Options with no value. */
  flags: readonly string[];
  /** Options whose value is the next argument, or follows `=`. */
  values: readonly string[];
  /** Letters that may be joined behind one dash, each with no value. */
  letters?: string;
  /** Prefixes of options with no value, or with one behind `=`. */
  prefixes?: readonly string[];
}

const NODE: Options = {
  flags: [
    '--enable-source-maps', '--trace-warnings', '--trace-deprecation', '--throw-deprecation', '--pending-deprecation',
    '--inspect', '--inspect-brk', '--preserve-symlinks', '--preserve-symlinks-main', '--expose-gc', '--use-system-ca',
    '--use-openssl-ca', '--use-bundled-ca', '--watch', '--permission', '--insecure-http-parser',
    '--experimental-strip-types', '--experimental-transform-types', '--experimental-vm-modules', '--experimental-sqlite',
    '--experimental-require-module', '--experimental-permission',
  ],
  values: [
    '-r', '--require', '--import', '--loader', '--experimental-loader', '-e', '--eval', '-p', '--print', '-pe',
    '-C', '--conditions', '--env-file', '--env-file-if-exists', '--title', '--input-type', '--disable-warning',
    '--dns-result-order', '--unhandled-rejections', '--max-http-header-size', '--openssl-config', '--icu-data-dir',
    '--allow-fs-read', '--allow-fs-write',
  ],
  prefixes: ['--no-', '--max-old-space-size=', '--max-semi-space-size=', '--stack-size=', '--inspect=', '--inspect-brk='],
};
const PYTHON: Options = { flags: [], letters: 'bBdEiIOPqRsSuvx', values: ['-m', '-c', '-W', '-X', '--check-hash-based-pycs'] };
const SHELL: Options = { flags: ['--login', '--norc', '--noprofile', '--posix'], letters: 'efhilnuvx', values: ['-c', '-o', '--rcfile', '--init-file'] };
const NPX: Options = {
  flags: ['-y', '--yes', '--no', '-q', '--quiet', '-s', '--silent', '--offline', '--prefer-offline', '--prefer-online', '--ignore-scripts', '--ignore-existing', '--bun', '--verbose'],
  values: ['-p', '--package', '-c', '--call', '--registry', '--prefix', '--cache', '--userconfig', '--loglevel', '-w', '--workspace'],
};
const UV: Options = {
  flags: ['-q', '--quiet', '-v', '--verbose', '--offline', '--isolated', '--frozen', '--locked', '--active', '--native-tls', '--all-extras', '--all-groups', '--dev', '-n', '-U', '--upgrade', '-s', '--script'],
  values: [
    '--from', '--with', '-w', '--with-editable', '--with-requirements', '-p', '--python', '--directory', '--project',
    '--index', '--default-index', '--index-url', '-i', '--extra-index-url', '--env-file', '--extra', '--group',
    '--package', '--config-file', '--cache-dir', '--prerelease', '--resolution', '--index-strategy', '--exclude-newer', '-m', '--module',
  ],
  prefixes: ['--no-'],
};
const PIPX: Options = {
  flags: ['--no-cache', '-q', '--quiet', '-v', '--verbose', '--system-site-packages', '--pypackages'],
  values: ['--spec', '--python', '-i', '--index-url', '--pip-args', '--with'],
};
const DOCKER: Options = {
  flags: ['--rm', '--init', '--interactive', '--tty', '--detach', '--privileged', '--read-only', '--publish-all', '--quiet', '--sig-proxy', '--no-healthcheck'],
  letters: 'itdPq',
  prefixes: ['--rm=', '--interactive=', '--tty=', '--init=', '--read-only=', '--sig-proxy='],
  values: [
    '-e', '--env', '--env-file', '-v', '--volume', '--mount', '--name', '-p', '--publish', '--network', '--net', '-w',
    '--workdir', '-u', '--user', '--entrypoint', '--platform', '--pull', '-l', '--label', '-m', '--memory', '--cpus',
    '--add-host', '-h', '--hostname', '--cap-add', '--cap-drop', '--security-opt', '--tmpfs', '--dns', '--restart',
    '--runtime', '--gpus', '--pids-limit', '--ulimit', '--userns', '--shm-size', '--log-driver', '--log-opt', '--device', '--group-add', '--ipc', '--pid',
  ],
};
const BUN: Options = { flags: ['-b', '--bun', '--silent', '--smol', '--watch', '--hot', '-i'], values: ['-r', '--preload', '--cwd', '--env-file', '-c', '--config', '-e', '--eval'], prefixes: ['--no-'] };
const DENO: Options = {
  flags: ['-A', '-q', '--quiet', '--cached-only', '--watch', '--unstable'],
  values: ['-c', '--config', '--import-map', '--lock', '--cert', '--location', '--seed'],
  prefixes: ['--allow-', '--deny-', '--no-', '--unstable-', '--node-modules-dir', '--env-file='],
};
const JAVA: Options = { flags: ['-server', '-ea'], values: ['-jar', '-cp', '-classpath', '--class-path'], prefixes: ['-D', '-X', '--add-opens=', '--enable-native-access='] };
const SCRIPT_E: Options = { flags: ['-w'], values: ['-e', '-r', '-I'] };

interface Walked {
  /** Every value given for each option, in order. */
  values: Map<string, string[]>;
  /** The first plain argument and what follows it. */
  rest: string[];
}

/** Read the options before the first plain argument, or undefined at an option not in the list. */
function walk(args: readonly string[], options: Options): Walked | undefined {
  const values = new Map<string, string[]>();
  const add = (option: string, value: string) => values.set(option, [...(values.get(option) ?? []), value]);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') return { values, rest: args.slice(i + 1) };
    if (!arg.startsWith('-') || arg === '-') return { values, rest: args.slice(i) };
    if (options.values.includes(arg)) {
      if (args[i + 1] === undefined) return undefined;
      add(arg, args[++i]);
      continue;
    }
    if (options.flags.includes(arg) || options.prefixes?.some((prefix) => arg.startsWith(prefix))) continue;
    const eq = arg.indexOf('=');
    if (arg.startsWith('--') && eq !== -1 && options.values.includes(arg.slice(0, eq))) {
      add(arg.slice(0, eq), arg.slice(eq + 1));
      continue;
    }
    if (options.letters && /^-[A-Za-z]+$/.test(arg) && [...arg.slice(1)].every((letter) => options.letters!.includes(letter))) continue;
    return undefined;
  }
  return { values, rest: [] };
}

/**
 * How many commands may start the next one, `env` or `cmd /c` inside
 * another, before the program is left unread. A config file gives the
 * arguments, so their number bounds nothing: without this a long chain is
 * read to the end of the stack.
 */
export const MAX_NESTED_COMMANDS = 8;

const UNKNOWN_OPTION = (runner: string): string => `${runner} is given an option this version does not know, so the program it starts was not worked out`;

/** A tag or range a reason quotes. Any other text after the name is not printed. */
const SHOWN_TAG = /^(?:latest|next|beta|alpha|canary|(?:[\^~]|[<>]=?|~=|>=)?[0-9x*]+(?:\.[0-9x*]+){0,3})$/;

/** `name@version` for a package from the npm registry. */
function npmPackage(spec: string, runner: string): ProgramPackage | string {
  const at = spec.indexOf('@', 1);
  const name = at === -1 ? spec : spec.slice(0, at);
  if (!/^(?:@[A-Za-z0-9~._-]+\/)?[A-Za-z0-9~_-][A-Za-z0-9~._-]*$/.test(name)) return NOT_A_PACKAGE(runner);
  if (at === -1) return FLOATING(runner, name, '');
  const version = spec.slice(at + 1).replace(/^v(?=\d)/, '');
  if (isVersion(version)) return { name, version };
  return /[:/]/.test(version) ? NOT_A_PACKAGE(runner) : FLOATING(runner, name, version);
}

/** `name==version` or `name@version` for a package from a Python index. */
function pythonPackage(spec: string, runner: string): ProgramPackage | string {
  const match = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\[[A-Za-z0-9._,\s-]*\])?\s*(.*)$/.exec(spec);
  if (!match || /[:/]/.test(spec)) return NOT_A_PACKAGE(runner);
  const [, name, given] = match;
  const exact = /^(?:==|@)\s*(\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?)$/.exec(given);
  if (exact) return { name, version: exact[1] };
  return FLOATING(runner, name, given.replace(/^@/, ''));
}

const NOT_A_PACKAGE = (runner: string): string => `${runner} is given a URL, a git reference or a path, not a package name and exact version`;
const FLOATING = (runner: string, name: string, tag: string): string =>
  tag === ''
    ? `${runner} is given ${name} with no version, so each start can run another release`
    : `${runner} is given ${name} with ${SHOWN_TAG.test(tag) ? tag : 'a tag or range'}, not one exact version, so each start can run another release`;

/** `command` found as spawn finds it: at its path, or in the directories of PATH. */
function findExecutable(command: string, context: ProgramContext): string | undefined {
  if (/[\\/]/.test(command)) {
    if (path.isAbsolute(command)) return command;
    return context.baseDir === undefined ? undefined : path.resolve(context.baseDir, command);
  }
  const endings = process.platform === 'win32' ? ['', '.exe', '.com', '.cmd', '.bat'] : [''];
  for (const dir of (context.env.PATH ?? context.env.Path ?? '').split(path.delimiter)) {
    // An empty entry, or a relative one, is read from the start directory.
    const from = path.isAbsolute(dir) ? dir : context.baseDir === undefined ? undefined : path.resolve(context.baseDir, dir);
    if (from === undefined) continue;
    for (const ending of endings) {
      const found = path.join(from, command + ending);
      try {
        fs.accessSync(found, fs.constants.X_OK);
        if (fs.statSync(found).isFile()) return found;
      } catch {
        // Not here: the next directory.
      }
    }
  }
  return undefined;
}

/** The program `command` and `args` start. Reads and hashes files; starts nothing. */
export function resolveMcpProgram(command: string, args: readonly string[], context: ProgramContext): McpProgram {
  const program: McpProgram = { files: [], packages: [], notCompared: [] };
  const found = findExecutable(command, context);
  if (found !== undefined) {
    const hash = hashFile(found);
    if ('sha256' in hash) program.executable = { path: found, sha256: hash.sha256 };
  }
  const reason = readCommand(program, command, args, context, 0);
  if (reason !== undefined) program.unpinnable = reason;
  else if (program.files.length + program.packages.length === 0) {
    program.unpinnable = 'the command names no program file and no package';
  }
  return program;
}

/**
 * Add what the command names to `program`, or return why it cannot be pinned.
 * `nested` counts the commands that led to this one (see MAX_NESTED_COMMANDS).
 */
function readCommand(program: McpProgram, command: string, args: readonly string[], context: ProgramContext, nested: number): string | undefined {
  if (nested > MAX_NESTED_COMMANDS) return `its command starts another through more than ${MAX_NESTED_COMMANDS} env or cmd commands, one inside the other`;
  if ([command, ...args].some((part) => /\$\{[^}]*\}/.test(part))) return 'the command holds a ${...} variable the client fills in at each start';
  const byPath = /[\\/]/.test(command);
  const name = (byPath ? command.split(/[\\/]/).pop()! : command).toLowerCase().replace(/\.(?:exe|cmd|bat|com)$/, '');

  const reader = READERS.find(({ names }) => names.test(name));
  // A runtime or runner found through PATH is not compared: a client can have
  // another PATH than the shell protect-mcp ran in, and every update of the
  // runtime would stop every server. One the command names by path is.
  if (reader !== undefined && !byPath) program.notCompared.push(`${name}, found through PATH`);
  else {
    const reason = addFile(program, command, context, byPath ? 'the command' : undefined);
    if (reason !== undefined) return reason;
  }
  return reader?.read({ program, name, args, context, nested });
}

/**
 * Hash the file `named` and add it, or return why it could not be. `what`
 * names it in that reason; without it `named` is a bare command, looked for
 * on PATH.
 */
function addFile(program: McpProgram, named: string, context: ProgramContext, what: string | undefined): string | undefined {
  if (what !== undefined && !path.isAbsolute(named) && context.baseDir === undefined) {
    return `${what} is a relative path, which names another file in each directory the client starts it from`;
  }
  const file = what === undefined ? findExecutable(named, context) : path.resolve(context.baseDir ?? '/', named);
  if (file === undefined) return 'its command was not found on PATH';
  const hash = hashFile(file);
  if ('error' in hash) return `${what ?? 'the command'} could not be read (${hash.error})`;
  if (!program.files.some((known) => known.path === file)) program.files.push({ path: file, sha256: hash.sha256 });
  return undefined;
}

interface Read {
  program: McpProgram;
  name: string;
  args: readonly string[];
  context: ProgramContext;
  /** The commands that led to this one, each started by the one before. */
  nested: number;
}

/** Add each package, or return the first reason one is not a name and exact version. */
function addPackages(program: McpProgram, specs: readonly string[], runner: string, parse: typeof npmPackage): string | undefined {
  for (const spec of specs) {
    const read = parse(spec, runner);
    if (typeof read === 'string') return read;
    program.packages.push(read);
  }
  return undefined;
}

/** The script of a runtime: its first plain argument. */
function addScript(read: Read, rest: readonly string[], context = read.context): string | undefined {
  if (rest.length === 0 || rest[0] === '-') return `${read.name} is given no script file`;
  return addFile(read.program, rest[0], context, 'the script');
}

function readNode(read: Read): string | undefined {
  const walked = walk(read.args, NODE);
  if (walked === undefined) return UNKNOWN_OPTION(read.name);
  for (const option of ['-r', '--require', '--import', '--loader', '--experimental-loader']) {
    for (const value of walked.values.get(option) ?? []) {
      if (/^(?:\.{0,2}[\\/])/.test(value) || path.isAbsolute(value)) {
        const reason = addFile(read.program, value, read.context, `the file ${option} loads`);
        if (reason !== undefined) return reason;
      } else {
        read.program.notCompared.push(`the module ${option} loads`);
      }
    }
  }
  if (['-e', '--eval', '-p', '--print', '-pe'].some((option) => walked.values.has(option))) return inlineCode(read);
  return addScript(read, walked.rest);
}

/** Code given in the arguments: the binding holds the arguments, so only a runtime named by path is left to pin. */
function inlineCode(read: Read): string | undefined {
  return read.program.files.length > 0 ? undefined : 'its code is in its arguments, which the binding already holds, and it names no program file';
}

function readPython(read: Read, context = read.context): string | undefined {
  const at = read.args.findIndex((arg) => /^-[A-Za-z]*[mc]$/.test(arg));
  // What follows -m or -c belongs to the module or the code.
  const walked = walk(at === -1 ? read.args : read.args.slice(0, at + 2), PYTHON);
  if (walked === undefined) return UNKNOWN_OPTION(read.name);
  if (walked.rest.length === 0 && walked.values.has('-m')) return `${read.name} -m finds its module when it starts`;
  if (walked.rest.length === 0 && walked.values.has('-c')) return inlineCode(read);
  return addScript({ ...read, context }, walked.rest, context);
}

function readShell(read: Read): string | undefined {
  const walked = walk(read.args, SHELL);
  if (walked?.values.has('-c') || /^-[a-z]+c$/.test(read.args[0] ?? '')) return `${read.name} -c runs a shell line, which can start any program`;
  return walked === undefined ? UNKNOWN_OPTION(read.name) : addScript(read, walked.rest);
}

function readNpmRunner(read: Read, runner = read.name, args = read.args): string | undefined {
  const walked = walk(args, NPX);
  if (walked === undefined) return UNKNOWN_OPTION(runner);
  if (walked.values.has('-c') || walked.values.has('--call')) return `${runner} is given a shell line, which can start any program`;
  const named = [...(walked.values.get('-p') ?? []), ...(walked.values.get('--package') ?? [])];
  const specs = named.length > 0 ? named : walked.rest.slice(0, 1);
  if (specs.length === 0) return `${runner} is given no package`;
  return addPackages(read.program, specs, runner, npmPackage);
}

/** npm, pnpm, yarn: `exec`, `x` and `dlx` run a package; anything else a script of a package.json. */
function readNpm(read: Read): string | undefined {
  const [verb, ...rest] = read.args;
  const runs = read.name === 'npm' ? ['exec', 'x'] : ['dlx'];
  if (!runs.includes(verb)) return `${read.name} starts a script or command by name, which it finds when it starts`;
  return readNpmRunner(read, `${read.name} ${verb}`, rest);
}

function readUvx(read: Read, runner = read.name, args = read.args): string | undefined {
  const walked = walk(args, UV);
  if (walked === undefined) return UNKNOWN_OPTION(runner);
  if (walked.values.has('--with-editable') || walked.values.has('--with-requirements')) {
    return `${runner} adds packages from a directory or a requirements file`;
  }
  const from = walked.values.get('--from')?.slice(-1) ?? walked.rest.slice(0, 1);
  if (from.length === 0) return `${runner} is given no package`;
  return addPackages(read.program, [...from, ...(walked.values.get('--with') ?? []), ...(walked.values.get('-w') ?? [])], runner, pythonPackage);
}

function readUv(read: Read): string | undefined {
  // `uv --directory DIR run ...`: options before the subcommand, then its own.
  const outer = walk(read.args, UV);
  if (outer === undefined) return UNKNOWN_OPTION(read.name);
  const [verb, ...rest] = outer.rest;
  if (verb === 'tool' && rest[0] === 'run') return readUvx(read, 'uv tool run', rest.slice(1));
  if (verb !== 'run') return 'uv is started without `run`';
  const inner = walk(rest, UV);
  if (inner === undefined) return UNKNOWN_OPTION('uv run');
  if (inner.values.has('-m') || inner.values.has('--module')) return 'uv run -m finds its module when it starts';
  const directory = [...(outer.values.get('--directory') ?? []), ...(inner.values.get('--directory') ?? [])].pop();
  let { context } = read;
  if (directory !== undefined) {
    if (!path.isAbsolute(directory) && context.baseDir === undefined) return 'the --directory of uv is a relative path';
    context = { ...context, baseDir: path.resolve(context.baseDir ?? '/', directory) };
  }
  read.program.notCompared.push('the environment uv makes for the script');
  const [target, ...targetArgs] = inner.rest;
  if (target === undefined) return 'uv run is given no script file';
  if (/^python(?:3(?:\.\d+)?)?$/.test(target)) return readPython({ ...read, name: target, args: targetArgs }, context);
  if (!/\.pyw?$/.test(target)) return 'uv run starts a command by name, which it finds when it starts';
  return addFile(read.program, target, context, 'the script');
}

function readPipx(read: Read): string | undefined {
  if (read.args[0] !== 'run') return 'pipx is started without `run`';
  const walked = walk(read.args.slice(1), PIPX);
  if (walked === undefined) return UNKNOWN_OPTION('pipx run');
  const spec = walked.values.get('--spec')?.slice(-1) ?? walked.rest.slice(0, 1);
  if (spec.length === 0) return 'pipx run is given no package';
  return addPackages(read.program, [...spec, ...(walked.values.get('--with') ?? [])], 'pipx run', pythonPackage);
}

function readDocker(read: Read): string | undefined {
  const args = read.args[0] === 'container' ? read.args.slice(1) : read.args;
  if (args[0] !== 'run') return `${read.name} is started without \`run\` and an image`;
  const walked = walk(args.slice(1), DOCKER);
  if (walked === undefined) return UNKNOWN_OPTION(`${read.name} run`);
  const image = /^([A-Za-z0-9][A-Za-z0-9._:/-]*)@(sha256:[0-9a-f]{64})$/.exec(walked.rest[0] ?? '');
  if (!image) return `${read.name} run is given an image without its @sha256: digest, and a tag can move to another image`;
  read.program.packages.push({ name: image[1], version: image[2] });
  return undefined;
}

function readBun(read: Read): string | undefined {
  if (read.args[0] === 'x') return readNpmRunner(read, 'bun x', read.args.slice(1));
  const outer = walk(read.args, BUN);
  const walked = outer?.rest[0] === 'run' ? walk(outer.rest.slice(1), BUN) : outer;
  if (outer === undefined || walked === undefined) return UNKNOWN_OPTION('bun');
  const all = (option: string) => [...(outer.values.get(option) ?? []), ...(walked === outer ? [] : walked.values.get(option) ?? [])];
  if (all('--cwd').length > 0) return 'bun is given another start directory with --cwd';
  if (all('-r').length + all('--preload').length > 0) read.program.notCompared.push('the modules bun preloads');
  if (all('-e').length + all('--eval').length > 0) return inlineCode(read);
  if (walked.rest[0] !== undefined && !/[\\/]|\.[cm]?[jt]sx?$/.test(walked.rest[0])) return 'bun starts a script by name, which it finds when it starts';
  return addScript(read, walked.rest);
}

function readDeno(read: Read): string | undefined {
  if (read.args[0] !== 'run') return 'deno is started without `run`';
  const walked = walk(read.args.slice(1), DENO);
  if (walked === undefined) return UNKNOWN_OPTION('deno run');
  const target = walked.rest[0] ?? '';
  const registry = /^(?:npm|jsr):\/?(.*)$/.exec(target);
  if (registry) return addPackages(read.program, [registry[1]], 'deno run', npmPackage);
  if (/^[a-z][a-z0-9+.-]+:/i.test(target) && !path.isAbsolute(target)) return 'deno run is given a URL';
  return addScript(read, walked.rest);
}

function readJava(read: Read): string | undefined {
  const at = read.args.indexOf('-jar');
  const walked = walk(at === -1 ? read.args : read.args.slice(0, at + 2), JAVA);
  if (walked === undefined) return UNKNOWN_OPTION('java');
  const jar = walked.values.get('-jar');
  return jar ? addFile(read.program, jar[0], read.context, 'the jar') : 'java is given a class name, not a jar';
}

function readScripted(read: Read): string | undefined {
  const walked = walk(read.args, SCRIPT_E);
  if (walked === undefined) return UNKNOWN_OPTION(read.name);
  if (walked.values.has('-e') || (read.name === 'php' && walked.values.has('-r'))) return inlineCode(read);
  if (walked.values.has('-r')) read.program.notCompared.push('the modules -r loads');
  return addScript(read, walked.rest);
}

/** `env NAME=value command ...` and `cmd /c command ...`: the command they start. */
function readEnv(read: Read): string | undefined {
  const at = read.args.findIndex((arg) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(arg));
  if (at === -1 || read.args[at].startsWith('-')) return 'env is given an option, or no command';
  // `env PATH=... command` looks for the command there, not on this PATH.
  const given = read.args.slice(0, at).filter((arg) => arg.startsWith('PATH=')).pop();
  const context = given === undefined ? read.context : { ...read.context, env: { ...read.context.env, PATH: given.slice('PATH='.length) } };
  return readCommand(read.program, read.args[at], read.args.slice(at + 1), context, read.nested + 1);
}

function readCmd(read: Read): string | undefined {
  if (!/^\/c$/i.test(read.args[0] ?? '') || read.args[1] === undefined) return 'cmd is started without /c and a command';
  return readCommand(read.program, read.args[1], read.args.slice(2), read.context, read.nested + 1);
}

/** The runtimes and runners whose arguments name the program, by the name of the command. */
const READERS: ReadonlyArray<{ names: RegExp; read: (read: Read) => string | undefined }> = [
  { names: /^(?:node(?:js)?(?:-?\d+)?|tsx|ts-node)$/, read: readNode },
  { names: /^pythonw?(?:\d+(?:\.\d+)?)?$/, read: (read) => readPython(read) },
  { names: /^(?:ba|z|da|k)?sh$/, read: readShell },
  { names: /^(?:npx|pnpx|bunx)$/, read: (read) => readNpmRunner(read) },
  { names: /^(?:npm|pnpm|yarn)$/, read: readNpm },
  { names: /^uvx$/, read: (read) => readUvx(read) },
  { names: /^uv$/, read: readUv },
  { names: /^pipx$/, read: readPipx },
  { names: /^(?:docker|podman)$/, read: readDocker },
  { names: /^bun$/, read: readBun },
  { names: /^deno$/, read: readDeno },
  { names: /^java$/, read: readJava },
  { names: /^(?:ruby|perl|php)$/, read: readScripted },
  { names: /^env$/, read: readEnv },
  { names: /^cmd$/, read: readCmd },
];
