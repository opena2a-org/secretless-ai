/**
 * Which program an MCP server's command starts, as far as the command says:
 * the files it names, hashed, and for a package runner the package and exact
 * version. A pin (pins.ts) holds this, and the wrapper works it out again
 * before each start.
 *
 * A command is pinned only when this module has read every word of it and
 * each program the words name is a hashed file, or a package or image at one
 * exact version. What it cannot read is never taken as harmless: the command
 * is `unpinnable`, with the reason. So is a command that leaves the program
 * open (a floating version, a module name, a shell line), and one with an
 * option this module does not know: guessing whether it takes a value could
 * pin the wrong file.
 *
 * The one table of the commands it reads is READERS. A first word with no
 * reader there is pinned to its own file only when it has no argument: with
 * one it may be a runner, and nothing here can tell. The words after a
 * script, a package, a jar or an image are read by `readWords`: a word that
 * names a command of the table, or follows `--` or `NAME=value` words, is
 * read as the command it is.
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
  /** Set by this module for the command of a container: its files are inside the image, and are not looked for or hashed here. */
  inImage?: boolean;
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
  // What was read before the reason stays, for the start record: a pin is made of none of it.
  if (reason !== undefined) program.unpinnable = reason;
  else if (program.files.length + program.packages.length === 0) {
    program.unpinnable = 'the command names no program file and no package';
  }
  return program;
}


const TOO_DEEP = (words: boolean): string =>
  words
    ? `its command names more than ${MAX_NESTED_COMMANDS} commands, one inside the other`
    : `its command starts another through more than ${MAX_NESTED_COMMANDS} env or cmd commands, one inside the other`;

/** A command with no reader in READERS that is given arguments: it may be a runner, and this module cannot tell. */
const NO_READER = (words: boolean): string =>
  words
    ? 'its arguments start a command this version does not know, with arguments of its own, which can name another program to start'
    : 'its command is not one this version knows, and it is given arguments, which can name another program to start';

const NOT_FOUND = 'its command was not found on PATH';
const LINE = 'one of its arguments is a line that begins with the name of a runtime, a runner or another command, which can start any program';
const INLINE = 'its code is in its arguments, which can start any program, and it names no program file';

const namesReader = (name: string): boolean => READERS.some(({ names }) => names.test(name));

/**
 * Add what the command names to `program`, or return why it cannot be pinned.
 * `nested` counts the commands that led to this one (see MAX_NESTED_COMMANDS).
 * `words` says one of them was found among the words of another, and not
 * only through env or cmd.
 */
function readCommand(program: McpProgram, command: string, args: readonly string[], context: ProgramContext, nested: number, words = false): string | undefined {
  if (nested > MAX_NESTED_COMMANDS) return TOO_DEEP(words);
  if ([command, ...args].some((part) => /\$\{[^}]*\}/.test(part))) return 'the command holds a ${...} variable the client fills in at each start';
  // A command another one starts is a word of that one's arguments, and a line
  // among them is not read: after `--`, `NAME=value`, env or `cmd /c` too, and
  // in an image, where no file is looked for and any name would pass.
  if (nested > 0 && isLine(command, context)) return LINE;
  const byPath = /[\\/]/.test(command);
  const name = commandName(command);

  const reader = READERS.find(({ names }) => names.test(name));
  // Its own file would be a pin on a runner, not on what the runner starts.
  if (reader === undefined && args.length > 0) return NO_READER(words);
  // A runtime or runner found through PATH is not compared: a client can have
  // another PATH than the shell protect-mcp ran in, and every update of the
  // runtime would stop every server. One the command names by path is.
  if (reader !== undefined && !byPath) {
    if (!context.inImage) program.notCompared.push(`${name}, found through PATH`);
  } else {
    const reason = addFile(program, command, context, byPath ? 'the command' : undefined);
    if (reason !== undefined) return reason === NOT_FOUND && words ? 'a command its arguments start was not found on PATH' : reason;
  }
  return reader?.read({ program, name, args, context, nested, words });
}

/** A command's name as READERS knows it: the last part of its path, in lower case, without a Windows ending. */
function commandName(command: string): string {
  return command.split(/[\\/]/).pop()!.toLowerCase().replace(/\.(?:exe|cmd|bat|com)$/, '');
}

function isExecutableFile(file: string): boolean {
  try {
    fs.accessSync(file, fs.constants.X_OK);
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

/**
 * Hash the file `named` and add it, or return why it could not be. `what`
 * names it in that reason; without it `named` is a bare command, looked for
 * on PATH. A file of a container's command is inside the image: the image's
 * digest stands for it, and nothing is read here.
 */
function addFile(program: McpProgram, named: string, context: ProgramContext, what: string | undefined): string | undefined {
  if (context.inImage) return undefined;
  if (what !== undefined && !path.isAbsolute(named) && context.baseDir === undefined) {
    return `${what} is a relative path, which names another file in each directory the client starts it from`;
  }
  const file = what === undefined ? findExecutable(named, context) : path.resolve(context.baseDir ?? '/', named);
  if (file === undefined) return NOT_FOUND;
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
  /** One of them was found among the words of another (see readCommand). */
  words: boolean;
}

/** Read `args` as the reader of `name` does: a script or a package that is itself a runner of the table. */
function readAs(read: Read, name: string, args: readonly string[]): string | undefined {
  if (read.nested + 1 > MAX_NESTED_COMMANDS) return TOO_DEEP(true);
  const reader = READERS.find(({ names }) => names.test(name));
  return reader?.read({ ...read, name, args, nested: read.nested + 1, words: true }) ?? lineAmong(args, read.context);
}

const NAME_VALUE = /^[A-Za-z_][A-Za-z0-9_]*=/;

/**
 * Whether a word names a command of the table: a name in READERS, or a path
 * to an executable file. A path that cannot be looked at, inside an image or
 * relative with no start directory, is one by its name.
 */
function namesCommand(word: string, context: ProgramContext): boolean {
  if (word === '' || word.startsWith('-') || /^[a-z][a-z0-9+.-]*:\/\//i.test(word)) return false;
  const known = namesReader(commandName(word));
  if (!/[\\/]/.test(word) || context.inImage) return known;
  const file = path.isAbsolute(word) ? word : context.baseDir === undefined ? undefined : path.resolve(context.baseDir, word);
  return file === undefined ? known : isExecutableFile(file);
}

/** A word that holds a space and begins with the name of a command of the table: a line this module does not read. */
function isLine(word: string, context: ProgramContext): boolean {
  return /\s/.test(word) && namesCommand(word.trim().split(/\s+/)[0], context);
}

/**
 * The reason for a line among the words a command of the table was given.
 * Its reader took each as it reads its own arguments, a script or the value
 * of an option, and inside an image a file of any name passes: they are
 * words after the script, package, jar or image all the same.
 */
function lineAmong(words: readonly string[], context: ProgramContext): string | undefined {
  return words.some((word) => isLine(word, context)) ? LINE : undefined;
}

/**
 * The words after a script, a package, a jar or an image.
 *
 * The word after `--`, or after `NAME=value` words, is a command whatever it
 * is. Elsewhere a word that names a command of the table (namesCommand) is
 * one, unless it directly follows an option: then it is that option's value.
 * A word that holds a space and begins with such a name is a line this
 * module does not read, wherever it stands: also as the command after `--`
 * or `NAME=value`, and among the words of a command found. A command found
 * is read by readCommand, and its reason is the server's. What a word means
 * to the program beyond this, an option's value included, is not read.
 */
function readWords(read: Read, words: readonly string[]): string | undefined {
  const { context } = read;
  const start = (at: number): string | undefined =>
    at >= words.length
      ? undefined
      : readCommand(read.program, words[at], words.slice(at + 1), context, read.nested + 1, true) ?? lineAmong(words.slice(at + 1), context);
  for (let i = 0; i < words.length; i++) {
    const word = words[i];
    if (isLine(word, context)) return LINE;
    if (word === '--') return start(i + 1);
    if (NAME_VALUE.test(word)) {
      let next = i + 1;
      while (next < words.length && NAME_VALUE.test(words[next])) next++;
      return start(words[next] === '--' ? next + 1 : next);
    }
    if (word.startsWith('-')) continue;
    // `--name=value` holds its value: the word after it is no option's.
    const before = i > 0 ? words[i - 1] : '';
    if (before.startsWith('-') && before !== '-' && !before.includes('=')) continue;
    if (namesCommand(word, context)) return start(i);
  }
  return undefined;
}

/**
 * After `-p`, `--package`, `--from` or `--spec` the first plain word is the
 * command that runs. A name in READERS or a path is read as a command; any
 * other name is a program of the packages named, and is pinned by them.
 * `NAME=value` and `--` are not plain words and name no program of a
 * package: the word after them is a command whatever it is, as readWords
 * reads it.
 */
function readProgramOf(read: Read, rest: readonly string[], runner: string): string | undefined {
  const [command, ...after] = rest;
  if (command === undefined) return `${runner} is given packages and no command`;
  if (command === '--' || NAME_VALUE.test(command)) return readWords(read, rest);
  if (isLine(command, read.context)) return LINE;
  if (namesReader(commandName(command)) || /[\\/]/.test(command)) {
    return readCommand(read.program, command, after, read.context, read.nested + 1, true) ?? lineAmong(after, read.context);
  }
  return readWords(read, after);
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

/**
 * The package a runner is given by position, the packages added to it, and
 * the words after it. A package whose name is in READERS, as `pnpm` or
 * `tsx`, is that runner or runtime: its reader reads the words.
 */
function readPackage(read: Read, spec: string, after: readonly string[], runner: string, parse: typeof npmPackage, added: readonly string[] = []): string | undefined {
  const pkg = parse(spec, runner);
  if (typeof pkg === 'string') return pkg;
  read.program.packages.push(pkg);
  const reason = addPackages(read.program, added, runner, parse);
  if (reason !== undefined) return reason;
  const name = pkg.name.toLowerCase();
  return namesReader(name) ? readAs(read, name, after) : readWords(read, after);
}

/** Runners that are themselves a script a runtime is given: `node /usr/lib/node_modules/npm/bin/npx-cli.js`. */
const SCRIPT_RUNNERS: readonly string[] = ['npx', 'npm', 'pnpm', 'yarn', 'pipx'];

/** The runner a script file is, by its name less its extension and a `-cli` ending. */
function scriptRunner(file: string): string | undefined {
  const name = file.split(/[\\/]/).pop()!.toLowerCase().replace(/\.[a-z0-9]+$/, '').replace(/-cli$/, '');
  return SCRIPT_RUNNERS.includes(name) ? name : undefined;
}

/** The script of a runtime, its first plain argument, and the words after it. */
function addScript(read: Read, rest: readonly string[], context = read.context): string | undefined {
  if (rest.length === 0 || rest[0] === '-') return `${read.name} is given no script file`;
  const reason = addFile(read.program, rest[0], context, 'the script');
  if (reason !== undefined) return reason;
  const runner = scriptRunner(rest[0]);
  const after = { ...read, context };
  return runner !== undefined ? readAs(after, runner, rest.slice(1)) : readWords(after, rest.slice(1));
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
  // Code in the arguments is never pinned, as a shell line is not: a runtime named by path does not pin it.
  if (['-e', '--eval', '-p', '--print', '-pe'].some((option) => walked.values.has(option))) return INLINE;
  return addScript(read, walked.rest);
}

function readPython(read: Read, context = read.context): string | undefined {
  const at = read.args.findIndex((arg) => /^-[A-Za-z]*[mc]$/.test(arg));
  // What follows -m or -c belongs to the module or the code.
  const options = walk(at === -1 ? read.args : read.args.slice(0, at + 2), PYTHON);
  if (options === undefined) return UNKNOWN_OPTION(read.name);
  if (options.rest.length === 0 && options.values.has('-m')) return `${read.name} -m finds its module when it starts`;
  if (options.rest.length === 0 && options.values.has('-c')) return INLINE;
  // The script came before any -m or -c: the same options, and every word after it.
  const walked = options.rest.length === 0 ? options : walk(read.args, PYTHON) ?? options;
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
  if (named.length > 0) return addPackages(read.program, named, runner, npmPackage) ?? readProgramOf(read, walked.rest, runner);
  const [spec, ...after] = walked.rest;
  if (spec === undefined) return `${runner} is given no package`;
  return readPackage(read, spec, after, runner, npmPackage);
}

/** npm, pnpm, yarn: `exec`, `x` and `dlx` run a package; anything else a script of a package.json. */
function readNpm(read: Read): string | undefined {
  const [verb, ...rest] = read.args;
  const runs = read.name === 'npm' ? ['exec', 'x'] : ['dlx'];
  if (!runs.includes(verb)) return `${read.name} starts a script or command by name, which it finds when it starts`;
  return readNpmRunner(read, `${read.name} ${verb}`, rest);
}

/** The packages `--with` adds, or why they are not read. */
function uvAdded(walked: Walked, runner: string): string[] | string {
  if (walked.values.has('--with-editable') || walked.values.has('--with-requirements')) {
    return `${runner} adds packages from a directory or a requirements file`;
  }
  return [...(walked.values.get('--with') ?? []), ...(walked.values.get('-w') ?? [])];
}

function readUvx(read: Read, runner = read.name, args = read.args): string | undefined {
  const walked = walk(args, UV);
  if (walked === undefined) return UNKNOWN_OPTION(runner);
  const added = uvAdded(walked, runner);
  if (typeof added === 'string') return added;
  const from = walked.values.get('--from')?.slice(-1);
  if (from !== undefined) return addPackages(read.program, [...from, ...added], runner, pythonPackage) ?? readProgramOf(read, walked.rest, runner);
  const [spec, ...after] = walked.rest;
  if (spec === undefined) return `${runner} is given no package`;
  return readPackage(read, spec, after, runner, pythonPackage, added);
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
  if (directory !== undefined && !context.inImage) {
    if (!path.isAbsolute(directory) && context.baseDir === undefined) return 'the --directory of uv is a relative path';
    context = { ...context, baseDir: path.resolve(context.baseDir ?? '/', directory) };
  }
  // The packages `--with` adds run in the script's process: as for uvx, each at one exact version.
  for (const walked of [outer, inner]) {
    const added = uvAdded(walked, 'uv run');
    const reason = typeof added === 'string' ? added : addPackages(read.program, added, 'uv run', pythonPackage);
    if (reason !== undefined) return reason;
  }
  read.program.notCompared.push('the environment uv makes for the script');
  const [target, ...targetArgs] = inner.rest;
  if (target === undefined) return 'uv run is given no script file';
  if (/^python(?:3(?:\.\d+)?)?$/.test(target)) return readPython({ ...read, name: target, args: targetArgs }, context);
  if (!/\.pyw?$/.test(target)) return 'uv run starts a command by name, which it finds when it starts';
  return addScript({ ...read, name: 'uv run' }, inner.rest, context);
}

function readPipx(read: Read): string | undefined {
  if (read.args[0] !== 'run') return 'pipx is started without `run`';
  const walked = walk(read.args.slice(1), PIPX);
  if (walked === undefined) return UNKNOWN_OPTION('pipx run');
  const added = walked.values.get('--with') ?? [];
  const named = walked.values.get('--spec')?.slice(-1);
  if (named !== undefined) return addPackages(read.program, [...named, ...added], 'pipx run', pythonPackage) ?? readProgramOf(read, walked.rest, 'pipx run');
  const [spec, ...after] = walked.rest;
  if (spec === undefined) return 'pipx run is given no package';
  return readPackage(read, spec, after, 'pipx run', pythonPackage, added);
}

/** A `-v` or `--mount` value that names a file or directory of this machine, not a volume by name. */
const HOST_PATH = { volume: /^(?:[\\/.~]|[A-Za-z]:[\\/])/, mount: /(?:^|,)type=bind(?:,|$)|(?:^|,)(?:source|src)=(?:[\\/.~]|[A-Za-z]:[\\/])/ };

function readDocker(read: Read): string | undefined {
  const args = read.args[0] === 'container' ? read.args.slice(1) : read.args;
  if (args[0] !== 'run') return `${read.name} is started without \`run\` and an image`;
  const walked = walk(args.slice(1), DOCKER);
  if (walked === undefined) return UNKNOWN_OPTION(`${read.name} run`);
  const image = /^([A-Za-z0-9][A-Za-z0-9._:/-]*)@(sha256:[0-9a-f]{64})$/.exec(walked.rest[0] ?? '');
  if (!image) return `${read.name} run is given an image without its @sha256: digest, and a tag can move to another image`;
  read.program.packages.push({ name: image[1], version: image[2] });
  const all = (...options: string[]) => options.flatMap((option) => walked.values.get(option) ?? []);
  if (all('-v', '--volume').some((value) => HOST_PATH.volume.test(value)) || all('--mount').some((value) => HOST_PATH.mount.test(value))) {
    read.program.notCompared.push(`the files of this machine that ${read.name} mounts into the container`);
  }
  // The container's command: the entrypoint given, and the words after the
  // image. A runner among them fetches what it runs, whatever the image is.
  const entrypoint = all('--entrypoint').slice(-1).filter((value) => value !== '');
  return readWords({ ...read, context: { ...read.context, inImage: true } }, [...entrypoint, ...walked.rest.slice(1)]);
}

function readBun(read: Read): string | undefined {
  if (read.args[0] === 'x') return readNpmRunner(read, 'bun x', read.args.slice(1));
  const outer = walk(read.args, BUN);
  const walked = outer?.rest[0] === 'run' ? walk(outer.rest.slice(1), BUN) : outer;
  if (outer === undefined || walked === undefined) return UNKNOWN_OPTION('bun');
  const all = (option: string) => [...(outer.values.get(option) ?? []), ...(walked === outer ? [] : walked.values.get(option) ?? [])];
  if (all('--cwd').length > 0) return 'bun is given another start directory with --cwd';
  if (all('-r').length + all('--preload').length > 0) read.program.notCompared.push('the modules bun preloads');
  if (all('-e').length + all('--eval').length > 0) return INLINE;
  if (walked.rest[0] !== undefined && !/[\\/]|\.[cm]?[jt]sx?$/.test(walked.rest[0])) return 'bun starts a script by name, which it finds when it starts';
  return addScript(read, walked.rest);
}

function readDeno(read: Read): string | undefined {
  if (read.args[0] !== 'run') return 'deno is started without `run`';
  const walked = walk(read.args.slice(1), DENO);
  if (walked === undefined) return UNKNOWN_OPTION('deno run');
  const target = walked.rest[0] ?? '';
  const registry = /^(?:npm|jsr):\/?(.*)$/.exec(target);
  if (registry) return readPackage(read, registry[1], walked.rest.slice(1), 'deno run', npmPackage);
  if (/^[a-z][a-z0-9+.-]+:/i.test(target) && !path.isAbsolute(target)) return 'deno run is given a URL';
  return addScript(read, walked.rest);
}

function readJava(read: Read): string | undefined {
  const at = read.args.indexOf('-jar');
  const walked = walk(at === -1 ? read.args : read.args.slice(0, at + 2), JAVA);
  if (walked === undefined) return UNKNOWN_OPTION('java');
  const jar = walked.values.get('-jar');
  if (!jar) return 'java is given a class name, not a jar';
  return addFile(read.program, jar[0], read.context, 'the jar') ?? readWords(read, read.args.slice(at + 2));
}

function readScripted(read: Read): string | undefined {
  const walked = walk(read.args, SCRIPT_E);
  if (walked === undefined) return UNKNOWN_OPTION(read.name);
  if (walked.values.has('-e') || (read.name === 'php' && walked.values.has('-r'))) return INLINE;
  if (walked.values.has('-r')) read.program.notCompared.push('the modules -r loads');
  return addScript(read, walked.rest);
}

/** `env NAME=value command ...` and `cmd /c command ...`: the command they start. */
function readEnv(read: Read): string | undefined {
  const at = read.args.findIndex((arg) => !NAME_VALUE.test(arg));
  if (at === -1 || read.args[at].startsWith('-')) return 'env is given an option, or no command';
  // `env PATH=... command` looks for the command there, not on this PATH.
  const given = read.args.slice(0, at).filter((arg) => arg.startsWith('PATH=')).pop();
  const context = given === undefined ? read.context : { ...read.context, env: { ...read.context.env, PATH: given.slice('PATH='.length) } };
  return readCommand(read.program, read.args[at], read.args.slice(at + 1), context, read.nested + 1, read.words);
}

function readCmd(read: Read): string | undefined {
  if (!/^\/c$/i.test(read.args[0] ?? '') || read.args[1] === undefined) return 'cmd is started without /c and a command';
  return readCommand(read.program, read.args[1], read.args.slice(2), read.context, read.nested + 1, read.words);
}

/**
 * The runtimes and runners whose arguments name the program, by the name of
 * the command: the one table of what this module reads. A command, a script,
 * a package or a word of the arguments with one of these names is read by
 * its row.
 */
export const READERS: ReadonlyArray<{ names: RegExp; read: (read: Read) => string | undefined }> = [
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
