import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as ts from 'typescript';

/**
 * The Platform support section of docs/install.md says what the tool does on
 * macOS, Linux and Windows, and names the file each line was read from.
 * Nothing held those lines to the code: a platform branch added or removed
 * left the section saying what the tool no longer does.
 *
 * This test reads files and starts no program. It fails when:
 *   1. the heading is gone, or the section's table has no column for one of
 *      macOS, Linux and Windows, or a row leaves a column out;
 *   2. a file the section names in a code span does not exist, or no longer
 *      holds the code POINTED gives for it, which is the platform check (or,
 *      for a file with none, the fact) its line was read from;
 *   3. a file of the build under src reads `process.platform` or the
 *      `platform` of the `os` module and READERS has no entry for it. An
 *      entry is either the sentences of the section that say what the file
 *      does on each system, each of which must still be in the section word
 *      for word, or the reason the section need not mention the file.
 *
 * So platform-specific code cannot land without a line in the section or a
 * reason here, and a sentence cannot leave the section while the code it
 * describes stays.
 *
 * The files of the build are the ones tsconfig.json compiles: `.ts` under src
 * that is not `*.test.ts` or `*.test-support.ts`, and the scripts beside them.
 * A read is found in the syntax tree, so a comment or a string that spells
 * `process.platform` is not one. POINTED is compared with the file's text as
 * it is, comments included.
 *
 * Not looked at: a function that is handed the platform as an argument and
 * reads it nowhere itself (`clipboardTools` is covered through the file that
 * holds it), a branch on something else that differs by system (`path.sep`,
 * `os.type()`), the shell scripts src/init.ts writes, which are text here,
 * and whether a sentence is true: that is read once, by the person who puts
 * it in READERS.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/install.md';
const HEADING = '## Platform support';
const SYSTEMS = ['macOS', 'Linux', 'Windows'];

/**
 * Every file the section names in a code span, and the code the file must
 * hold for the lines that name it to stay true. `NO_PLATFORM_READ` stands for
 * the opposite claim, that the file does not look at the platform at all.
 */
const NO_PLATFORM_READ = Symbol('reads no platform');
const POINTED: Record<string, Array<string | typeof NO_PLATFORM_READ>> = {
  'package.json': ['"node": ">=20.19.0"'],
  'vitest.config.ts': ["SECRETLESS_OS_KEYCHAIN: 'off'"],
  '.github/workflows/ci.yml': ['runs-on: ubuntu-latest', 'node-version: [20, 22]'],
  'docs/exit-codes.md': ['on macOS'],

  'src/backends/factory.ts': [
    "if (platform === 'darwin') {\n    return new MacOSKeychainBackend(",
    "if (platform === 'linux') {\n    return new LinuxKeychainBackend(",
    'macOS Keychain assumed available (not probed)',
    "if (binaryOnPath('secret-tool')) {",
    'OS keychain not supported on ${platform}. Falling back to local encrypted backend.',
  ],
  'src/backends/keychain-macos.ts': ["SECURITY_PROGRAM = '/usr/bin/security'", 'macOS 26.6.2'],
  'src/backends/keychain-linux.ts': ['function secretToolStoreError(', 'backend set local', '0.20.5 and 0.21.7 against gnome-keyring'],
  'src/backends/local.ts': ['`${home}-secretless-${process.env.USER ??'],
  'src/commands/backend.ts': ["if (type === 'keychain') {\n      const kc = isKeychainAvailable();"],
  'src/env.ts': [
    'export function planShellHook(',
    "platform === 'darwin' || shell.endsWith('/zsh') ? '.zshenv' : '.bashrc'",
  ],
  'src/clipboard.ts': [
    "if (platform === 'darwin') {\n    return [{ name: 'pbpaste'",
    "if (platform === 'win32') {\n    return [{\n      name: 'powershell.exe'",
    "if (tool.name === 'pbpaste') return 'pbcopy';",
    "if (tool.name === 'wl-paste') return 'wl-copy';",
    'return env.WAYLAND_DISPLAY ? [wayland, ...x11] : [...x11, wayland];',
    'Get-Clipboard needs Windows PowerShell 5.1 or later',
    'install wl-clipboard (Wayland) or xclip (X11)',
  ],
  'src/init.ts': [
    NO_PLATFORM_READ,
    '#!/bin/bash',
    `command: '"$CLAUDE_PROJECT_DIR"/.claude/hooks/secretless-guard.sh'`,
  ],
  'src/doctor.ts': [
    "if (platform === 'win32') {\n    return POWERSHELL_PROFILES;",
    "return platform === 'darwin' ? ZSH_PROFILES : BASH_PROFILES;",
    "if (platform === 'win32') {\n    return fixWindowsProfiles(",
    "if (shellName === 'zsh' || shell.endsWith('/zsh') || platform === 'darwin') {",
    "if ((options.platform ?? os.platform()) !== 'darwin') return null;",
  ],
  'src/watch.ts': [
    'export async function installWatcher(',
    "platform === 'darwin' ? installLaunchAgent({ dirs: options.dirs }) : false",
    'export function notificationCommand(',
    "if (platform === 'darwin') {\n    return {\n      command: 'osascript'",
    "if (platform === 'linux') {\n    return { command: 'notify-send'",
  ],
  'src/commands/transcript.ts': [
    'function installWatcherLines(',
    "} else if (!result.alreadyRunning && process.platform !== 'darwin') {\n    lines.push(`It ends with this login session;",
  ],
  'src/session/install.ts': [
    "if (platform !== 'darwin') {\n    return {\n      installed: false,",
    'Automatic daemon install is only supported on macOS.',
  ],
  'src/session/touchid.ts': [
    "return os.platform() === 'darwin';",
    'export async function warmSession(',
    "if (!isMacOS()) {\n    // On non-macOS, just write session state (no biometric gate)",
    "execSync('bioutil -r -s'",
    'swiftc -O',
  ],
  'src/broker/daemon.ts': [
    'export function socketPathMaxBytes(',
    "case 'linux':\n      return 108;",
    "case 'darwin':\n      return atLeastVersion(uvVersion, [1, 53, 0]) ? 253 : 104;",
    'default:\n      return undefined;',
  ],
  'src/broker/grant-config.ts': ["if (process.platform !== 'win32') {\n    const mode = fs.statSync(keyFile).mode & 0o777;"],
  'src/broker/proxy.ts': ["return process.platform !== 'win32' && (mode & 0o077) !== 0;"],
  'src/run.ts': [
    'export function withoutUnrequested(',
    "(platform === 'win32' ? name.toUpperCase() : name)",
  ],
  'src/phantom/resolver.ts': [
    "if (ref.backend === 'keychain' && !hasKeychainImplementation()) {",
    'OS keychain is not supported on ${process.platform}',
  ],
  'src/printed-command.ts': [
    'export function printedCommand(',
    "const posixShell = (options.platform ?? process.platform) !== 'win32';",
  ],

  // Tests the section cites for what is, and is not, run.
  'src/doctor.test.ts': ["platform: 'win32'", 'dryRun: true'],
  'src/clipboard.test.ts': ['pbpaste'],
  'src/commands/secret-set-input.test.ts': ['pbpaste'],
  'src/init.test.ts': ["'bash'"],
  'src/guard-verdict-snapshot.test.ts': ['bash'],
  'src/docs-install-commands.test.ts': ["skipIf(process.platform === 'win32')"],
};

/** What READERS holds for a file: the sentences of the section about it, or why it has none. */
type Account = { says: string[] } | { unmentioned: string };

/**
 * Every file of the build that reads the platform. `says` holds sentences and
 * table rows of the section, word for word, and one of them names the file.
 */
const READERS: Record<string, Account> = {
  'src/backends/factory.ts': {
    says: [
      '| OS keychain (`src/backends/factory.ts`) | macOS Keychain, through `/usr/bin/security` | Secret Service, through `secret-tool`, when `secret-tool` is on `PATH` | not supported |',
      '| Where secrets go with no OS keychain (`src/backends/factory.ts`) | Does not arise: the Keychain is taken to be there without a probe | With no `secret-tool` on `PATH`, the AES-256-GCM encrypted file | The encrypted file, not tested |',
    ],
  },
  'src/env.ts': {
    says: [
      '| Shell profile the hook is offered in (`planShellHook` in `src/env.ts`) | `~/.zshenv`, whatever `SHELL` names | `~/.zshenv` when `SHELL` ends in `/zsh`, `~/.bashrc` otherwise | PowerShell and cmd: not supported. A bash that reads `.bashrc` in the home folder: not tested |',
      '`planShellHook` has no Windows branch: there it names `.bashrc` in the home folder unless `SHELL` ends in `/zsh`.',
    ],
  },
  'src/clipboard.ts': {
    says: [
      '| What `--from-clipboard` needs (`src/clipboard.ts`) | `pbpaste` and `pbcopy`, which ship with macOS | One of `xclip`, `xsel`, or `wl-paste` with `wl-copy` | `powershell.exe` on `PATH` with `Get-Clipboard`, not tested |',
      'On Linux the first of `xclip`, `xsel` and `wl-paste` that exists is used, with `wl-paste` tried first when `WAYLAND_DISPLAY` is set.',
    ],
  },
  'src/doctor.ts': {
    says: [
      '`doctor` reads `~/.zshenv`, `~/.zshrc` and `~/.zprofile` when `SHELL` names zsh, and on macOS when it names neither zsh nor bash; otherwise `~/.bashrc`, `~/.bash_profile` and `~/.profile`.',
      'On Windows it reads the two PowerShell profiles and no other, whatever `SHELL` names (`resolveProfileSpecs` in `src/doctor.ts`).',
      '`doctor` reads them for variable names Secretless knows, and `init` and `doctor --fix` pass the value of one that is not in the environment to `setx` (`fixProfiles` in `src/doctor.ts`;',
      'When no key is in the environment, `verify` makes a shorter check of its own: `~/.zshenv` and `~/.zshrc` on macOS and when `SHELL` names zsh, `~/.bashrc` and `~/.bash_profile` otherwise, Windows included (`quickDiagnosis` in `src/doctor.ts`).',
      'On macOS alone, in a remote sign-in with the Keychain as the store in use, `doctor` and `verify` ask the login keychain whether it answers, and report it when it refuses (`remoteKeychainRefusal` in `src/doctor.ts`;',
    ],
  },
  'src/watch.ts': {
    says: [
      '| Transcript watcher (`installWatcher` in `src/watch.ts`) | Started in the background, and again at each login by a LaunchAgent | Started in the background, until the login session ends | The same path as Linux, not tested |',
      '| Desktop notification from the watcher (`notificationCommand` in `src/watch.ts`) | Through `osascript` | Through `notify-send` | not supported |',
      'On macOS they also write `~/Library/LaunchAgents/ai.secretless.watch.plist`, so it starts again at each login.',
    ],
  },
  'src/commands/transcript.ts': {
    says: [
      'On Linux and Windows nothing starts it at login: the last line printed says it ends with the login session and names `watch install`, the command that starts it again (`installWatcherLines` in `src/commands/transcript.ts`).',
    ],
  },
  'src/session/install.ts': {
    says: [
      '| Broker started at login by `install` (`src/session/install.ts`) | A LaunchAgent | not supported | not supported |',
      'On Linux and Windows `install` writes nothing, says the install is supported on macOS only, names `secretless-ai broker start` and exits 1 (`installDaemon` in `src/session/install.ts`).',
    ],
  },
  'src/session/touchid.ts': {
    says: [
      '| Touch ID before `warm` starts a session (`src/session/touchid.ts`) | Asked for when the machine has it | not supported | not supported |',
      'On Linux and Windows, as on a Mac where `bioutil` reports no such hardware, is not found, fails or does not answer in 5 seconds, it starts the session without asking (`warmSession` and `isTouchIDAvailable` in `src/session/touchid.ts`).',
      'On a Mac with the hardware and no helper built yet, where the Xcode command line tools are not installed or where `swiftc` does not build the helper, `warm` starts no session, prints what `xcode-select` or the compiler said and exits 1.',
    ],
  },
  'src/broker/daemon.ts': {
    says: [
      '`broker start` refuses a socket path longer than 108 bytes on Linux, and on macOS longer than 253 bytes under libuv 1.53.0 or later and 104 bytes under an earlier one.',
      'On Windows no length is checked (`socketPathMaxBytes` in `src/broker/daemon.ts`).',
    ],
  },
  'src/broker/grant-config.ts': {
    says: [
      'On macOS and Linux the broker refuses an assertion signing key or an agent credential file whose permission bits let another user read or write it.',
      "On Windows the bits are not looked at, because a file there takes its directory's access list (`src/broker/grant-config.ts`, `src/broker/proxy.ts`).",
    ],
  },
  'src/broker/proxy.ts': {
    says: [
      'On macOS and Linux the broker refuses an assertion signing key or an agent credential file whose permission bits let another user read or write it.',
      "On Windows the bits are not looked at, because a file there takes its directory's access list (`src/broker/grant-config.ts`, `src/broker/proxy.ts`).",
    ],
  },
  'src/run.ts': {
    says: [
      'The names are compared exactly on macOS and Linux, and without case on Windows, which reads variable names that way (`withoutUnrequested` in `src/run.ts`).',
    ],
  },
  'src/phantom/resolver.ts': {
    says: [
      'A `secret://` reference that names the `keychain` backend is refused on Windows: the error says `OS keychain is not supported on win32`, and the encrypted file is not read in its place (`src/phantom/resolver.ts`).',
    ],
  },
  'src/printed-command.ts': {
    says: [
      "A command that the MCP wrapper, `protect-mcp` or `mcp-status` tells you to run is printed on macOS and Linux as the quoted paths of this build's `node` and CLI script, when that script is this package's own.",
      "Those quotes are a POSIX shell's, so on Windows the line is `npx secretless-ai@<version>` and the command (`printedCommand` in `src/printed-command.ts`).",
    ],
  },
  'src/commands/core.ts': {
    unmentioned:
      'It reads a path as Windows spells one (`\\` as a separator, `..` collapsed before the lookup) to word what ' +
      '`init` says of a path that is not a directory. The same thing is refused with the same exit on every system.',
  },
  'src/mcp/program.ts': {
    unmentioned:
      'It chooses the file endings tried when the command of a protected MCP server is looked for on `PATH`: `.exe`, ' +
      '`.com`, `.cmd` and `.bat` on Windows, none elsewhere. What a pin compares is the same on every system.',
  },
};

// ── Reading the page ─────────────────────────────────────────────────────────

interface Section {
  /** 1-based line of the page the heading is on. */
  line: number;
  lines: string[];
  text: string;
}

/** The section under `HEADING`, up to the next heading of its level; null without the heading. */
function platformSection(page: string): Section | null {
  const lines = page.split('\n');
  const start = lines.indexOf(HEADING);
  if (start === -1) return null;
  let end = lines.findIndex((line, i) => i > start && /^##? /.test(line));
  if (end === -1) end = lines.length;
  const body = lines.slice(start, end);
  return { line: start + 1, lines: body, text: body.join('\n') };
}

/** A code span that is a path of this repository: under one of its folders, or a file at its root. */
function isRepositoryPath(span: string): boolean {
  return /^(?:src|docs|scripts|\.github)\/[\w@./-]+$/.test(span) || /^[\w.-]+\.(?:json|ts|js|mjs|cjs|md|yml|yaml)$/.test(span);
}

/** Each file the section names, with the 1-based page line of the first mention. */
function pointedFiles(section: Section): Map<string, number> {
  const found = new Map<string, number>();
  section.lines.forEach((line, i) => {
    for (const match of line.matchAll(/`([^`]+)`/g)) {
      if (isRepositoryPath(match[1]) && !found.has(match[1])) found.set(match[1], section.line + i);
    }
  });
  return found;
}

// ── Reading the source ───────────────────────────────────────────────────────

interface PlatformRead {
  /** 1-based. */
  line: number;
  text: string;
}

const OS_MODULES = new Set(['os', 'node:os']);

/** Every read of the running platform in `text`: `process.platform`, or `platform` of the `os` module. */
function platformReads(fileName: string, text: string): PlatformRead[] {
  const source = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true);
  const requiresOs = (node: ts.Node): boolean =>
    ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'require'
    && node.arguments.length === 1 && ts.isStringLiteralLike(node.arguments[0]) && OS_MODULES.has(node.arguments[0].text);

  // The names the os module goes by in this file.
  const osNames = new Set<string>();
  const reads: ts.Node[] = [];
  const collect = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier) && OS_MODULES.has(node.moduleSpecifier.text)) {
      const clause = node.importClause;
      if (clause?.name) osNames.add(clause.name.text);
      const bindings = clause?.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings)) osNames.add(bindings.name.text);
      if (bindings && ts.isNamedImports(bindings)) {
        // `import { platform } from 'os'`, under whatever name.
        for (const el of bindings.elements) if ((el.propertyName ?? el.name).text === 'platform') reads.push(el);
      }
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)
      && ts.isStringLiteralLike(node.moduleReference.expression) && OS_MODULES.has(node.moduleReference.expression.text)) {
      osNames.add(node.name.text);
    } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && requiresOs(node.initializer)) {
      osNames.add(node.name.text);
    }
    ts.forEachChild(node, collect);
  };
  collect(source);

  /** `process`, `globalThis.process`, the os module under one of its names, or `require('os')`. */
  const holdsPlatform = (node: ts.Node): boolean => {
    let e = node;
    while (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e)) e = e.expression;
    if (ts.isIdentifier(e)) return e.text === 'process' || osNames.has(e.text);
    if (ts.isPropertyAccessExpression(e)) return e.name.text === 'process' && ts.isIdentifier(e.expression) && /^(globalThis|global)$/.test(e.expression.text);
    return requiresOs(e);
  };
  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAccessExpression(node) && node.name.text === 'platform' && holdsPlatform(node.expression)) {
      reads.push(node);
    } else if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)
      && node.argumentExpression.text === 'platform' && holdsPlatform(node.expression)) {
      reads.push(node);
    } else if (ts.isVariableDeclaration(node) && ts.isObjectBindingPattern(node.name) && node.initializer && holdsPlatform(node.initializer)) {
      // `const { platform } = process`.
      for (const el of node.name.elements) {
        const name = el.propertyName ?? el.name;
        if ((ts.isIdentifier(name) || ts.isStringLiteralLike(name)) && name.text === 'platform') reads.push(el);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);

  return reads
    .map(node => ({
      line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1,
      text: node.getText(source),
    }))
    .sort((a, b) => a.line - b.line);
}

/** Whether a file under src is one the build compiles or ships, and not test code. */
function isBuildFile(rel: string): boolean {
  return /\.(?:ts|js|mjs|cjs)$/.test(rel) && !/\.d\.ts$/.test(rel) && !/\.test\.ts$/.test(rel) && !/\.test-support\.ts$/.test(rel);
}

function buildFiles(): string[] {
  const found: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of fs.readdirSync(path.join(REPO_ROOT, dir), { withFileTypes: true })) {
      const rel = `${dir}/${entry.name}`;
      if (entry.isDirectory()) walk(rel);
      else if (entry.isFile() && isBuildFile(rel)) found.push(rel);
    }
  };
  walk('src');
  return found.sort();
}

function readRepositoryFile(rel: string): string | null {
  try {
    return fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
  } catch {
    return null;
  }
}

let scanned: Map<string, PlatformRead[]> | undefined;

/** The files of the build that read the platform, each with its reads. Read once. */
function platformReaders(): Map<string, PlatformRead[]> {
  if (!scanned) {
    scanned = new Map();
    for (const rel of buildFiles()) {
      const reads = platformReads(rel, fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8'));
      if (reads.length > 0) scanned.set(rel, reads);
    }
  }
  return scanned;
}

// ── The checks ───────────────────────────────────────────────────────────────

const shown = (text: string): string => JSON.stringify(text.length > 90 ? `${text.slice(0, 90)}...` : text);

/** Rule 1: the heading, and a table with a cell for each system in every row. */
function sectionProblems(page: string): string[] {
  const section = platformSection(page);
  if (!section) return [`${PAGE}: the heading "${HEADING}" is missing`];
  const problems: string[] = [];
  const cellsOf = (line: string): string[] => line.trim().replace(/^\||\|$/g, '').split('|').map(cell => cell.trim());
  const rows = section.lines.map((line, i) => ({ line: section.line + i, text: line })).filter(row => row.text.startsWith('|'));
  const header = rows.length > 0 ? cellsOf(rows[0].text) : [];
  if (header.slice(1).join(', ') !== SYSTEMS.join(', ')) {
    problems.push(
      `${PAGE}:${rows.length > 0 ? rows[0].line : section.line}: the table of the Platform support section has no column for each of `
      + `${SYSTEMS.join(', ')}, in that order`,
    );
  }
  for (const row of rows.slice(2)) {
    const cells = cellsOf(row.text);
    if (cells.length !== SYSTEMS.length + 1 || cells.some(cell => cell === '')) {
      problems.push(`${PAGE}:${row.line}: the row does not say what happens on each of ${SYSTEMS.join(', ')}: ${shown(row.text)}`);
    }
  }
  if (rows.length < 3) problems.push(`${PAGE}:${section.line}: the Platform support section has no table rows`);
  for (const system of SYSTEMS) {
    if (!section.text.includes(system)) problems.push(`${PAGE}:${section.line}: the Platform support section does not name ${system}`);
  }
  return problems;
}

/** Rule 2: each file the section names exists and holds what POINTED gives for it. */
function pointerProblems(page: string, pointed: typeof POINTED, readers: Map<string, PlatformRead[]>): string[] {
  const section = platformSection(page);
  if (!section) return [];
  const problems: string[] = [];
  const named = pointedFiles(section);
  for (const [file, line] of named) {
    const text = readRepositoryFile(file);
    if (text === null) {
      problems.push(`${PAGE}:${line} points to ${file}, which does not exist`);
      continue;
    }
    const holds = pointed[file];
    if (!holds || holds.length === 0) {
      problems.push(`${PAGE}:${line} points to ${file}, and POINTED has no entry for it: add the code the line was read from`);
      continue;
    }
    for (const code of holds) {
      if (code === NO_PLATFORM_READ) {
        const read = readers.get(file)?.[0];
        if (read) {
          problems.push(`${PAGE}:${line} says ${file} does not look at the platform, and ${file}:${read.line} reads it (\`${read.text}\`)`);
        }
      } else if (!text.includes(code)) {
        problems.push(`${PAGE}:${line} points to ${file}, which no longer holds the code the line was read from: ${shown(code)}`);
      }
    }
  }
  for (const file of Object.keys(pointed)) {
    if (!named.has(file)) problems.push(`POINTED has an entry for ${file}, which the Platform support section of ${PAGE} no longer names`);
  }
  return problems;
}

/** Rule 3: each file that reads the platform is in `accounts`, with sentences the section holds or a reason. */
function readerProblems(page: string, accounts: Record<string, Account>, readers: Map<string, PlatformRead[]>): string[] {
  const section = platformSection(page);
  if (!section) return [];
  const problems: string[] = [];
  const named = pointedFiles(section);
  for (const [file, reads] of readers) {
    const account = accounts[file];
    if (!account) {
      problems.push(
        `${file}:${reads[0].line} reads the platform (\`${reads[0].text}\`), and READERS has no entry for ${file}: give the sentence `
        + `of the Platform support section of ${PAGE} that says what it does on each system, or the reason the section need not`,
      );
    } else if ('unmentioned' in account) {
      if (account.unmentioned.trim() === '') problems.push(`READERS gives no reason for leaving ${file} out of ${PAGE}`);
      if (named.has(file)) {
        problems.push(`${PAGE}:${named.get(file)} names ${file}, which READERS says the section need not mention: give the sentence`);
      }
    } else {
      if (account.says.length === 0) problems.push(`READERS gives no sentence for ${file}`);
      for (const sentence of account.says) {
        if (!section.text.includes(sentence)) {
          problems.push(`${PAGE}: the Platform support section no longer holds the sentence READERS gives for ${file}: ${shown(sentence)}`);
        }
      }
      if (!account.says.some(sentence => sentence.includes(`\`${file}\``))) {
        problems.push(`READERS gives no sentence for ${file} that names it, so the line cannot be traced to the file`);
      }
    }
  }
  for (const file of Object.keys(accounts)) {
    if (!readers.has(file)) {
      problems.push(`READERS has an entry for ${file}, which ${readRepositoryFile(file) === null ? 'does not exist' : 'no longer reads the platform'}`);
    }
  }
  return problems;
}

const page = (): string => fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');

describe('the Platform support section of docs/install.md', () => {
  it('has its heading and a table that says something for macOS, Linux and Windows in every row', () => {
    expect(sectionProblems(page())).toEqual([]);
  });

  it('points only to files that exist and still hold the code each line was read from', () => {
    expect(pointerProblems(page(), POINTED, platformReaders())).toEqual([]);
  });

  it('accounts for every file of the build that reads the platform', () => {
    expect(readerProblems(page(), READERS, platformReaders())).toEqual([]);
  });

  it('names no workflow that runs on macOS or Windows, as it says none does', () => {
    const dir = path.join(REPO_ROOT, '.github', 'workflows');
    const problems: string[] = [];
    for (const name of fs.readdirSync(dir).filter(n => /\.ya?ml$/.test(n)).sort()) {
      fs.readFileSync(path.join(dir, name), 'utf-8').split('\n').forEach((line, i) => {
        if (/^\s*(?:runs-on|os):.*\b(?:macos|windows)/i.test(line) || /^\s*-\s*(?:macos|windows)-/i.test(line)) {
          problems.push(`.github/workflows/${name}:${i + 1} runs on macOS or Windows, and ${PAGE} says no workflow does: ${line.trim()}`);
        }
      });
    }
    expect(problems).toEqual([]);
  });
});

describe('what the checks of the Platform support section report', () => {
  it('the missing heading', () => {
    expect(sectionProblems(page().replace(HEADING, '## Systems'))).toEqual([`${PAGE}: the heading "${HEADING}" is missing`]);
  });

  it('a table without the Windows column, and a row with an empty cell', () => {
    const withoutColumn = page().replace('| | macOS | Linux | Windows |', '| | macOS | Linux |');
    expect(sectionProblems(withoutColumn).some(p => /has no column for each of macOS, Linux, Windows/.test(p))).toBe(true);
    const row = '| Claude Code guard hook (`src/init.ts`) | Runs | Runs | not tested |';
    expect(page()).toContain(row);
    const emptyCell = sectionProblems(page().replace(row, '| Claude Code guard hook (`src/init.ts`) | Runs | Runs | |'));
    expect(emptyCell).toHaveLength(1);
    expect(emptyCell[0]).toMatch(/^docs\/install\.md:\d+: the row does not say what happens on each of macOS, Linux, Windows/);
  });

  it('a file the section points to that does not exist, by the line that names it', () => {
    const problems = pointerProblems(page().split('`src/clipboard.ts`').join('`src/clipboard-tools.ts`'), POINTED, platformReaders());
    expect(problems.some(p => /^docs\/install\.md:\d+ points to src\/clipboard-tools\.ts, which does not exist$/.test(p))).toBe(true);
  });

  it('a file that no longer holds the platform check its line was read from', () => {
    const pointed = { ...POINTED, 'src/env.ts': ["platform === 'darwin' ? '.zshenv' : '.profile'"] };
    const problems = pointerProblems(page(), pointed, platformReaders());
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatch(/^docs\/install\.md:\d+ points to src\/env\.ts, which no longer holds the code the line was read from: /);
  });

  it('a platform read in a file the section says has none', () => {
    const readers = new Map(platformReaders());
    readers.set('src/init.ts', [{ line: 7, text: 'process.platform' }]);
    expect(pointerProblems(page(), POINTED, readers)).toEqual([
      expect.stringMatching(/^docs\/install\.md:\d+ says src\/init\.ts does not look at the platform, and src\/init\.ts:7 reads it \(`process\.platform`\)$/),
    ]);
  });

  it('a file that reads the platform and is dropped from the table, by its first read', () => {
    const { 'src/watch.ts': dropped, ...rest } = READERS;
    expect(dropped).toBeDefined();
    const problems = readerProblems(page(), rest, platformReaders());
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatch(/^src\/watch\.ts:\d+ reads the platform \(`process\.platform`\), and READERS has no entry for src\/watch\.ts: /);
  });

  it('a sentence the table points to that is removed from the section', () => {
    for (const [file, account] of Object.entries(READERS)) {
      if (!('says' in account)) continue;
      for (const sentence of account.says) {
        const problems = readerProblems(page().replace(sentence, ''), READERS, platformReaders());
        expect(problems.length, `${file}: ${sentence}`).toBeGreaterThan(0);
        expect(problems.every(p => p.includes('no longer holds the sentence READERS gives for')), `${file}: ${sentence}`).toBe(true);
        expect(problems.some(p => p.includes(` for ${file}: `)), `${file}: ${sentence}`).toBe(true);
      }
    }
  });

  it('an entry for a file that no longer reads the platform, and a reason given for a file the section names', () => {
    const stale = readerProblems(page(), { ...READERS, 'src/status.ts': { unmentioned: 'none' } }, platformReaders());
    expect(stale).toEqual(['READERS has an entry for src/status.ts, which no longer reads the platform']);
    const named = readerProblems(page(), { ...READERS, 'src/run.ts': { unmentioned: 'none' } }, platformReaders());
    expect(named).toEqual([expect.stringMatching(/^docs\/install\.md:\d+ names src\/run\.ts, which READERS says the section need not mention/)]);
  });
});

describe('finding the reads of the platform in a source file', () => {
  const found = (...lines: string[]): string[] => platformReads('sample.ts', lines.join('\n')).map(r => `${r.line}: ${r.text}`);

  it('finds process.platform however it is spelled', () => {
    expect(found(
      "if (process.platform === 'win32') {}",
      "const a = process['platform'];",
      'const { platform } = process;',
      'const { platform: system } = process;',
      'const b = globalThis.process.platform;',
      'const c = (process as any).platform;',
    )).toEqual([
      '1: process.platform',
      "2: process['platform']",
      '3: platform',
      '4: platform: system',
      '5: globalThis.process.platform',
      '6: (process as any).platform',
    ]);
  });

  it('finds the platform of the os module under each way of loading it', () => {
    expect(found("import * as os from 'os';", 'os.platform();')).toEqual(['2: os.platform']);
    expect(found("import nodeOs from 'node:os';", 'const read = nodeOs.platform;')).toEqual(['2: nodeOs.platform']);
    expect(found("import { platform as current, homedir } from 'os';", 'current();')).toEqual(['1: platform as current']);
    expect(found("import os = require('os');", 'os.platform();')).toEqual(['2: os.platform']);
    expect(found("const os = require('os');", 'os.platform();')).toEqual(['2: os.platform']);
    expect(found("const system = require('node:os').platform();")).toEqual(["1: require('node:os').platform"]);
    expect(found("const { platform } = require('os');")).toEqual(['1: platform']);
  });

  it('does not count a comment, a string, or a platform that was handed in', () => {
    expect(found(
      "import * as os from 'os';",
      '// process.platform decides',
      '/** os.platform() */',
      "const text = 'process.platform';",
      'const script = `case "$(uname)" in ${text} os.platform()`;',
      'function tools(platform: NodeJS.Platform, options: { platform?: string }) {',
      "  return options.platform === 'darwin' || platform === 'linux' || os.homedir() === '';",
      '}',
    )).toEqual([]);
  });

  it('reads the files the build compiles, and no test file', () => {
    expect(isBuildFile('src/watch.ts')).toBe(true);
    expect(isBuildFile('src/scan-egress.preload.cjs')).toBe(true);
    expect(isBuildFile('src/watch.test.ts')).toBe(false);
    expect(isBuildFile('src/backends/child-recorder.test-support.ts')).toBe(false);
    expect(isBuildFile('src/sbom.cdx.json')).toBe(false);
    const files = buildFiles();
    expect(files).toContain('src/backends/factory.ts');
    expect(files).not.toContain('src/docs-platform-support.test.ts');
  });
});
