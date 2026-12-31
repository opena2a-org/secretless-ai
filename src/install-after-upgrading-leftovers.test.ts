import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks } from './docs-pages.test-support';

/**
 * The After upgrading section of docs/install.md says, for four things an
 * older version leaves behind besides hook files, whether an upgrade asks
 * anything of the reader and which command does it: the deny patterns, the
 * block in the instruction files, the shell profile hook and the MCP config
 * entries.
 *
 * Each statement that can be run is run here against the built CLI. What the
 * older version left is put in place, the command the entry names is run, and
 * the test looks at the file. Where the page says a command does not report
 * something, that command is run too.
 *
 * An older copy of Secretless is a copy of the build under another folder
 * whose package.json gives a lower version: 0.22.1, and the last release
 * without the changes the entries speak of, which CHANGELOG.md gives. No older
 * release is started: neither 0.22.1 nor 0.23.0 reads SECRETLESS_OS_KEYCHAIN,
 * and either could reach a real keychain.
 *
 * Every run gets a temporary HOME, project and PATH, with the OS keychain and
 * telemetry off and the encrypted file as the store.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const WRAPPER = path.join(REPO_ROOT, 'dist', 'mcp-wrapper.js');
const PAGE = path.join(REPO_ROOT, 'docs', 'install.md');
const CHANGELOG = path.join(REPO_ROOT, 'CHANGELOG.md');
const describeIfBuilt = fs.existsSync(CLI_PATH) && process.platform !== 'win32' ? describe : describe.skip;

const TOOL = 'secretless-ai';
const SETTINGS = '.claude/settings.json';
const BLOCK_MARKER = '<!-- secretless:managed -->';
const HOOK_MARKER = '# secretless-ai: auto-load secrets from vault';
const BARE_HOOK = 'eval "$(secretless-ai env 2>/dev/null)"';
/** The question `secret set` asks about a hook whose command is gone. */
const POINT_QUESTION = 'Point the hook in ~/.zshenv at this copy of secretless-ai? [y/N]';
/** The rule 0.23.0 and earlier versions wrote that this version neither writes nor removes, and the one written in its place. */
const OLDER_RULE = 'Grep(credentials*)';
const CURRENT_RULE = 'Grep(credentials/*)';
/** The commands the section says report nothing about a broken hook or MCP entry. */
const SILENT = ['init', 'status', 'verify', 'doctor'];

/** Not credentials: text put together at run time. */
const STORED_VALUE = ['stand', 'in', 'value', String(process.pid)].join('-');
const SECRET_NAME = 'EXAMPLE_NAME';
const MCP_KEY = ['DEMO', 'API', 'KEY'].join('_');

/** Stands in for a terminal: answers the prompt for the value, then says y to a question. */
const TERMINAL = `
const { PassThrough } = require('stream');
const input = new PassThrough();
input.isTTY = true;
input.isRaw = false;
input.setRawMode = (mode) => { input.isRaw = mode; return input; };
Object.defineProperty(process, 'stdin', { value: input });
Object.defineProperty(process.stderr, 'isTTY', { value: true });
const write = process.stderr.write.bind(process.stderr);
process.stderr.write = (text, ...rest) => {
  if (String(text).includes('(input hidden)')) setImmediate(() => input.write(process.env.TYPED_VALUE + '\\n'));
  if (String(text).includes('[y/N]')) setImmediate(() => input.write('y\\n'));
  return write(text, ...rest);
};
`;

/** Deletes one key of an encrypted file store, in a process with the HOME its key derives from. */
const REMOVE_BINDING = `
const [module, storeDir, key] = process.argv.slice(1);
const { LocalBackend } = require(module);
new LocalBackend({ storeDir }).delete(key).then(gone => process.stdout.write(String(gone)));
`;

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

/** The four things, each by the words its entry's bold lead has to hold. */
const THINGS = {
  deny: 'Deny patterns in `.claude/settings.json`',
  block: "The block in `CLAUDE.md` and the other tools' instruction files",
  hook: 'The shell profile hook in `~/.zshenv` or `~/.bashrc`',
  mcp: 'MCP config entries `protect-mcp` rewrote',
};
type Thing = keyof typeof THINGS;

/** The entry of each thing in the After upgrading section: its list item, up to the next one. Throws when one is missing. */
function entriesOf(page: string): Record<Thing, string> {
  const { lines, blocks } = fencedBlocks(page);
  const fenced = new Set(blocks.flatMap(b => Array.from({ length: b.body.length + 2 }, (_, i) => b.start + i)));
  const isHeading = (at: number): boolean => !fenced.has(at) && lines[at].startsWith('## ');
  const from = lines.findIndex((line, at) => isHeading(at) && line === '## After upgrading');
  if (from === -1) throw new Error('docs/install.md has no "## After upgrading" section');
  const next = lines.findIndex((_, at) => at > from && isHeading(at));
  const section = lines.slice(from, next === -1 ? lines.length : next);
  const entry = (lead: string): string => {
    const start = section.findIndex(line => line.startsWith(`- **${lead}:`));
    if (start === -1) throw new Error(`the After upgrading section has no entry that starts "${lead}:"`);
    const length = section.slice(start + 1).findIndex(line => /^[^\s]/.test(line));
    return section.slice(start, length === -1 ? section.length : start + 1 + length).join('\n');
  };
  return { deny: entry(THINGS.deny), block: entry(THINGS.block), hook: entry(THINGS.hook), mcp: entry(THINGS.mcp) };
}

/** The paragraph under the heading of the four entries, which says where an older version's writing was read. */
function introOf(page: string): string {
  const lines = page.split('\n');
  const from = lines.indexOf('### What else an older version leaves');
  if (from === -1) throw new Error('docs/install.md has no "### What else an older version leaves" heading');
  const length = lines.slice(from + 1).findIndex(line => line.startsWith('- **'));
  return lines.slice(from + 1, length === -1 ? lines.length : from + 1 + length).join('\n');
}

/**
 * One line of the note in CHANGELOG.md for each change the entries speak of:
 * the block no longer says credentials are redacted, the block names the
 * version that wrote it and no credential variable, and the narrower rule.
 */
const CHANGES = {
  redacted: '**The instruction block no longer says that credentials in the conversation are',
  versionLine: '**The files `init` generates name the version that wrote them, its',
  rule: 'narrowed the same way: `Grep(credentials*)`, a prefix glob that denied a',
};

/**
 * The newest release whose heading stands below a line of CHANGELOG.md. The
 * notes run from newest to oldest, so that release is the last one without
 * the change the line belongs to, and it stays so when the change ships.
 */
function lastReleaseWithout(line: string, log = fs.readFileSync(CHANGELOG, 'utf-8')): string {
  const lines = log.split('\n');
  const at = lines.indexOf(line);
  if (at === -1) throw new Error(`CHANGELOG.md has no line "${line}"`);
  const heading = lines.slice(at).map(l => /^## \[(\d+\.\d+\.\d+)\]/.exec(l)).find(m => m !== null);
  if (!heading) throw new Error(`CHANGELOG.md has no release below the line "${line}"`);
  return heading[1];
}

const isLower = (a: string, b: string): boolean => {
  const [x, y] = [a, b].map(v => v.split('.').map(Number));
  const at = x.findIndex((n, i) => n !== y[i]);
  return at !== -1 && x[at] < y[at];
};

/**
 * The versions a text names that are lower than the last release without a
 * change, when the text does not name that release too: a reader who upgrades
 * from that release would take the text to be about an older one only.
 */
const olderNamedAlone = (text: string, last: string): string[] => {
  const named = [...new Set(text.match(/\b\d+\.\d+\.\d+\b/g) ?? [])];
  return named.includes(last) ? [] : named.filter(version => isLower(version, last));
};

/** The `secretless-ai ...` commands an entry names in code spans, as the arguments the CLI gets. */
const commandsIn = (text: string): string[][] =>
  [...text.matchAll(/`secretless-ai ([^`]+)`/g)].map(m => m[1].split(' '));

// ---------------------------------------------------------------------------
// The runs
// ---------------------------------------------------------------------------

interface Place { dir: string; home: string; env: NodeJS.ProcessEnv }
interface Settings { permissions: { deny: string[] } }
interface Entry { command: string; args: string[]; env: Record<string, string> }

describeIfBuilt('docs/install.md After upgrading: what else an older version leaves', () => {
  const entries = entriesOf(fs.readFileSync(PAGE, 'utf-8'));
  let root = '';
  let olderCli = '';
  let lastReleaseCli = '';
  let places = 0;

  /** An empty project and HOME, with the encrypted file as the store. */
  const place = (): Place => {
    const base = path.join(root, `case-${++places}`);
    const dir = path.join(base, 'project');
    const home = path.join(base, 'home');
    fs.mkdirSync(dir, { recursive: true });
    fs.mkdirSync(path.join(home, '.secretless-ai'), { recursive: true });
    fs.writeFileSync(path.join(home, '.secretless-ai', 'config.json'), JSON.stringify({ backend: 'local' }));
    // Built from nothing, so no setting of this machine and no installed
    // secretless-ai reaches a run.
    const env: NodeJS.ProcessEnv = {
      HOME: home,
      USER: 'demo',
      SHELL: '/bin/zsh',
      PATH: ['/usr/bin', '/bin'].join(path.delimiter),
      TMPDIR: root,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      SECRETLESS_OS_KEYCHAIN: 'off',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: os.devNull,
    };
    return { dir, home, env };
  };

  const start = (args: string[], p: Place, more: { input?: string; env?: NodeJS.ProcessEnv; node?: string[] } = {}) => {
    const { status, stdout, stderr } = spawnSync(process.execPath, [...(more.node ?? []), ...args], {
      cwd: p.dir, env: { ...p.env, ...more.env }, encoding: 'utf-8', timeout: 45_000, input: more.input ?? '',
    });
    return { status, output: `${stdout}${stderr}` };
  };
  /** Run the CLI and fail by name on a non-zero exit. */
  const cli = (args: string[], p: Place, more: Parameters<typeof start>[2] = {}, script = CLI_PATH): string => {
    const { status, output } = start([script, ...args], p, more);
    if (status !== 0) throw new Error(`\`${TOOL} ${args.join(' ')}\` exited ${status}:\n${output}`);
    return output;
  };

  const settingsFile = (p: Place): string => path.join(p.dir, SETTINGS);
  const denyOf = (p: Place): string[] => (JSON.parse(fs.readFileSync(settingsFile(p), 'utf-8')) as Settings).permissions.deny;
  const setDeny = (p: Place, deny: string[]): void => {
    const settings = JSON.parse(fs.readFileSync(settingsFile(p), 'utf-8')) as Settings;
    settings.permissions.deny = deny;
    fs.writeFileSync(settingsFile(p), `${JSON.stringify(settings, null, 2)}\n`);
  };

  beforeAll(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'slleftovers-')));
    fs.writeFileSync(path.join(root, 'terminal.cjs'), TERMINAL);
    // An older copy: the build in another folder, under a lower version.
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')) as Record<string, unknown>;
    const olderCopy = (folder: string, version: string): string => {
      const older = path.join(root, folder, TOOL);
      fs.mkdirSync(older, { recursive: true });
      fs.cpSync(path.join(REPO_ROOT, 'dist'), path.join(older, 'dist'), {
        recursive: true, filter: src => !/\.(map|d\.ts)$/.test(src),
      });
      fs.writeFileSync(path.join(older, 'package.json'), JSON.stringify({ ...pkg, version }));
      fs.symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(older, 'node_modules'), 'dir');
      return path.join(older, 'dist', 'cli.js');
    };
    olderCli = olderCopy('older', '0.22.1');
    // The release nearest below this build that the entries speak of as older.
    const last = lastReleaseWithout(CHANGES.versionLine);
    expect(isLower(last, String(pkg.version)), `${last} is lower than this build`).toBe(true);
    lastReleaseCli = olderCopy('last-release', last);
  });

  afterAll(() => {
    if (root) fs.rmSync(root, { recursive: true, force: true });
  });

  // -------------------------------------------------------------------------
  // The entries
  // -------------------------------------------------------------------------

  it('the section has an entry for each of the four things, and one that is missing fails by name', () => {
    for (const thing of Object.keys(THINGS) as Thing[]) expect(entries[thing]).toContain(THINGS[thing]);
    const page = fs.readFileSync(PAGE, 'utf-8');
    for (const lead of Object.values(THINGS)) {
      expect(() => entriesOf(page.replace(`- **${lead}:`, '- **Something else:'))).toThrow(lead);
    }
  });

  it('every command the entries name is a command of the built CLI', () => {
    const p = place();
    expect(commandsIn(entries.deny)).toContainEqual(['init']);
    expect(commandsIn(entries.block)).toContainEqual(['init']);
    expect(commandsIn(entries.hook)).toContainEqual(['secret', 'set', 'NAME']);
    expect(commandsIn(entries.mcp)).toEqual(expect.arrayContaining([['protect-mcp'], ['mcp-status']]));

    const named = Object.values(entries).flatMap(commandsIn);
    // The commands the entries name by their word alone.
    for (const word of SILENT) {
      expect(Object.values(entries).join('\n')).toContain(`\`${word}\``);
      named.push([word]);
    }
    const checked = new Set(named.map(args => args.filter(a => a !== 'NAME').join(' ')));
    // The help of a command gives its own usage line. An unknown one gets the
    // tool's general help, also with exit code 0.
    const hasUsage = (command: string): boolean => cli([...command.split(' '), '--help'], p)
      .split('\n').some(l => new RegExp(`^ {4}npx ${TOOL} ${command}(?= |$)`).test(l));
    for (const command of checked) expect(hasUsage(command), command).toBe(true);
    expect(hasUsage('no-such-command')).toBe(false);
  });

  it('the entries name the last release that wrote the older block and the older rule, not only one before it', () => {
    // Each change is in the notes above the heading of one release, and that
    // release is the last to write what the entries call older.
    const last = Object.values(CHANGES).map(line => lastReleaseWithout(line));
    expect(new Set(last).size, last.join(', ')).toBe(1);
    const [release] = last;
    const version = (JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')) as { version: string }).version;
    expect(isLower(release, version), `${release} is lower than this build, ${version}`).toBe(true);

    expect(entries.block).toContain(`replace a block from ${release} or earlier.**`);
    expect(entries.block).toContain(`a block from ${release} or earlier has none`);
    expect(entries.deny).toContain(`a rule ${release} and earlier versions wrote`);
    const intro = introOf(fs.readFileSync(PAGE, 'utf-8'));
    expect(intro).toContain(`of ${release}`);

    // No text of the four names a version below that release without naming
    // the release: such a text reads as if the release wrote the current form.
    const texts = { intro, ...entries };
    for (const [name, text] of Object.entries(texts)) expect(olderNamedAlone(text, release), name).toEqual([]);
    // The check finds the entry as it stood when it named the version before.
    const before = '0.22.1';
    expect(isLower(before, release)).toBe(true);
    expect(olderNamedAlone(entries.block.split(release).join(before), release)).toEqual([before]);
    expect(olderNamedAlone(`the ${before} block and the ${release} block`, release)).toEqual([]);

    // The reading of CHANGELOG.md: the first release heading below the line, and a missing line fails by name.
    const log = ['## [Unreleased]', 'a change', '## [9.8.7] - a day', 'older', '## [9.8.6] - a day'].join('\n');
    expect(lastReleaseWithout('a change', log)).toBe('9.8.7');
    expect(lastReleaseWithout('older', log)).toBe('9.8.6');
    expect(() => lastReleaseWithout('no such line', log)).toThrow('no such line');
  });

  // -------------------------------------------------------------------------
  // Deny patterns
  // -------------------------------------------------------------------------

  it('init puts back a removed deny pattern and prints how many; status, verify and doctor do not say it is missing', () => {
    const p = place();
    cli(['init'], p);
    const all = denyOf(p);
    const [gone, ...left] = all;
    setDeny(p, left);

    const status = cli(['status'], p);
    expect(status).toMatch(new RegExp(`✓ Claude Code hook installed .*\\b${left.length} deny patterns`));
    expect(status).not.toContain('missing');
    for (const command of ['verify', 'doctor']) {
      const { output } = start([CLI_PATH, command], p);
      expect(output.trim(), command).not.toBe('');
      expect(output, command).not.toMatch(/deny (pattern|rule)/i);
    }
    expect(denyOf(p), 'none of the three wrote the file').toEqual(left);

    expect(cli(['init'], p)).toContain(`~ ${SETTINGS} (added 1 deny pattern)`);
    expect(denyOf(p)).toContain(gone);
    expect([...denyOf(p)].sort()).toEqual([...all].sort());
  });

  it('init keeps the broader rule 0.23.0 and earlier versions wrote, which this version does not write', () => {
    const p = place();
    cli(['init'], p);
    expect(denyOf(p)).not.toContain(OLDER_RULE);
    expect(denyOf(p)).toContain(CURRENT_RULE);
    setDeny(p, [...denyOf(p), OLDER_RULE]);
    cli(['init'], p);
    expect(denyOf(p)).toContain(OLDER_RULE);
    for (const rule of [OLDER_RULE, CURRENT_RULE]) expect(entries.deny).toContain(`\`${rule}\``);
  });

  // -------------------------------------------------------------------------
  // The block in the instruction files
  // -------------------------------------------------------------------------

  it.each([
    { tool: 'Claude Code', file: 'CLAUDE.md' },
    { tool: 'Windsurf', file: '.windsurfrules' },
  ])('$file: an older block stays and no command reports it; deleted by hand, init writes the current one at the end', ({ tool, file }) => {
    const p = place();
    const target = path.join(p.dir, file);
    const own = '# Notes of my own\n';
    // A block as 0.23.0 or an earlier version wrote one: the marker, and no line with a version.
    const older = `${own}\n${BLOCK_MARKER}\n## Secretless Mode\n\n- A line of the older block\n`;
    fs.writeFileSync(target, older);

    cli(['init'], p);
    expect(fs.readFileSync(target, 'utf-8')).toBe(older);
    const status = cli(['status'], p);
    expect(status).toMatch(new RegExp(`✓ Tool instructions: .*${tool}`));
    for (const output of [status, start([CLI_PATH, 'verify'], p).output, start([CLI_PATH, 'doctor'], p).output]) {
      // `verify` lists the file among those it read, and that is all it says of it.
      const said = output.split('\n').filter(l => !l.includes('files read:')).join('\n');
      expect(said.trim()).not.toBe('');
      expect(said).not.toContain(file);
      expect(said).not.toMatch(/instruction block|older block|Written by/i);
    }

    fs.writeFileSync(target, older.slice(0, older.indexOf(BLOCK_MARKER)));
    cli(['init'], p);
    const now = fs.readFileSync(target, 'utf-8');
    expect(now.startsWith(own)).toBe(true);
    expect(now).toContain(BLOCK_MARKER);
    expect(now).toMatch(/Written by secretless-ai \d+\.\d+\.\d+/);
    // What the entry says the current text holds.
    expect(now).toContain('has already reached the model');
    expect(now).toContain('rotate it');
    for (const text of [BLOCK_MARKER, `Written by ${TOOL}`, 'Tool instructions']) expect(entries.block).toContain(`\`${text}\``);
  });

  // -------------------------------------------------------------------------
  // The shell profile hook
  // -------------------------------------------------------------------------

  const profile = (p: Place): string => path.join(p.home, '.zshenv');
  const writeHook = (p: Place, line: string): void => fs.writeFileSync(profile(p), `\n${HOOK_MARKER}\n${line}\n`);
  const pathHook = (script: string): string => `eval "$('${process.execPath}' '${script}' env 2>/dev/null)"`;
  /** What a new shell that reads the profile holds, and what it printed on the way. */
  const newShell = (p: Place): string => {
    const { stdout, stderr } = spawnSync('/bin/sh', ['-c', `. "$HOME/.zshenv"; printf %s "$${SECRET_NAME}"`], { env: p.env, cwd: p.dir, encoding: 'utf-8' });
    return `${stdout}${stderr}`;
  };
  const setPiped = (p: Place, env: NodeJS.ProcessEnv = {}): string => cli(['secret', 'set', SECRET_NAME], p, { input: STORED_VALUE, env });
  const setAtTerminal = (p: Place, env: NodeJS.ProcessEnv = {}): string =>
    cli(['secret', 'set', SECRET_NAME], p, { node: ['--require', path.join(root, 'terminal.cjs')], env: { TYPED_VALUE: STORED_VALUE, ...env } });

  it('a hook whose copy is still there, an older one included, works and is left as it is', () => {
    const p = place();
    writeHook(p, pathHook(olderCli));
    const before = fs.readFileSync(profile(p), 'utf-8');
    expect(setAtTerminal(p)).not.toContain('[y/N]');
    expect(fs.readFileSync(profile(p), 'utf-8')).toBe(before);
    expect(newShell(p)).toBe(STORED_VALUE);
  });

  it.each([
    { form: 'a path that is gone', line: () => pathHook(path.join(root, 'removed', 'dist', 'cli.js')) },
    { form: 'the older form, with nothing on PATH', line: () => BARE_HOOK },
  ])('a hook with $form exports nothing in silence, and only secret set in a terminal puts it right', ({ line }) => {
    const p = place();
    writeHook(p, line());
    const before = fs.readFileSync(profile(p), 'utf-8');

    const piped = setPiped(p);
    expect(piped).toContain('The shell hook in ~/.zshenv runs a command that was not found');
    expect(newShell(p), 'no secret and no error').toBe('');
    for (const command of SILENT) {
      const { output } = start([CLI_PATH, command], p);
      expect(output.trim(), command).not.toBe('');
      expect(output, command).not.toMatch(/shell hook|hook in ~|command that was not found/i);
    }
    expect(fs.readFileSync(profile(p), 'utf-8'), 'none of these wrote the profile').toBe(before);

    expect(setAtTerminal(p)).toContain(POINT_QUESTION);
    expect(entries.hook).toContain(`\`${POINT_QUESTION}\``);
    expect(fs.readFileSync(profile(p), 'utf-8')).toContain(`'${CLI_PATH}' env`);
    expect(newShell(p)).toBe(STORED_VALUE);
  });

  it('the older form found on the PATH of this terminal alone: secret set does not ask, and deleting the two lines puts it right', () => {
    const p = place();
    const bin = path.join(p.home, 'bin');
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, TOOL), `#!/bin/sh\nexec '${process.execPath}' '${CLI_PATH}' "$@"\n`, { mode: 0o755 });
    const env = { PATH: `${bin}${path.delimiter}${p.env.PATH}` };
    writeHook(p, BARE_HOOK);

    expect(setAtTerminal(p, env)).not.toContain('[y/N]');
    expect(newShell(p), 'a new shell without that folder on PATH').toBe('');

    const lines = fs.readFileSync(profile(p), 'utf-8').split('\n').filter(l => l !== HOOK_MARKER && l !== BARE_HOOK);
    fs.writeFileSync(profile(p), lines.join('\n'));
    expect(setAtTerminal(p, env)).toContain('Add a hook to ~/.zshenv');
    expect(newShell(p)).toBe(STORED_VALUE);
    for (const text of [HOOK_MARKER, BARE_HOOK, 'Add a hook to ~/.zshenv']) expect(entries.hook).toContain(`\`${text}\``);
  });

  // -------------------------------------------------------------------------
  // The MCP config entries
  // -------------------------------------------------------------------------

  const readEntry = (file: string): Entry => (JSON.parse(fs.readFileSync(file, 'utf-8')) as { mcpServers: { demo: Entry } }).mcpServers.demo;
  const writeEntry = (file: string, entry: Entry): void => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, `${JSON.stringify({ mcpServers: { demo: entry } }, null, 2)}\n`);
  };
  /** Start the entry as its client would; the server prints the value it was given. */
  const startEntry = (file: string, p: Place) => {
    const { command, args } = readEntry(file);
    return start([command, ...args], p);
  };
  /**
   * A config an older copy protected, as 0.22.1 or 0.23.0 left one: neither
   * wrote a --binding into the entry or stored a binding, so both are taken out.
   */
  const protectedByOlder = (p: Place, file: string, copy = olderCli): void => {
    writeEntry(file, {
      command: process.execPath,
      args: ['-e', `process.stdout.write(String(process.env.${MCP_KEY}))`],
      env: { [MCP_KEY]: STORED_VALUE },
    });
    cli(['protect-mcp'], p, {}, copy);
    const entry = readEntry(file);
    expect(entry.command).toBe(path.join(path.dirname(copy), 'mcp-wrapper.js'));
    const at = entry.args.indexOf('--binding');
    expect(at, 'the copy wrote a binding, which is taken out here').not.toBe(-1);
    entry.args.splice(at, 2);
    writeEntry(file, entry);
    const client = entry.args[entry.args.indexOf('--client') + 1];
    const removal = start(['-e', REMOVE_BINDING, path.join(REPO_ROOT, 'dist', 'backends', 'local.js'),
      path.join(p.home, '.secretless-ai', 'mcp-vault'), `mcp-binding/${client}/demo`], p);
    expect(removal).toEqual({ status: 0, output: 'true' });
  };
  const homeConfig = (p: Place): string => path.join(p.home, '.cursor', 'mcp.json');
  const projectConfig = (p: Place): string => path.join(p.dir, '.mcp.json');

  it.each([
    { left: 'the removed copy, in a home config', config: homeConfig, command: () => path.join(root, 'removed', TOOL, 'dist', 'mcp-wrapper.js'), starts: false },
    { left: "the removed copy, in a project's .mcp.json", config: projectConfig, command: () => path.join(root, 'removed', TOOL, 'dist', 'mcp-wrapper.js'), starts: false },
    { left: 'the older copy, still there', config: homeConfig, command: null, starts: null },
    { left: 'the copy of the last release before this build, still there', config: homeConfig, command: null, starts: null, copy: () => lastReleaseCli },
    { left: 'the path the newer version is at, with no binding', config: homeConfig, command: () => WRAPPER, starts: false },
  ])('an entry that names $left: mcp-status marks it, and protect-mcp makes it start through this version', ({ config, command, starts, copy }: {
    config: (p: Place) => string; command: (() => string) | null; starts: boolean | null; copy?: () => string;
  }) => {
    const p = place();
    const file = config(p);
    protectedByOlder(p, file, copy?.());
    if (command) writeEntry(file, { ...readEntry(file), command: command() });
    const before = fs.readFileSync(file, 'utf-8');

    if (starts === false) {
      const refused = startEntry(file, p);
      expect(refused.status, refused.output).not.toBe(0);
      expect(refused.output).not.toContain(STORED_VALUE);
    }
    expect(cli(['mcp-status'], p)).toMatch(/^ {4}\? demo: protected, /m);
    for (const silent of SILENT) {
      const { output } = start([CLI_PATH, silent], p);
      expect(output.trim(), silent).not.toBe('');
      expect(output, silent).not.toMatch(/protect-mcp|wrapper|binding/);
    }
    expect(fs.readFileSync(file, 'utf-8'), 'none of these wrote the config').toBe(before);

    const moved = "now runs through this version's wrapper";
    const output = cli(['protect-mcp'], p);
    if (readEntry(file).command !== (JSON.parse(before) as { mcpServers: { demo: Entry } }).mcpServers.demo.command) {
      expect(output).toContain(`demo: ${moved}`);
    }
    expect(entries.mcp).toContain(`\`${moved}\``);
    expect(readEntry(file).command).toBe(WRAPPER);
    expect(startEntry(file, p)).toEqual({ status: 0, output: STORED_VALUE });
    expect(cli(['mcp-status'], p)).toContain('    + demo: protected and bound');

    const after = fs.readFileSync(file, 'utf-8');
    expect(cli(['protect-mcp'], p)).not.toContain(moved);
    expect(fs.readFileSync(file, 'utf-8'), 'a run with nothing to change changes no config').toBe(after);
  });
});
