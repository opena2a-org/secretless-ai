import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks } from './docs-pages.test-support';

/**
 * The After upgrading section of docs/install.md says that the hook files
 * `init` wrote into a project stay as the version that wrote them, names the
 * command to run in each project after an upgrade, shows what that command
 * prints and says how to confirm the project then has the current hooks.
 *
 * This test holds the section to the built CLI. A project is set up by the
 * build, its guard script is replaced by a short script that stands in for an
 * older version's, the command the section names is run, and the guard has to
 * hold the bytes a fresh `init` writes. The command is read from the page and
 * not kept here: it is the one command line of the first bash block of the
 * section. Each other effect the section states has a test below, and each
 * line of output a test waits for is also looked for in the section, so the
 * page and the tool cannot drift apart.
 *
 * Every run is started without a shell, in a temporary project under a
 * temporary HOME, with telemetry and the OS keychain off.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'dist', 'cli.js');
const PAGE = path.join(REPO_ROOT, 'docs', 'install.md');
const describeIfBuilt = fs.existsSync(CLI_PATH) && process.platform !== 'win32' ? describe : describe.skip;

const HEADING = '## After upgrading';
/** The name the page's commands give the tool, as a global install does. */
const TOOL = 'secretless-ai';
const GUARD = '.claude/hooks/secretless-guard.sh';
const OUTPUT_CHECK = '.claude/hooks/secretless-output-check.cjs';
const SETTINGS = '.claude/settings.json';
/** The script that stands in for an older version's guard: the one the page's sample run used. */
const OLDER_GUARD = '#!/bin/bash\n# secretless guard, as an earlier version wrote it\nexit 0\n';
/** The two broad globs an earlier `init` wrote, which the section says a second `init` removes. */
const BROAD_GLOBS = ['Read(.env*)', 'Grep(*.env*)'];
/** A word of a command that means the same with and without a shell. */
const PLAIN_WORD = /^[A-Za-z0-9_@%+=:,.\/-]+$/;

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const sha256 = (bytes: Buffer): string => crypto.createHash('sha256').update(bytes).digest('hex');

// ---------------------------------------------------------------------------
// Reading the page
// ---------------------------------------------------------------------------

interface Section { text: string; commands: string[][]; samples: string[][] }

/**
 * The After upgrading section: its text, the command lines of its bash blocks
 * (one list per block, each line without its trailing comment) and the bodies
 * of its other fenced blocks. Throws when the page has no such heading.
 */
function afterUpgrading(page: string): Section {
  const { lines, blocks } = fencedBlocks(page);
  const fenced = new Set(blocks.flatMap(b => Array.from({ length: b.body.length + 2 }, (_, i) => b.start + i)));
  const isHeading = (at: number): boolean => !fenced.has(at) && lines[at].startsWith('## ');
  const from = lines.findIndex((line, at) => isHeading(at) && line === HEADING);
  if (from === -1) throw new Error(`docs/install.md has no "${HEADING}" section`);
  const next = lines.findIndex((_, at) => at > from && isHeading(at));
  const to = next === -1 ? lines.length : next;
  const inside = blocks.filter(b => b.start > from && b.start < to);
  return {
    text: lines.slice(from, to).join('\n'),
    commands: inside
      .filter(b => b.language === 'bash')
      .map(b => b.body.map(l => l.replace(/(^|\s+)#.*$/, '').trim()).filter(l => l !== '')),
    samples: inside.filter(b => b.language !== 'bash').map(b => b.body),
  };
}

/**
 * The arguments of a command line for the tool. Only a line that starts the
 * tool with plain words is carried out: the test starts no other program the
 * page names, and no shell reads the page's text.
 */
function toolArguments(line: string): string[] {
  const [program, ...args] = line.split(/\s+/);
  if (program !== TOOL || args.length === 0 || !args.every(a => PLAIN_WORD.test(a))) {
    throw new Error(`\`${line}\` is not \`${TOOL}\` with plain arguments, and the test runs nothing else`);
  }
  return args;
}

/** The command the section names for each project: the one line of its first bash block. */
function namedCommand(section: Section): string[] {
  const [first] = section.commands;
  if (!first || first.length !== 1) {
    throw new Error(`the first bash block of "${HEADING}" holds ${first ? first.length : 'no'} command lines, not one`);
  }
  return toolArguments(first[0]);
}

/** The command the section gives for confirming: the one line of its second bash block. */
function confirmingCommand(section: Section): string[] {
  const second = section.commands[1];
  if (!second || second.length !== 1) {
    throw new Error(`"${HEADING}" has no second bash block with one command line, the command that confirms`);
  }
  return toolArguments(second[0]);
}

/** A run's output or a sample of the page with the parts that change from run to run made the same. */
function settled(lines: string[]): string[] {
  return lines.map(l => l
    .replace(/\s+$/, '')
    .replace(/\d{8}T\d{6}Z/g, '<time>')
    .replace(new RegExp(`${TOOL} \\d+\\.\\d+\\.\\d+[^\\s)]*`, 'g'), `${TOOL} <version>`));
}

// ---------------------------------------------------------------------------
// The runs
// ---------------------------------------------------------------------------

interface Project { dir: string; home: string; env: NodeJS.ProcessEnv }
interface Run { status: number | null; output: string }
interface Settings {
  permissions: { deny: string[] };
  hooks: Record<string, { matcher: string; hooks: { type: string; command: string }[] }[]>;
}

describeIfBuilt('docs/install.md After upgrading: a project an earlier version set up', () => {
  const page = fs.readFileSync(PAGE, 'utf-8');
  const section = afterUpgrading(page);
  let root = '';
  let version = '';
  let projects = 0;
  /** The files a fresh `init` of the build writes, read once from a project nothing else touches. */
  let fresh: { guard: Buffer; outputCheck: Buffer; settings: Settings; claudeMd: Buffer };

  const run = (cli: string, args: string[], p: Project): Run => {
    const { status, stdout, stderr } = spawnSync(process.execPath, [cli, ...args], {
      cwd: p.dir, env: p.env, encoding: 'utf-8', timeout: 60_000,
    });
    return { status, output: `${stdout}${stderr}` };
  };

  /** Run the tool and fail by name on a non-zero exit. */
  const start = (args: string[], p: Project, cli = CLI_PATH): string => {
    const { status, output } = run(cli, args, p);
    if (status !== 0) throw new Error(`\`${TOOL} ${args.join(' ')}\` exited ${status}:\n${output}`);
    return output;
  };

  /** An empty project with a HOME of its own. */
  const emptyProject = (): Project => {
    const base = path.join(root, `case-${++projects}`);
    const dir = path.join(base, 'project');
    const home = path.join(base, 'home');
    fs.mkdirSync(dir, { recursive: true });
    fs.mkdirSync(home);
    // Built from nothing, so no setting of this machine reaches a run.
    const env: NodeJS.ProcessEnv = {
      HOME: home,
      PATH: process.env.PATH ?? '',
      TMPDIR: root,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      SECRETLESS_OS_KEYCHAIN: 'off',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: os.devNull,
    };
    return { dir, home, env };
  };

  /** A project the build has set up with `init`. */
  const setUp = (cli = CLI_PATH): Project => {
    const p = emptyProject();
    start(['init'], p, cli);
    return p;
  };

  const at = (p: Project, rel: string): string => path.join(p.dir, rel);
  const bytes = (p: Project, rel: string): Buffer => fs.readFileSync(at(p, rel));
  const settingsOf = (p: Project): Settings => JSON.parse(fs.readFileSync(at(p, SETTINGS), 'utf-8')) as Settings;
  const changeSettings = (p: Project, change: (s: Settings) => void): void => {
    const s = settingsOf(p);
    change(s);
    fs.writeFileSync(at(p, SETTINGS), `${JSON.stringify(s, null, 2)}\n`);
  };
  /** The copies `init` kept under this project's HOME, by file name. */
  const keptCopies = (p: Project): string[] => {
    const dir = path.join(p.home, '.secretless-ai', 'replaced');
    return fs.existsSync(dir) ? fs.readdirSync(dir).sort() : [];
  };
  /** Every file of the project with the digest of its bytes. */
  const snapshot = (p: Project): Record<string, string> => {
    const out: Record<string, string> = {};
    const walk = (dir: string): void => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else out[path.relative(p.dir, full)] = sha256(fs.readFileSync(full));
      }
    };
    walk(p.dir);
    return out;
  };
  /** The command the page names, carried out in the project. */
  const runNamed = (p: Project, cli = CLI_PATH): string => start(namedCommand(section), p, cli);
  /** A ⚠ row of `status` and its action, beside the label or on the line under it. */
  const warningRow = (label: string, action: string): RegExp =>
    new RegExp(`^  ⚠ ${escapeRe(label)}(?: +|\\n {4})→ ${escapeRe(action)}$`, 'm');
  /** The section with its version numbers written as the build's, to look a printed line up in it. */
  const sectionText = (): string => section.text.replace(new RegExp(`${TOOL} \\d+\\.\\d+\\.\\d+[^\\s)\`]*`, 'g'), `${TOOL} ${version}`);

  beforeAll(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'slafterup-')));
    const p = setUp();
    version = start(['--version'], p).split('\n')[0].replace(`${TOOL} `, '');
    expect(version).toMatch(/^\d+\.\d+\.\d+/);
    fresh = {
      guard: bytes(p, GUARD),
      outputCheck: bytes(p, OUTPUT_CHECK),
      settings: settingsOf(p),
      claudeMd: bytes(p, 'CLAUDE.md'),
    };
    expect(fresh.guard.toString('utf-8')).not.toBe(OLDER_GUARD);
  });

  afterAll(() => {
    if (root) fs.rmSync(root, { recursive: true, force: true });
  });

  // -------------------------------------------------------------------------
  // The command and the guard
  // -------------------------------------------------------------------------

  it('the section names `init` as the command to run in each project, and `status` as the one that confirms', () => {
    expect(namedCommand(section)).toEqual(['init']);
    expect(confirmingCommand(section)).toEqual(['status']);
  });

  it('the section names each file that stays as the version that wrote it', () => {
    for (const file of [GUARD, OUTPUT_CHECK, SETTINGS, 'CLAUDE.md']) expect(section.text).toContain(`\`${file}\``);
    // Each is a file a fresh `init` writes.
    const p = setUp();
    for (const file of [GUARD, OUTPUT_CHECK, SETTINGS, 'CLAUDE.md']) expect(fs.existsSync(at(p, file)), file).toBe(true);
  });

  it('a guard that stands in for an older version holds the bytes a fresh init writes after the command', () => {
    const p = setUp();
    expect(bytes(p, GUARD).equals(fresh.guard), 'two fresh projects get the same guard').toBe(true);
    fs.writeFileSync(at(p, GUARD), OLDER_GUARD);

    const output = runNamed(p);

    expect(bytes(p, GUARD).equals(fresh.guard), 'the guard after the command the page names').toBe(true);
    expect(fs.statSync(at(p, GUARD)).mode & 0o111, 'the guard can be executed').not.toBe(0);
    expect(output).toContain(`~ ${GUARD} (replaced: it differed from the guard ${TOOL} ${version} writes)`);
    expect(sectionText()).toContain(`~ ${GUARD} (replaced: it differed from the guard ${TOOL} ${version} writes)`);
  });

  it('the guard stays the older one when a command that writes nothing runs in place of the one named', () => {
    // What the test above would read if the page named a command that does not replace the guard.
    const p = setUp();
    fs.writeFileSync(at(p, GUARD), OLDER_GUARD);
    for (const args of [['status'], ['verify'], ['doctor']]) run(CLI_PATH, args, p);
    expect(bytes(p, GUARD).toString('utf-8')).toBe(OLDER_GUARD);
    expect(keptCopies(p)).toEqual([]);
  });

  it('the bytes of the replaced guard are kept under ~/.secretless-ai/replaced/, and the output names the copy', () => {
    const p = setUp();
    fs.writeFileSync(at(p, GUARD), OLDER_GUARD);
    const output = runNamed(p);

    const copies = keptCopies(p);
    expect(copies).toHaveLength(1);
    // A UTC timestamp and the file name.
    expect(copies[0]).toMatch(/^\d{8}T\d{6}Z-secretless-guard\.sh$/);
    const stamp = copies[0].slice(0, 16);
    const taken = Date.UTC(+stamp.slice(0, 4), +stamp.slice(4, 6) - 1, +stamp.slice(6, 8), +stamp.slice(9, 11), +stamp.slice(11, 13), +stamp.slice(13, 15));
    expect(Math.abs(Date.now() - taken), `${stamp} is the time of the run in UTC`).toBeLessThan(10 * 60_000);
    expect(fs.readFileSync(path.join(p.home, '.secretless-ai', 'replaced', copies[0]), 'utf-8')).toBe(OLDER_GUARD);

    const digest = sha256(Buffer.from(OLDER_GUARD)).slice(0, 12);
    expect(output).toContain(`previous copy: ~/.secretless-ai/replaced/${copies[0]} (sha256 ${digest})`);
    expect(output).toContain(`if you did not change this file: git log -p -- ${GUARD}`);
    expect(section.text).toContain('`~/.secretless-ai/replaced/`');
    expect(section.text).toContain(`(sha256 ${digest})`);
    expect(section.text).toContain(`if you did not change this file: git log -p -- ${GUARD}`);
  });

  // -------------------------------------------------------------------------
  // Each part of the project
  // -------------------------------------------------------------------------

  it('an output check that differs is replaced and its bytes kept; a missing one is created', () => {
    const changed = setUp();
    const older = '#!/usr/bin/env node\n// output check, as an earlier version wrote it\n';
    fs.writeFileSync(at(changed, OUTPUT_CHECK), older);
    const output = runNamed(changed);
    expect(bytes(changed, OUTPUT_CHECK).equals(fresh.outputCheck)).toBe(true);
    expect(output).toContain(`~ ${OUTPUT_CHECK} (replaced: it differed from the output check ${TOOL} ${version} writes)`);
    const copies = keptCopies(changed);
    expect(copies).toHaveLength(1);
    expect(copies[0]).toMatch(/^\d{8}T\d{6}Z-secretless-output-check\.cjs$/);
    expect(fs.readFileSync(path.join(changed.home, '.secretless-ai', 'replaced', copies[0]), 'utf-8')).toBe(older);

    const missing = setUp();
    fs.rmSync(at(missing, OUTPUT_CHECK));
    fs.rmSync(at(missing, GUARD));
    const created = runNamed(missing);
    expect(bytes(missing, OUTPUT_CHECK).equals(fresh.outputCheck)).toBe(true);
    expect(bytes(missing, GUARD).equals(fresh.guard)).toBe(true);
    expect(created).toContain(`+ ${OUTPUT_CHECK}`);
    expect(created).toContain(`+ ${GUARD}`);
    expect(keptCopies(missing), 'nothing was replaced, so no copy is kept').toEqual([]);
    expect(section.text).toContain(`+ ${OUTPUT_CHECK}`);
  });

  it('deny patterns: each missing one is added, every rule already there is kept, and only the two broad globs go', () => {
    const p = setUp();
    const all = fresh.settings.permissions.deny;
    const own = 'Read(./notes-of-my-own/**)';
    expect(all.length).toBeGreaterThan(10);
    expect(all).not.toContain(own);
    for (const glob of BROAD_GLOBS) {
      expect(all, `a fresh init does not write ${glob}`).not.toContain(glob);
      expect(section.text).toContain(`\`${glob}\``);
    }
    const taken = [all[0], all[5], ...all.slice(-3)];
    changeSettings(p, s => {
      s.permissions.deny = [...s.permissions.deny.filter(rule => !taken.includes(rule)), ...BROAD_GLOBS, own];
    });

    const output = runNamed(p);

    const deny = settingsOf(p).permissions.deny;
    expect([...deny].sort()).toEqual([...all, own].sort());
    expect(output).toContain(`~ ${SETTINGS} (added ${taken.length} deny patterns, removed ${BROAD_GLOBS.length} deprecated patterns)`);
  });

  it('hook entries: a missing one is added, and the Stop hook and prompt check run the copy that ran init', () => {
    const p = setUp();
    expect(settingsOf(p).hooks).toEqual(fresh.settings.hooks);
    const gone = path.join(root, 'older-copy', 'dist', 'cli.js');
    changeSettings(p, s => {
      delete s.hooks.PostToolUse;
      for (const event of ['Stop', 'UserPromptSubmit']) {
        const entry = s.hooks[event][0].hooks[0];
        expect(entry.command).toContain(CLI_PATH);
        entry.command = entry.command.split(CLI_PATH).join(gone);
      }
    });
    expect(JSON.stringify(settingsOf(p).hooks)).not.toContain(CLI_PATH);

    runNamed(p);

    const hooks = settingsOf(p).hooks;
    expect(hooks).toEqual(fresh.settings.hooks);
    expect(JSON.stringify(hooks)).not.toContain(gone);
  });

  it('an init run from the npx cache writes commands that name npx and the exact version', () => {
    // The build as npx keeps a package: under `_npx`, beside its package.json,
    // finding the packages it needs through a link to this repository's.
    const pkg = path.join(root, '_npx', 'build', 'node_modules', TOOL);
    fs.mkdirSync(pkg, { recursive: true });
    fs.cpSync(path.join(REPO_ROOT, 'dist'), path.join(pkg, 'dist'), {
      recursive: true,
      filter: src => !/\.(map|d\.ts)$/.test(src),
    });
    fs.copyFileSync(path.join(REPO_ROOT, 'package.json'), path.join(pkg, 'package.json'));
    fs.symlinkSync(path.join(REPO_ROOT, 'node_modules'), path.join(pkg, 'node_modules'), 'dir');
    const cached = path.join(pkg, 'dist', 'cli.js');

    // Set up from the build where it sits, then `init` again from the cache.
    const p = setUp();
    runNamed(p, cached);

    const hooks = settingsOf(p).hooks;
    for (const event of ['Stop', 'UserPromptSubmit']) {
      const { command } = hooks[event][0].hooks[0];
      expect(command, event).toContain(`npx --yes ${TOOL}@${version} `);
      expect(command, event).not.toContain(CLI_PATH);
    }
    expect(section.text).toContain(`\`npx --yes ${TOOL}@\``);
  });

  it('a CLAUDE.md that holds the Secretless block is left as it is, and so is the git pre-commit hook', () => {
    const p = setUp();
    const text = fresh.claudeMd.toString('utf-8');
    const stamp = `Written by ${TOOL} ${version}`;
    expect(text).toContain(stamp);
    // The block as an earlier version wrote it: another version in its stamp, and a line this version does not write.
    const older = `${text.replace(stamp, `Written by ${TOOL} 0.0.1`)}\nA line an earlier version wrote.\n`;
    fs.writeFileSync(at(p, 'CLAUDE.md'), older);
    const hook = at(p, '.git/hooks/pre-commit');
    fs.mkdirSync(path.dirname(hook), { recursive: true });
    const preCommit = '#!/bin/sh\n# a pre-commit hook init did not write\nexit 0\n';
    fs.writeFileSync(hook, preCommit, { mode: 0o755 });
    fs.writeFileSync(at(p, GUARD), OLDER_GUARD);

    const output = runNamed(p);

    expect(bytes(p, GUARD).equals(fresh.guard), 'the run did replace the guard').toBe(true);
    expect(fs.readFileSync(at(p, 'CLAUDE.md'), 'utf-8')).toBe(older);
    expect(output).not.toContain('CLAUDE.md');
    expect(fs.readFileSync(hook, 'utf-8')).toBe(preCommit);
    expect(output).not.toContain('pre-commit');
    expect(section.text).toContain('`init` leaves the git pre-commit hook as it is.');
  });

  // -------------------------------------------------------------------------
  // What the commands print
  // -------------------------------------------------------------------------

  /** The project of the page's sample run: an older guard, no output check, five patterns out and the two globs in. */
  const sampleProject = (): Project => {
    const p = setUp();
    fs.writeFileSync(at(p, GUARD), OLDER_GUARD);
    fs.rmSync(at(p, OUTPUT_CHECK));
    changeSettings(p, s => {
      s.permissions.deny = [...s.permissions.deny.slice(0, -5), ...BROAD_GLOBS];
    });
    return p;
  };

  it('the rows the section shows are the rows init prints in the project it describes', () => {
    const p = sampleProject();
    const { status, output } = run(CLI_PATH, namedCommand(section), p);
    expect(status, output).toBe(0);

    const printed = output.split('\n');
    const from = printed.indexOf('  Created:');
    const to = printed.findIndex(l => l.includes('if you did not change this file:'));
    expect(from, output).toBeGreaterThan(-1);
    expect(to, output).toBeGreaterThan(from);
    const sample = section.samples.find(body => body[0] === '  Created:' && body.some(l => l.includes('removed 2 deprecated patterns')));
    expect(sample, `"${HEADING}" has no sample that starts with "  Created:" for this project`).toBeDefined();
    expect(settled(sample!)).toEqual(settled(printed.slice(from, to + 1)));
    // The digest in the sample is the digest of the script used here, so the sample came from this project.
    expect(sample!.join('\n')).toContain(`(sha256 ${sha256(Buffer.from(OLDER_GUARD)).slice(0, 12)})`);
    expect(bytes(p, GUARD).equals(fresh.guard)).toBe(true);
  });

  it('init run once more changes no file, says so and exits 0', () => {
    const p = sampleProject();
    runNamed(p);
    const before = snapshot(p);
    const copies = keptCopies(p);

    const { status, output } = run(CLI_PATH, namedCommand(section), p);

    expect(status, output).toBe(0);
    expect(output).toContain('  Already up to date. No files changed.');
    expect(output).not.toContain('Modified:');
    expect(output).not.toContain('Created:');
    expect(snapshot(p)).toEqual(before);
    expect(keptCopies(p)).toEqual(copies);
    expect(section.text).toContain('Already up to date. No files changed.');
  });

  it('status names each part that differs, each with the command the section names, and shows them installed after it', () => {
    const p = sampleProject();
    changeSettings(p, s => {
      delete s.hooks.UserPromptSubmit;
    });
    const action = `${TOOL} ${namedCommand(section).join(' ')}`;
    const rows = [
      `Claude Code guard script differs from the one ${TOOL} ${version} writes: ${GUARD}`,
      'Output check hook not installed',
      'Prompt check not installed (a credential in a prompt is sent, then redacted)',
    ];

    const before = start(confirmingCommand(section), p);
    for (const label of rows) {
      expect(before, label).toMatch(warningRow(label, action));
      expect(sectionText(), label).toContain(`⚠ ${label}`);
    }
    expect(before).not.toContain('✓ Claude Code hook installed');
    expect(section.text).toContain(`→ ${action}`);

    runNamed(p);

    const after = start(confirmingCommand(section), p);
    for (const label of ['Claude Code hook installed', 'Output check hook installed (PostToolUse)', 'Prompt check installed']) {
      expect(after, label).toMatch(new RegExp(`^  ✓ ${escapeRe(label)}`, 'm'));
      expect(section.text, label).toContain(`\`✓ ${label}\``);
    }
    expect(after).not.toContain('differs from');
    for (const label of rows) expect(after, label).not.toContain(label);
  });

  it('status says when the copy a Stop hook or prompt check names is gone, and init from the current copy puts both right', () => {
    const p = setUp();
    const gone = path.join(root, 'deleted-copy', 'dist', 'cli.js');
    changeSettings(p, s => {
      for (const event of ['Stop', 'UserPromptSubmit']) {
        const entry = s.hooks[event][0].hooks[0];
        entry.command = entry.command.split(CLI_PATH).join(gone);
      }
    });
    const rows = [
      'Stop hook installed, target missing (transcripts unredacted)',
      'Prompt check installed, target missing (a credential in a prompt is sent and is not redacted)',
    ];

    const before = start(confirmingCommand(section), p);
    for (const label of rows) {
      // The row, its action, and the path of the missing copy on the line under it.
      expect(before, label).toMatch(new RegExp(`^  ⚠ ${escapeRe(label)} +→ npx ${TOOL} init\\n {4}${escapeRe(gone)}$`, 'm'));
      expect(section.text, label).toMatch(new RegExp(`^  ⚠ ${escapeRe(label)} +→ npx ${TOOL} init$`, 'm'));
    }

    runNamed(p);

    const after = start(confirmingCommand(section), p);
    expect(after).not.toContain('target missing');
    expect(after).toMatch(/^  ✓ Stop hook installed \(transcript redaction\)$/m);
    expect(after).toMatch(/^  ✓ Prompt check installed /m);
  });

  it('verify and doctor print nothing about an older guard, and the section says so', () => {
    const p = setUp();
    fs.writeFileSync(at(p, GUARD), OLDER_GUARD);
    fs.rmSync(at(p, OUTPUT_CHECK));
    // `status` does report this project, so a silent command below is silent by its own design.
    expect(start(['status'], p)).toContain('guard script differs');

    for (const command of ['verify', 'doctor']) {
      const { status, output } = run(CLI_PATH, [command], p);
      expect(status, `${command}:\n${output}`).not.toBeNull();
      expect(output.trim(), command).not.toBe('');
      for (const word of ['secretless-guard', 'secretless-output-check', 'differs from', 'guard script', 'Output check']) {
        expect(output, `${command} prints "${word}"`).not.toContain(word);
      }
    }
    expect(section.text).toContain('`verify` does not compare the hook scripts');
    expect(section.text).toContain('`doctor` does not read the hook scripts either');
    expect(bytes(p, GUARD).toString('utf-8'), 'neither command wrote the guard').toBe(OLDER_GUARD);
  });

  // -------------------------------------------------------------------------
  // The reading of the page
  // -------------------------------------------------------------------------

  it('a page without the section, or with another command in its first block, fails by name', () => {
    expect(() => afterUpgrading(page.replace(`${HEADING}\n`, '## Newer versions\n'))).toThrow(/no "## After upgrading" section/);
    // A heading inside a fenced block is not the section.
    expect(() => afterUpgrading(`# Install\n\n\`\`\`\n${HEADING}\n\`\`\`\n`)).toThrow(/no "## After upgrading" section/);

    const withFirst = (line: string): Section => afterUpgrading(`${HEADING}\n\n\`\`\`bash\n${line}\n\`\`\`\n\n## Uninstall\n\n\`\`\`bash\n${TOOL} init\n\`\`\`\n`);
    expect(namedCommand(withFirst(`${TOOL} status   # a note`))).toEqual(['status']);
    expect(() => namedCommand(withFirst(`npx ${TOOL}@latest init`))).toThrow(/runs nothing else/);
    expect(() => namedCommand(withFirst(`${TOOL} init && rm -rf "$HOME"`))).toThrow(/runs nothing else/);
    expect(() => namedCommand(withFirst(`${TOOL} init\n${TOOL} status`))).toThrow(/2 command lines, not one/);
    expect(() => namedCommand(afterUpgrading(`${HEADING}\n\nNo command here.\n`))).toThrow(/no command lines, not one/);
    // A block of the next section is not read as this section's.
    expect(withFirst(`${TOOL} init`).commands).toHaveLength(1);
  });
});
