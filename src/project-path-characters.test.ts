// What the built CLI sets up in a project folder whose name holds characters a
// shell treats specially, such as `My Projects` or `Sam's code`, and whether
// every hook `init` registers there works when it is run as registered.
//
// A path left unquoted on that route leaves the project unguarded, or refuses
// every tool call, while `init` still reports success. So each hook command is
// taken from the .claude/settings.json that `init` wrote and handed to `sh -c`
// with the project as the working directory, as Claude Code does, which also
// sets CLAUDE_PROJECT_DIR. The script files are never run by a path this test
// works out for itself.
//
// Not repeated here: src/hook-prefix.test.ts holds the hook commands of a CLI
// copy that is gone, and src/printed-command.test.ts a CLI copy below a folder
// with an apostrophe. Both are about where the CLI is, not the project.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { CLI_PATH, githubToken, leaksRun, makeSandbox, removeSandbox, runCli, write, type Run, type Sandbox } from './mcp-env-secret.test-support';

// Made when the test runs, so no file holds one whole. None is a credential.
const IN_SOURCE = githubToken(5429);
const IN_ENV = githubToken(95429);
const IN_SESSION = githubToken(195429);

/** One folder name per character, so the case that fails names it. */
const FOLDERS: ReadonlyArray<readonly [holds: string, name: string]> = [
  ['a space', 'My Projects'],
  ['an apostrophe', "Sam's-code"],
  ['parentheses', 'code(copy)'],
  ['a non-ASCII letter', 'caf\u00e9'],
  ['all of them together', "Sam's caf\u00e9 (copy)"],
];

/** A stack-trace line. */
const STACK_LINE = /^[ \t]+at /m;

/** What a shell, or a program it started, says of a path that was split or not found. */
const SHELL_ERROR = /No such file or directory|not found|syntax error|unexpected (?:EOF|token)|unterminated|Permission denied|not a directory|cannot (?:open|execute)/i;

const README = fs.readFileSync(path.resolve(__dirname, '..', 'README.md'), 'utf-8');

/** The paths listed under the first `Created:` of `text`, as paths from the project. */
function createdEntries(text: string): string[] {
  const lines = text.split('\n');
  const start = lines.findIndex((line) => line.trim() === 'Created:');
  if (start < 0) return [];
  const entries: string[] = [];
  for (const line of lines.slice(start + 1)) {
    const entry = /^\s*\+ (\S+)/.exec(line);
    if (!entry) break;
    entries.push(entry[1]);
  }
  return entries;
}

interface HookRun {
  status: number | null;
  stdout: string;
  stderr: string;
}

const describeIfBuilt = fs.existsSync(CLI_PATH) && process.platform !== 'win32' ? describe : describe.skip;

describeIfBuilt('the built CLI in a project folder whose name holds', () => {
  let sb: Sandbox;

  beforeEach(() => {
    sb = makeSandbox();
    const temp = path.join(sb.root, 'temp');
    fs.mkdirSync(temp);
    sb.env.TMPDIR = temp;
    // `verify` exits 0 only where it finds a key in the environment.
    sb.env.GITHUB_TOKEN = IN_ENV;
  });

  afterEach(() => {
    removeSandbox(sb);
  });

  /** No stack-trace line, and none of the made-up values. */
  function expectClean(out: string, step: string): void {
    expect(leaksRun(out, [IN_SOURCE, IN_ENV, IN_SESSION], 12), `${step}: a made-up value, or 12 characters of one, is in the output`).toBe(false);
    expect(out, step).not.toMatch(STACK_LINE);
  }

  function cli(args: string[], cwd?: string): Run {
    const ran = runCli(sb, args, cwd);
    expectClean(ran.out, args[0]);
    return ran;
  }

  /** The commands registered for each event in the project's settings. */
  function registeredHooks(): Record<string, string[]> {
    const settings = JSON.parse(fs.readFileSync(path.join(sb.project, '.claude', 'settings.json'), 'utf-8'));
    const events = settings.hooks as Record<string, Array<{ hooks: Array<{ command: string }> }>>;
    return Object.fromEntries(Object.entries(events).map(([event, groups]) =>
      [event, groups.flatMap((group) => group.hooks.map((hook) => hook.command))]));
  }

  /** One hook command, run exactly as registered, with the hook input on stdin. */
  function runHook(command: string, input: Record<string, unknown>): HookRun {
    const r = spawnSync('/bin/sh', ['-c', command], {
      input: JSON.stringify({ cwd: sb.project, ...input }),
      cwd: sb.project,
      env: { ...sb.env, CLAUDE_PROJECT_DIR: sb.project },
      encoding: 'utf-8',
      timeout: 60_000,
    });
    const ran = { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
    expectClean(ran.stdout + ran.stderr, command);
    expect(ran.stderr, command).not.toMatch(SHELL_ERROR);
    return ran;
  }

  /** The guard refuses a request by a `deny` on stdout, and allows one by saying nothing. Both exit 0. */
  function holdGuard(command: string): void {
    const ask = (tool: string, toolInput: Record<string, string>): HookRun =>
      runHook(command, { hook_event_name: 'PreToolUse', tool_name: tool, tool_input: toolInput });
    // Claude Code hands over the whole path, which holds the folder's name.
    const secret = path.join(sb.project, '.env');
    const harmless = path.join(sb.project, 'notes.txt');

    for (const [tool, toolInput] of [
      ['Read', { file_path: secret }],
      ['Read', { file_path: '.env' }],
      ['Bash', { command: 'cat .env' }],
    ] as const) {
      const shown = `${tool} ${JSON.stringify(toolInput)}`;
      const ran = ask(tool, toolInput);
      expect(ran.stderr, shown).toBe('');
      expect(ran.status, shown).toBe(0);
      expect(ran.stdout, `${shown} was not refused`).not.toBe('');
      const decision = JSON.parse(ran.stdout).hookSpecificOutput;
      expect(decision.permissionDecision, shown).toBe('deny');
      expect(decision.permissionDecisionReason, shown).toMatch(/^Secretless: blocked /);
    }

    for (const [tool, toolInput] of [
      ['Read', { file_path: harmless }],
      ['Read', { file_path: 'notes.txt' }],
      ['Bash', { command: 'cat notes.txt' }],
    ] as const) {
      expect(ask(tool, toolInput), `${tool} ${JSON.stringify(toolInput)}`).toEqual({ status: 0, stdout: '', stderr: '' });
    }
  }

  /** The output check warns of a credential in what a command printed, and is silent on other output. */
  function holdOutputCheck(command: string): void {
    const ask = (stdout: string): HookRun => runHook(command, {
      hook_event_name: 'PostToolUse',
      tool_name: 'Bash',
      tool_input: { command: 'node print.js' },
      tool_response: { stdout, stderr: '', interrupted: false },
    });

    const warned = ask(`token ${IN_SESSION}\n`);
    expect(warned.stderr).toBe('');
    expect(warned.status).toBe(0);
    expect(warned.stdout, 'the output check said nothing of a credential').toContain('GitHub Token');
    expect(ask('two files\n')).toEqual({ status: 0, stdout: '', stderr: '' });
  }

  /** The prompt check refuses a prompt that holds a credential, by exit 2, and is silent on another. */
  function holdPromptCheck(command: string): void {
    const ask = (prompt: string): HookRun => runHook(command, { hook_event_name: 'UserPromptSubmit', prompt });

    const refused = ask(`deploy with ${IN_SESSION}`);
    expect(refused.status, refused.stderr).toBe(2);
    expect(JSON.parse(refused.stdout).decision).toBe('block');
    expect(ask('read the notes')).toEqual({ status: 0, stdout: '', stderr: '' });
  }

  /** The Stop hook takes a credential out of the last session's transcript. */
  function holdTranscriptCleaner(command: string): void {
    const sessions = path.join(sb.home, '.claude', 'projects', sb.project.replace(/[^A-Za-z0-9]/g, '-'));
    const line = JSON.stringify({ type: 'user', message: { role: 'user', content: `deploy with ${IN_SESSION}` } });
    const transcript = write(sessions, 'session.jsonl', `${line}\n`);

    const ran = runHook(command, { hook_event_name: 'Stop', transcript_path: transcript });

    expect(ran.status, ran.stderr).toBe(0);
    expect(ran.stderr).toBe('');
    const after = fs.readFileSync(transcript, 'utf-8');
    expect(after).toContain('deploy with');
    expect(after.includes(IN_SESSION), 'the transcript still holds the made-up value').toBe(false);
  }

  const HOLDS: Record<string, (command: string) => void> = {
    PreToolUse: holdGuard,
    PostToolUse: holdOutputCheck,
    UserPromptSubmit: holdPromptCheck,
    Stop: holdTranscriptCleaner,
  };

  it.each(FOLDERS)('%s (%s): init, verify, status, every registered hook and scan work there', (_holds, name) => {
    sb.project = path.join(sb.root, name);
    fs.mkdirSync(path.join(sb.project, '.claude'), { recursive: true });
    write(sb.project, '.env', 'EXAMPLE=placeholder\n');
    write(sb.project, 'notes.txt', 'nothing to hide\n');

    const init = cli(['init']);
    expect(init.code, init.out).toBe(0);
    expect(init.out).toMatch(/^\s*Configured: Claude Code\b/m);
    const promised = createdEntries(README);
    expect(promised, 'the README quick start lists the files init creates').toContain('.claude/settings.json');
    expect(createdEntries(init.out)).toEqual(promised);
    for (const entry of promised) expect(fs.existsSync(path.join(sb.project, entry)), entry).toBe(true);

    const verify = cli(['verify']);
    expect(verify.code, verify.out).toBe(0);
    expect(verify.out).toMatch(/files read:.*\.claude\/settings\.json/);

    const status = cli(['status']);
    expect(status.code, status.out).toBe(0);
    expect(status.out).toMatch(/^\s*Protected\b/m);

    const hooks = registeredHooks();
    // An event with no check here would go unrun, so a new one fails this line.
    expect(Object.keys(hooks).sort()).toEqual(Object.keys(HOLDS).sort());
    for (const [event, commands] of Object.entries(hooks)) {
      expect(commands.length, event).toBeGreaterThan(0);
      for (const command of commands) HOLDS[event](command);
    }

    // Below a second folder of the same name, so that a path shown from the
    // project holds the character too. From a folder the project is not below,
    // `scan` shows the whole path.
    const found = write(sb.project, `${name}/config.js`, `const token = "${IN_SOURCE}";\n`);
    for (const [args, cwd, shown] of [
      [['scan'], sb.project, `${name}/config.js:1`],
      [['scan', sb.project], sb.home, `${found}:1`],
    ] as const) {
      const scan = cli([...args], cwd);
      expect(scan.code, scan.out).toBe(1);
      expect(scan.out).toContain('1 credential found');
      expect(scan.out.split('\n').map((line) => line.replace(/^\s*│ /, ''))).toContain(shown);
    }
  });
});
