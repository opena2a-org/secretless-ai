#!/usr/bin/env node
/**
 * measure-guard-hook.mjs — what one call of the guard hook costs.
 *
 * A user's agent runs .claude/hooks/secretless-guard.sh before every command,
 * so its time per call is paid on every tool call. This script runs the hook
 * over src/fixtures/guard-corpus.txt and prints:
 *
 *   - calls: the commands of the corpus;
 *   - the median and the 95th percentile of the milliseconds one call takes,
 *     run one call at a time;
 *   - the child processes one call starts: the median, the 95th percentile,
 *     the largest, and the mean per program.
 *
 * Child processes are counted by a PATH folder, not by a tracing tool. The
 * folder holds one wrapper per program the hook may call. A wrapper appends
 * its name to the log of the call and then runs the real program. The count
 * does not depend on how busy the machine is, so the test in
 * src/guard-hook-process-count.test.ts holds it. The hook itself, and the
 * second start of itself for a command with a line continuation, are started
 * by path and are not counted; the programs that second start runs are.
 *
 * Times are taken in a pass of their own, on a PATH folder of plain links, so
 * the wrappers do not slow the calls that are timed.
 *
 * Usage:
 *   npm run build
 *   node scripts/measure-guard-hook.mjs [--no-python] [--limit N] [--every N]
 *                                       [--jobs N] [--counts-only] [--json]
 *                                       [--hook FILE]
 *
 *   --no-python    leave python3 off the PATH of the hook
 *   --limit N      the first N commands of the corpus only
 *   --every N      one command in N of the corpus, from the first on
 *   --jobs N       calls of the counting pass that run at once (default 1);
 *                  the timed pass always runs one call at a time
 *   --counts-only  skip the timed pass
 *   --json         print one JSON object, not text
 *   --hook FILE    measure this hook; by default init writes one into a new
 *                  project, from the build in dist/
 *
 * Nothing is sent anywhere, and no command of the corpus is run: the hook
 * only reads the text of each.
 */

import { execFile, execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CORPUS = path.join(ROOT, 'src', 'fixtures', 'guard-corpus.txt');

// The programs the hook calls. python3 is optional: the hook has a path
// without it.
const TOOLS = ['cat', 'cut', 'grep', 'head', 'sed', 'sort', 'tr', 'basename', 'readlink'];
const OPTIONAL_TOOLS = ['python3'];

function parseArgs(argv) {
  const opts = { python: true, limit: 0, every: 1, jobs: 1, countsOnly: false, json: false, hook: '' };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--no-python') opts.python = false;
    else if (arg === '--counts-only') opts.countsOnly = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--limit') opts.limit = positive(argv[++i], arg);
    else if (arg === '--every') opts.every = positive(argv[++i], arg);
    else if (arg === '--jobs') opts.jobs = positive(argv[++i], arg);
    else if (arg === '--hook') opts.hook = path.resolve(String(argv[++i] ?? ''));
    else throw new Error(`unknown argument ${arg}`);
  }
  return opts;
}

function positive(value, name) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1) throw new Error(`${name} takes a whole number above zero`);
  return n;
}

function readCorpus() {
  const commands = [];
  for (const line of fs.readFileSync(CORPUS, 'utf-8').split('\n')) {
    if (line === '' || line.startsWith('#')) continue;
    commands.push(line.startsWith('json:') ? JSON.parse(line.slice(5)) : line);
  }
  return commands;
}

function realPath(tool) {
  try {
    return execFileSync('/bin/sh', ['-c', `command -v ${tool}`], { encoding: 'utf-8' }).trim();
  } catch {
    return '';
  }
}

// A value between single quotes for /bin/sh.
function shellQuote(text) {
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

// Two PATH folders over the same programs: `plain` holds links, `counting`
// holds wrappers that write the program's name to $GUARD_COUNT_LOG first.
function toolFolders(base, withPython) {
  const plain = path.join(base, 'plain');
  const counting = path.join(base, 'counting');
  fs.mkdirSync(plain);
  fs.mkdirSync(counting);
  const tools = [];
  for (const tool of [...TOOLS, ...(withPython ? OPTIONAL_TOOLS : [])]) {
    const real = realPath(tool);
    if (!real) {
      if (OPTIONAL_TOOLS.includes(tool)) continue;
      throw new Error(`${tool} is not on PATH`);
    }
    tools.push(tool);
    fs.symlinkSync(real, path.join(plain, tool));
    fs.writeFileSync(
      path.join(counting, tool),
      `#!/bin/sh\necho ${tool} >> "$GUARD_COUNT_LOG"\nexec ${shellQuote(real)} "$@"\n`,
      { mode: 0o755 },
    );
  }
  return { plain, counting, tools };
}

function payload(command) {
  return JSON.stringify({ tool_name: 'Bash', tool_input: { command } });
}

// The value at the given share of a sorted list: the median at 0.5.
function quantile(sorted, share) {
  if (sorted.length === 0) return 0;
  return sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil(share * sorted.length) - 1))];
}

function timedPass(bash, hook, commands, env, cwd) {
  const ms = [];
  for (const command of commands) {
    const start = process.hrtime.bigint();
    spawnSync(bash, [hook], { input: payload(command), env, cwd, stdio: ['pipe', 'ignore', 'ignore'] });
    ms.push(Number(process.hrtime.bigint() - start) / 1e6);
  }
  ms.sort((a, b) => a - b);
  return { medianMs: round(quantile(ms, 0.5)), p95Ms: round(quantile(ms, 0.95)) };
}

function round(n) {
  return Math.round(n * 10) / 10;
}

function countOne(bash, hook, command, env, cwd, log) {
  return new Promise((resolve) => {
    const child = execFile(bash, [hook], { env: { ...env, GUARD_COUNT_LOG: log }, cwd, maxBuffer: 1 << 20 }, () => {
      let names = [];
      try {
        names = fs.readFileSync(log, 'utf-8').split('\n').filter(Boolean);
        fs.rmSync(log);
      } catch { /* the call started no program */ }
      resolve(names);
    });
    child.stdin.end(payload(command));
  });
}

async function countingPass(bash, hook, commands, env, cwd, logDir, jobs) {
  const perCall = new Array(commands.length);
  let next = 0;
  const worker = async () => {
    while (next < commands.length) {
      const i = next++;
      perCall[i] = await countOne(bash, hook, commands[i], env, cwd, path.join(logDir, `call-${i}.log`));
    }
  };
  await Promise.all(Array.from({ length: jobs }, worker));
  const totals = perCall.map((names) => names.length).sort((a, b) => a - b);
  const byProgram = {};
  for (const names of perCall) for (const name of names) byProgram[name] = (byProgram[name] ?? 0) + 1;
  const meanByProgram = {};
  for (const name of Object.keys(byProgram).sort()) {
    meanByProgram[name] = Math.round((byProgram[name] / commands.length) * 100) / 100;
  }
  return {
    medianChildren: quantile(totals, 0.5),
    p95Children: quantile(totals, 0.95),
    maxChildren: totals[totals.length - 1] ?? 0,
    meanChildrenByProgram: meanByProgram,
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const bash = realPath('bash');
  if (!bash) throw new Error('bash is not on PATH');
  let commands = readCorpus();
  if (opts.every > 1) commands = commands.filter((_, i) => i % opts.every === 0);
  if (opts.limit) commands = commands.slice(0, opts.limit);

  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-guard-measure-'));
  try {
    const project = path.join(base, 'project');
    fs.mkdirSync(project);
    let hook = opts.hook;
    if (!hook) {
      const built = path.join(ROOT, 'dist', 'init.js');
      if (!fs.existsSync(built)) throw new Error('dist/init.js is missing: run npm run build first');
      createRequire(import.meta.url)(built).init(project);
      hook = path.join(project, '.claude', 'hooks', 'secretless-guard.sh');
    }
    // The corpus names these two, as the verdict snapshot test sets them up.
    fs.writeFileSync(path.join(project, '.env'), 'EXAMPLE=placeholder\n');
    fs.symlinkSync('.env', path.join(project, 'env-link'));

    const folders = toolFolders(base, opts.python);
    const logDir = path.join(base, 'logs');
    fs.mkdirSync(logDir);

    const result = { calls: commands.length, python3: folders.tools.includes('python3') };
    if (!opts.countsOnly) {
      Object.assign(result, timedPass(bash, hook, commands, { PATH: folders.plain, HOME: project }, project));
    }
    Object.assign(
      result,
      await countingPass(bash, hook, commands, { PATH: folders.counting, HOME: project }, project, logDir, opts.jobs),
    );

    if (opts.json) {
      process.stdout.write(JSON.stringify(result) + '\n');
      return;
    }
    const lines = [
      `guard hook over the command corpus, ${result.python3 ? 'with' : 'without'} python3`,
      `  calls:                      ${result.calls}`,
    ];
    if (!opts.countsOnly) {
      lines.push(`  median ms per call:         ${result.medianMs}`);
      lines.push(`  95th percentile ms:         ${result.p95Ms}`);
    }
    lines.push(`  child processes per call:   median ${result.medianChildren}, 95th percentile ${result.p95Children}, most ${result.maxChildren}`);
    lines.push(`  mean per call, by program:  ${Object.entries(result.meanChildrenByProgram).map(([k, v]) => `${k} ${v}`).join(', ') || 'none'}`);
    process.stdout.write(lines.join('\n') + '\n');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

main().catch((err) => {
  process.stderr.write(`measure-guard-hook: ${err.message}\n`);
  process.exit(1);
});
