import { afterAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { builtCli, walkEnv } from './readme-walk.test-support';

/**
 * llm-instructions.md at the root names, under "Running secretless-ai for a
 * user", the commands a coding assistant runs when it sets up or uses the tool
 * for someone. The page is followed literally, so a command or a flag on it
 * that the tool does not have is typed as written and refused.
 *
 * This test takes every `secretless-ai ...` command the page writes in a code
 * span or a fenced block and holds it to the help of the built CLI of this
 * checkout: `<command> --help` is started for each command the page names, and
 * the command, its subcommand and every flag written with it must be in what
 * that prints. No list of commands or flags is kept here. A failure names the
 * line of the page and the command or flag the help does not have.
 *
 * Only `--help` is ever started, which the CLI answers before it dispatches a
 * command, so nothing the page names is run. Each start has an environment
 * built from nothing (readme-walk.test-support.ts): a temporary HOME, the OS
 * keychain and telemetry off. src/scan-egress.preload.cjs is loaded into it and
 * refuses every connection that is not to this machine; a start that tried to
 * open any connection fails the test.
 *
 * Asserted elsewhere, and not repeated here:
 *   - the paths and npm scripts the page names: src/llm-instructions-drift.test.ts;
 *   - the commands of README.md and the pages under docs/: src/docs-commands.test.ts.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const GUIDE = 'llm-instructions.md';
const HEADING = '## Running secretless-ai for a user';
const PRELOAD = path.join(__dirname, 'scan-egress.preload.cjs');
const HELP_TIMEOUT_MS = 30_000;

const FENCE = /^\s*(```|~~~)/;
/** A flag as help and a page write it: `--only`, `-h`. Not the dash inside `azure-kv` or `<key=value>`. */
const FLAG = /(?<![\w<=-])--?[A-Za-z][\w-]*/g;

interface Invocation {
  line: number;
  /** The words after `secretless-ai`, up to a bare `--`, a redirect, a shell operator or a comment. */
  words: string[];
}

/**
 * Every invocation of the tool in a line of code. A line is cut at its comment
 * and split at shell operators; a part that starts npm (`npm install -g
 * secretless-ai`) names the package, not a command of it. The brackets of an
 * optional word (`[--json]`) are dropped.
 */
function invocationsIn(code: string): string[][] {
  const out: string[][] = [];
  for (const part of code.replace(/(^|\s)#.*$/, '').split(/&&|\|\||[|;]/)) {
    const m = part.match(/(?:^|[\s$(])secretless-ai(?:@[\w.-]+)?[ \t]+(\S.*)$/);
    if (!m || /^\s*\$?\s*npm\s/.test(part)) continue;
    const words = m[1].trim().split(/\s+/).map(w => w.replace(/^\[+|\]+$/g, '')).filter(Boolean);
    const end = words.findIndex(w => w === '--' || /^\d?>/.test(w));
    out.push(end === -1 ? words : words.slice(0, end));
  }
  return out;
}

/** Every invocation the page writes: the whole line inside a fenced block, each code span outside one. */
function invocations(text: string): Invocation[] {
  const out: Invocation[] = [];
  let inFence = false;
  text.split('\n').forEach((raw, i) => {
    if (FENCE.test(raw)) { inFence = !inFence; return; }
    const code = inFence ? [raw] : [...raw.matchAll(/`([^`]+)`/g)].map(m => m[1]);
    for (const snippet of code) {
      for (const words of invocationsIn(snippet)) if (words.length > 0) out.push({ line: i + 1, words });
    }
  });
  return out;
}

interface Help {
  /** The words after the command on each usage line of its help. */
  usage: string[][];
  /** Each flag of the Options block, and whether it takes a value. */
  options: Map<string, boolean>;
}

/**
 * What a help text says of `verb`: its usage lines (`npx secretless-ai secret
 * list [--long]`), without the description the top-level help puts two spaces
 * after one, and the entries of its Options block. With no verb, the Options
 * block alone.
 */
function readHelp(text: string, verb?: string): Help {
  const usage: string[][] = [];
  const options = new Map<string, boolean>();
  let inOptions = false;
  for (const line of text.split('\n')) {
    const m = line.match(/^\s*(?:npx\s+)?secretless-ai\s+(\S+)(.*)$/);
    if (m && m[1] === verb) usage.push(m[2].split(/\s{2,}/)[0].trim().split(/\s+/).filter(Boolean));
    if (/^\s*Options:\s*$/.test(line)) { inOptions = true; continue; }
    if (line.trim() === '') inOptions = false;
    if (!inOptions) continue;
    // `--only KEY1,KEY2   Inject only ...`: the entry is what stands before the description.
    const entry = line.trim().split(/\s{2,}/)[0];
    if (!entry.startsWith('-')) continue;
    const takesValue = /\s/.test(entry.replace(/,\s+/g, ','));
    for (const flag of entry.match(FLAG) ?? []) options.set(flag, takesValue);
  }
  return { usage, options };
}

const flagsOf = (usageLines: string[][]): string[] => usageLines.flatMap(words => words.join(' ').match(FLAG) ?? []);

/**
 * One line for each command, subcommand or flag the page writes that the help
 * does not have. `helpOf` gives the help the CLI prints for a command, or its
 * top-level help when called with none.
 */
function problems(text: string, helpOf: (verb?: string) => string): string[] {
  const out: string[] = [];
  for (const { line, words } of invocations(text)) {
    const at = `${GUIDE}:${line}: \`secretless-ai ${words.join(' ')}\``;
    // `secretless-ai <command>` stands for any command and names none.
    if (/^<[^<>]+>$/.test(words[0])) continue;
    const verb = words[0].startsWith('-') ? undefined : words[0];
    const help = readHelp(helpOf(verb), verb);
    if (verb !== undefined && help.usage.length === 0) {
      out.push(`${at}: the built CLI has no command \`${verb}\``);
      continue;
    }
    const args = verb === undefined ? words : words.slice(1);
    let name = verb === undefined ? 'secretless-ai' : `secretless-ai ${verb}`;
    let known = new Set([...help.options.keys(), ...flagsOf(help.usage)]);

    // A command whose usage lines each start with a word (`secret set`,
    // `secret list`) takes a subcommand. One whose usage has a placeholder
    // there (`scan [dir]`, `import <file>`) takes a word of the user's.
    const first = help.usage.map(words => words[0]).filter(word => word !== undefined);
    const subcommands = first.filter(word => /^[a-z][a-z-]*$/.test(word));
    const takesOwnWord = first.some(word => /^(<|\[[^-])/.test(word));
    const subcommand = args.find((word, i) =>
      !word.startsWith('-') && !(i > 0 && help.options.get(args[i - 1]) === true));
    if (subcommands.length > 0 && !takesOwnWord && subcommand !== undefined) {
      if (!subcommands.includes(subcommand)) {
        out.push(`${at}: the built CLI has no command \`${verb} ${subcommand}\` (its help names: ${[...new Set(subcommands)].join(', ')})`);
        continue;
      }
      // The flags its own usage lines name, and those of the Options block
      // that no usage line gives to one subcommand, such as `--help`.
      const named = new Set(flagsOf(help.usage));
      known = new Set([
        ...flagsOf(help.usage.filter(words => words[0] === subcommand)),
        ...[...help.options.keys()].filter(flag => !named.has(flag)),
      ]);
      name += ` ${subcommand}`;
    }

    for (const word of args) {
      const flag = word.split('=')[0];
      if (!flag.startsWith('-') || known.has(flag)) continue;
      out.push(`${at}: \`${flag}\` is not a flag of \`${name}\` (its help names: ${[...known].sort().join(', ')})`);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// The help of the built CLI
// ---------------------------------------------------------------------------

const made: string[] = [];
afterAll(() => { for (const dir of made) fs.rmSync(dir, { recursive: true, force: true }); });

/**
 * Starts `secretless-ai [verb] --help` once for each verb and keeps what it
 * printed. Throws when the start did not load the preload, or tried to open a
 * connection of any kind.
 */
function builtHelp(): (verb?: string) => string {
  const cli = builtCli();
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'llm-instructions-commands-')));
  made.push(root);
  const dirs = { project: path.join(root, 'project'), home: path.join(root, 'home'), scratch: path.join(root, 'scratch') };
  for (const dir of Object.values(dirs)) fs.mkdirSync(dir);
  const egressLog = path.join(dirs.scratch, 'egress.jsonl');
  const env: NodeJS.ProcessEnv = {
    ...walkEnv(dirs),
    NODE_OPTIONS: `--require "${PRELOAD.replace(/["\\]/g, '\\$&')}"`,
    SCAN_EGRESS_LOG: egressLog,
  };
  const kept = new Map<string, string>();

  return (verb) => {
    const key = verb ?? '';
    const before = kept.get(key);
    if (before !== undefined) return before;
    fs.rmSync(egressLog, { force: true });
    const run = spawnSync(process.execPath, [cli, ...(verb === undefined ? [] : [verb]), '--help'], {
      cwd: dirs.project, env, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: HELP_TIMEOUT_MS,
    });
    if (run.error) throw run.error;
    const egress = fs.existsSync(egressLog)
      ? fs.readFileSync(egressLog, 'utf-8').split('\n').filter(Boolean).map(entry => (JSON.parse(entry) as { kind: string }).kind)
      : [];
    if (!egress.includes('loaded') || egress.some(kind => kind !== 'loaded')) {
      throw new Error(`\`${key} --help\` was to open no connection; the preload recorded: ${egress.join(', ') || 'nothing, so it was not loaded'}`);
    }
    const help = run.stdout + run.stderr;
    kept.set(key, help);
    return help;
  };
}

const guide = (): string => fs.readFileSync(path.join(REPO_ROOT, GUIDE), 'utf-8');

/** The lines under HEADING, up to the next heading of its level. */
function sectionOf(text: string): string | undefined {
  const lines = text.split('\n');
  const start = lines.indexOf(HEADING);
  if (start === -1) return undefined;
  const length = lines.slice(start + 1).findIndex(line => /^##? /.test(line));
  return lines.slice(start + 1, length === -1 ? undefined : start + 1 + length).join('\n');
}

describe('llm-instructions.md names commands the built CLI has', () => {
  const helpOf = builtHelp();

  it(`has the heading \`${HEADING}\`, with the commands an assistant runs under it`, () => {
    const section = sectionOf(guide());
    expect(section, `${GUIDE} has no line that reads exactly \`${HEADING}\``).toBeDefined();
    expect(invocations(section ?? '').map(({ words }) => words.join(' '))).toEqual(expect.arrayContaining([
      'init', 'verify', 'status', 'scan', 'secret set NAME', 'secret set NAME --from-clipboard',
      'import .env', 'secret list', 'run --only NAME',
    ]));
  });

  it('every `secretless-ai` command it writes, with each flag, is in the help of the built CLI', () => {
    expect(
      problems(guide(), helpOf),
      `Correct the line of ${GUIDE} to a command and flags that \`secretless-ai <command> --help\` prints.`,
    ).toEqual([]);
  });

  describe('what the check reads from a page', () => {
    const page = [
      '# A page',                                                                         // 1
      '',                                                                                 // 2
      'Run `npx secretless-ai scan --json`, then `secretless-ai no-such-command --json`.', // 3
      '```bash',                                                                          // 4
      'npx secretless-ai secret list --no-such-flag   # a comment naming `--not-read`',   // 5
      'npx secretless-ai secret no-such-subcommand NAME',                                 // 6
      'npx secretless-ai secret list --from-clipboard',                                   // 7
      'npx secretless-ai run --only=NAME --no-such-flag -- node app.js --of-the-child',   // 8
      'npm install -g secretless-ai && secretless-ai --no-such-option',                   // 9
      'npx secretless-ai secret --profile work list --long && npx secretless-ai --help',  // 10
      '```',                                                                              // 11
      'Outside code, secretless-ai no-such-word is a sentence; `secretless-ai <command>` names none.', // 12
    ].join('\n');

    it('reports a command, a subcommand and a flag the help does not have, each with its line, and nothing else', () => {
      expect(problems(page, helpOf).map(problem => problem.replace(/ \(its help names: .*\)$/, ''))).toEqual([
        `${GUIDE}:3: \`secretless-ai no-such-command --json\`: the built CLI has no command \`no-such-command\``,
        `${GUIDE}:5: \`secretless-ai secret list --no-such-flag\`: \`--no-such-flag\` is not a flag of \`secretless-ai secret list\``,
        `${GUIDE}:6: \`secretless-ai secret no-such-subcommand NAME\`: the built CLI has no command \`secret no-such-subcommand\``,
        `${GUIDE}:7: \`secretless-ai secret list --from-clipboard\`: \`--from-clipboard\` is not a flag of \`secretless-ai secret list\``,
        `${GUIDE}:8: \`secretless-ai run --only=NAME --no-such-flag\`: \`--no-such-flag\` is not a flag of \`secretless-ai run\``,
        `${GUIDE}:9: \`secretless-ai --no-such-option\`: \`--no-such-option\` is not a flag of \`secretless-ai\``,
      ]);
    });

    it('names the flags the help has beside one it does not', () => {
      const [problem] = problems('`secretless-ai status --no-such-flag`', helpOf);
      expect(problem).toMatch(/\(its help names: .*--json.*\)$/);
    });

    it('finds the section by its exact heading, and ends it at the next heading', () => {
      expect(sectionOf('# A page\n\n## Running secretless-ai\n\n`secretless-ai init`\n')).toBeUndefined();
      expect(sectionOf(`${HEADING}\n\n\`secretless-ai init\`\n\n## Next\n\n\`secretless-ai scan\`\n`)).toBe('\n`secretless-ai init`\n');
    });
  });
});
