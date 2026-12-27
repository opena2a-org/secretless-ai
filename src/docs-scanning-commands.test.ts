import { afterAll, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fencedBlocks, normalize } from './docs-pages.test-support';
import { argvOf, pageCommands, start, unreadFences, walkEnv, walkProblems } from './readme-walk.test-support';
import type { PageCommand, Run, Table, WalkDirs } from './readme-walk.test-support';
import { MAX_LINE_SIZE } from './transcript';

/**
 * docs/scanning.md is where the README sends a reader for what `scan` covers
 * and what its exits mean, and nothing ran the commands the page shows:
 * readme-walk.test.ts holds README.md alone.
 *
 * This test reads docs/scanning.md as it is on the branch and takes every line
 * of a shell fence that invokes the tool (`npx secretless-ai ...` or
 * `secretless-ai ...`), without its `#` comment. Each command is run against
 * the built CLI, the bin package.json names started with node, twice: in an
 * empty project and in a project that holds a planted credential. Every run
 * has a project, a HOME and a configuration directory of its own, made for it
 * and removed after, with SECRETLESS_OS_KEYCHAIN and telemetry off, standard
 * input not a terminal, and a timeout. The reading of the page and the start
 * of the CLI are those of readme-walk.test-support.ts.
 *
 * No line is given to a shell, and nothing but the CLI is started. Two shell
 * forms the page uses are carried out by the test itself:
 *   - `COMMAND > FILE`: standard output is written to FILE in the project;
 *   - `COMMAND | jq '.a.b'`: standard output is read as JSON and the path taken.
 * The exit held is the tool's own, which is stricter than the shell's for a
 * pipe: a shell gives jq's.
 *
 * A command passes when it exits 0. It fails when:
 *   1. a command exits non-zero, or is not run, and the tables do not list it;
 *   2. a table lists a command the page no longer holds;
 *   3. an entry of EXITS exits 0, or with another code than the one it gives.
 * So the tables can only shrink as the page and the tool are mended.
 *
 * The exit of a command says little by itself, so the page also says what the
 * exit of `clean --dry-run` means, and DRY_RUN_CASES holds that to the tool:
 * each case lays transcripts out, runs the page's own command on them, and
 * names the words of the page that state the exit and the output it met. What
 * a dry run does after it found a credential turns on two things in HOME, the
 * configured store and the profiles, so those are not cases picked by hand:
 * STORE_PAIRS runs every state of the one with every state of the other. A
 * case where the tool is the one that is wrong is listed in KNOWN_DEFECTS.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/scanning.md';
const COMMAND_TIMEOUT_MS = 30_000;

/** The project a command is run in. */
type Scene = 'empty' | 'planted';
const SCENES: Scene[] = ['empty', 'planted'];

/**
 * The commands of the page that are never started: one that would open a
 * network connection, need an account or a hosted service, or keep running,
 * or that only a shell could run. An entry is the command as the page writes
 * it, without its comment. The page holds none today.
 */
const NOT_RUN: { command: string; reason: string }[] = [];

/**
 * The commands of the page that do not exit 0 in one of the two projects,
 * with the exit the page states for that case. An entry is the command as the
 * page writes it, without its comment, and its reason is one line.
 */
const EXITS: { command: string; project: Scene; exit: number; reason: string }[] = [
  {
    command: 'npx secretless-ai clean --dry-run --path ./transcripts',
    project: 'empty',
    exit: 1,
    reason: 'An empty project has no ./transcripts, and the page gives exit 1 for a --path that is not there.',
  },
  {
    command: "npx secretless-ai scan --json | jq '.summary'",
    project: 'planted',
    exit: 1,
    reason: 'The planted project holds a credential in .env, and the page gives exit 1 for a scan that finds one.',
  },
  {
    command: 'npx secretless-ai scan --format sarif > secretless.sarif',
    project: 'planted',
    exit: 1,
    reason: 'The planted project holds a credential in .env, and the page says the SARIF exit is the one --json gives.',
  },
];

/**
 * The commands of the page the tool is wrong about, each with one line on what
 * happens. The page is left to say what a reader meets, the tool is not mended
 * here, and the case of DRY_RUN_CASES or STORE_PAIRS an entry names fails once
 * the tool is.
 */
const KNOWN_DEFECTS: { command: string; defect: string; case: string }[] = [
  {
    command: 'npx secretless-ai clean --dry-run --path ./transcripts',
    defect: 'A .jsonl line that is not valid JSON is skipped without a `Not read:` line, and the run prints `Transcripts are clean` at exit 0.',
    case: 'a line that is not valid JSON',
  },
  {
    command: 'npx secretless-ai clean --dry-run --path ./transcripts',
    defect: 'The name of a field in a .jsonl line is skipped without a `Not read:` line, so over a credential written as one the run prints `Transcripts are clean` at exit 0.',
    case: 'a credential as the name of a field',
  },
  {
    command: 'npx secretless-ai clean --dry-run --path ./transcripts',
    defect: 'With a profile defined, a configured backend this version does not implement gets a `Verify:` line that gives `secretless-ai secret list --profile NAME`, which does not read that store, and no `Fix:` line; with no profile its `Fix:` line gives `secretless-ai backend set local`.',
    case: 'a configured backend this version does not implement, with a profile on the local backend',
  },
];

/** The bin package.json names for the tool, as an absolute path. */
function builtCli(): string {
  const { bin } = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')) as { bin: Record<string, string> };
  const cli = path.resolve(REPO_ROOT, bin['secretless-ai']);
  // A walk skipped for want of a build would pass with nothing run.
  if (!fs.existsSync(cli)) throw new Error(`${bin['secretless-ai']} is not built: run \`npm run build\` first`);
  return cli;
}

const made: string[] = [];

afterAll(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function tempDir(name: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `slscan-${name}-`));
  made.push(dir);
  return dir;
}

// ---------------------------------------------------------------------------
// The two projects
// ---------------------------------------------------------------------------

/**
 * A value an Anthropic key pattern matches, joined here at run time: no file
 * of the tree holds it whole, and it is the key of no account.
 */
const plantedValue = (): string => [['sk', 'ant', 'api03'].join('-'), 'aB3dE5gH7jK9mN1pQ'.repeat(5), 'AA'].join('-');

/** One line of a `.jsonl` transcript: a user message that says `text`, with `more` beside it. */
const transcriptLine = (text: string, more: Record<string, unknown> = {}): string => (
  `${JSON.stringify({ type: 'user', message: { role: 'user', content: text }, ...more })}\n`
);

/** The files of the planted project, by path: what `scan` reads and what `clean --path ./transcripts` reads. */
function plantedFiles(): Record<string, string> {
  const value = plantedValue();
  return {
    '.env': `ANTHROPIC_API_KEY=${value}\n`,
    'transcripts/session.jsonl': transcriptLine(`the key is ${value}`),
  };
}

/** Write `files`, given by path under `root`, with the directories they need. */
function write(root: string, files: Record<string, string>): void {
  for (const [file, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), content);
  }
}

/** A fresh project of `scene`, a second directory for HOME, and one for the run's own files. */
function freshDirs(scene: Scene): WalkDirs {
  const dirs = { project: tempDir('project'), home: tempDir('home'), scratch: tempDir('scratch') };
  if (scene === 'planted') write(dirs.project, plantedFiles());
  return dirs;
}

// ---------------------------------------------------------------------------
// What the exit of `clean --dry-run` says
// ---------------------------------------------------------------------------

/** The line cap as the page writes it. */
const LINE_CAP = MAX_LINE_SIZE.toLocaleString('en-US');

/**
 * One state of ./transcripts a dry run can meet, with the exit and the output
 * the tool gives for it and the words of the page that say so.
 */
interface DryRunCase {
  name: string;
  /** Lay the case out. `value` is the planted credential. */
  lay: (dirs: WalkDirs, value: string) => void;
  exit: number;
  prints: RegExp[];
  omits?: RegExp[];
  /** Words of docs/scanning.md, in the paragraphs under the command, that state the case. */
  page: string[];
  /** A case the user this test runs as cannot lay out. */
  skip?: boolean;
}

const FOUND_ONE = /Found:\s+1 credential\(s\) in 1 file\(s\)/;
const withKey = (value: string): string => transcriptLine(`the key is ${value}`);
/** A line over the length cap that holds `value`. */
const longLine = (value: string): string => transcriptLine(`the key is ${value} ${'x'.repeat(MAX_LINE_SIZE)}`);
/** A line whose tool result is an object that has `value` as the name of a field. */
const asFieldName = (value: string): string => transcriptLine('nothing here', { toolUseResult: { owners: { [value]: 'ci' } } });

/** Under HOME: a file where the local backend keeps its store, of bytes no key of it decrypts. */
const UNDECRYPTABLE_STORE = { '.secretless-ai/store/secrets.enc': 'not a store '.repeat(8) };

const DRY_RUN_CASES: DryRunCase[] = [
  {
    name: 'a credential on a line that is read',
    lay: (dirs, value) => write(dirs.project, { 'transcripts/session.jsonl': withKey(value) }),
    exit: 0,
    prints: [/session\.jsonl\n\s+Line 1:/, FOUND_ONE],
    omits: [/Not read:/, /Not checked:/],
    page: ['Finding a credential does not set the exit', 'counts it on the `Found:` line'],
  },
  {
    name: 'no credential',
    lay: dirs => write(dirs.project, { 'transcripts/session.jsonl': transcriptLine('nothing here') }),
    exit: 0,
    prints: [/No credentials found\. Transcripts are clean\./],
    omits: [/Found:/, /Not read:/],
    page: ['Finding a credential does not set the exit'],
  },
  {
    name: 'a credential on a line over the length cap',
    lay: (dirs, value) => write(dirs.project, {
      'transcripts/session.jsonl': transcriptLine(`the key is ${value} ${'x'.repeat(MAX_LINE_SIZE)}`),
    }),
    exit: 0,
    prints: [
      new RegExp(`Not read: 1 line longer than ${MAX_LINE_SIZE} characters in 1 file`),
      /session\.jsonl {2}line 1\n/,
      /No credentials found in the lines that were read\./,
    ],
    omits: [/Found:/, /Transcripts are clean/],
    page: [
      'Exit 0 does not say that every line was read',
      `a line longer than ${LINE_CAP} characters is not scanned, without changing the exit`,
      '`Not read:` gives the number of such lines and the number of files that hold them',
    ],
  },
  {
    name: 'eleven lines over the length cap in one file',
    lay: (dirs, value) => write(dirs.project, { 'transcripts/session.jsonl': longLine(value).repeat(11) }),
    exit: 0,
    prints: [
      new RegExp(`Not read: 11 lines longer than ${MAX_LINE_SIZE} characters in 1 file, `),
      /session\.jsonl {2}lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, … and 1 more\n/,
    ],
    omits: [/Found:/, /Transcripts are clean/, /more files/],
    page: ['It then lists at most ten of those files, each with at most ten of its line numbers', "`… and N more` at the end of a file's line numbers"],
  },
  {
    name: 'a line over the length cap in each of eleven files',
    lay: (dirs, value) => write(dirs.project, Object.fromEntries(
      Array.from({ length: 11 }, (_, i) => [`transcripts/long-${i}.jsonl`, longLine(value)]),
    )),
    exit: 0,
    prints: [
      // Ten files and the count of the rest, with nothing between them.
      new RegExp(`Not read: 11 lines longer than ${MAX_LINE_SIZE} characters in 11 files, [^\\n]*\\n(?:[^\\n]*long-\\d+\\.jsonl {2}line 1\\n){10} +… and 1 more files\\n`),
    ],
    omits: [/Found:/, /Transcripts are clean/],
    page: ['It then lists at most ten of those files, each with at most ten of its line numbers', '`… and N more files` under the tenth file, count what is not listed'],
  },
  {
    name: 'a credential on a line over the length cap beside one on a line that is read',
    lay: (dirs, value) => write(dirs.project, {
      'transcripts/long.jsonl': transcriptLine(`the key is ${value} ${'x'.repeat(MAX_LINE_SIZE)}`),
      'transcripts/session.jsonl': withKey(value),
    }),
    exit: 0,
    prints: [FOUND_ONE, new RegExp(`Not read: 1 line longer than ${MAX_LINE_SIZE} characters in 1 file`), /long\.jsonl {2}line 1\n/],
    page: ['so the `Found:` count is of the lines that were read'],
  },
  {
    name: 'a line that is not valid JSON',
    // The closing brace is left off, as on a line a stopped session did not finish.
    lay: (dirs, value) => write(dirs.project, { 'transcripts/session.jsonl': withKey(value).replace(/\}\n$/, '\n') }),
    exit: 0,
    prints: [/No credentials found\. Transcripts are clean\./],
    omits: [/Found:/, /Not read:/],
    page: [
      'More is left unread without changing the exit, and no line of the output says so',
      'a line of a `.jsonl` file that is not valid JSON is not scanned and is not listed',
      'When a transcript was read, no credential was found and `Not read:` lists nothing, the run prints `No credentials found. Transcripts are clean.` over all of these.',
    ],
  },
  {
    name: 'a credential as the name of a field',
    lay: (dirs, value) => write(dirs.project, { 'transcripts/session.jsonl': asFieldName(value) }),
    exit: 0,
    prints: [/No credentials found\. Transcripts are clean\./],
    omits: [/Found:/, /Not read:/],
    page: ['Only the string values of a JSON line are scanned, so the name of a field is not scanned and is not listed'],
  },
  {
    name: 'a credential in a metadata field',
    lay: (dirs, value) => write(dirs.project, { 'transcripts/session.jsonl': transcriptLine('nothing here', { signature: value }) }),
    exit: 0,
    prints: [/No credentials found\. Transcripts are clean\./],
    omits: [/Found:/, /Not read:/],
    page: ['the value of a metadata field such as `uuid`, `signature` or `hash` is not scanned and is not listed'],
  },
  {
    name: 'a transcript under a tool-results directory',
    lay: (dirs, value) => write(dirs.project, {
      'transcripts/session.jsonl': transcriptLine('nothing here'),
      'transcripts/tool-results/output.jsonl': withKey(value),
    }),
    exit: 0,
    prints: [/Scanned: 1 files/, /No credentials found\. Transcripts are clean\./],
    omits: [/Found:/, /Not read:/],
    page: ['a directory named `tool-results` is not entered and is not listed'],
  },
  {
    name: 'a file that is not a transcript beside one that is',
    lay: (dirs, value) => write(dirs.project, {
      'transcripts/session.jsonl': transcriptLine('nothing here'),
      'transcripts/notes.txt': `the key is ${value}\n`,
    }),
    exit: 0,
    prints: [/Scanned: 1 files/, /No credentials found\. Transcripts are clean\./],
    omits: [/Found:/, /Not read:/],
    page: ['a file that is neither a `.jsonl` transcript nor a `session-memory/summary.md` is not opened and is not listed'],
  },
  {
    name: 'everything a run leaves unread at exit 0, beside a credential on a line that is read',
    lay: (dirs, value) => write(dirs.project, {
      'transcripts/session.jsonl': [
        withKey(value), longLine(value), withKey(value).replace(/\}\n$/, '\n'),
        transcriptLine('nothing here', { signature: value }), asFieldName(value),
      ].join(''),
      'transcripts/tool-results/output.jsonl': withKey(value),
      'transcripts/notes.txt': `the key is ${value}\n`,
    }),
    exit: 0,
    // Of the six left unread, the `Not read:` lines give the one over the length cap.
    prints: [FOUND_ONE, new RegExp(`Not read: 1 line longer than ${MAX_LINE_SIZE} characters in 1 file, `), /session\.jsonl {2}line 2\n/],
    omits: [/not known to be clean/, /tool-results/, /notes\.txt/, /Line [2-5]:/],
    page: ['The output does not show a script everything the `Found:` count leaves out: the `Not read:` lines are for lines over that length, for files and directories that could not be opened and for symbolic links that were not followed, and for nothing in the paragraph above.'],
  },
  {
    name: 'a credential beside a transcript file that cannot be opened',
    lay: (dirs, value) => {
      write(dirs.project, { 'transcripts/session.jsonl': withKey(value), 'transcripts/locked.jsonl': withKey(value) });
      fs.chmodSync(path.join(dirs.project, 'transcripts/locked.jsonl'), 0o000);
    },
    exit: 1,
    prints: [FOUND_ONE, /Not read: 1 path, so not known to be clean:\n.*locked\.jsonl {2}not read \(EACCES\)/],
    page: ['It is 1 when a transcript file or directory could not be opened or a symbolic link was not followed, each listed under `Not read:`'],
    // Root opens a file of mode 000.
    skip: process.getuid?.() === 0,
  },
  {
    name: 'no credential beside a directory that cannot be opened',
    lay: (dirs) => {
      write(dirs.project, { 'transcripts/session.jsonl': transcriptLine('nothing here'), 'transcripts/locked/session.jsonl': transcriptLine('nothing here') });
      fs.chmodSync(path.join(dirs.project, 'transcripts/locked'), 0o000);
    },
    exit: 1,
    prints: [/No credentials found in the files that were read\./, /Not read: 1 path, so not known to be clean:\n.*locked {2}not read \(EACCES\)/],
    omits: [/Transcripts are clean/],
    page: ['It is 1 when a transcript file or directory could not be opened or a symbolic link was not followed, each listed under `Not read:`'],
    skip: process.getuid?.() === 0,
  },
  {
    name: 'a credential beside a symbolic link',
    lay: (dirs, value) => {
      write(dirs.project, { 'transcripts/session.jsonl': withKey(value), 'elsewhere/session.jsonl': withKey(value) });
      fs.symlinkSync(path.join(dirs.project, 'elsewhere'), path.join(dirs.project, 'transcripts/more'));
    },
    exit: 1,
    prints: [FOUND_ONE, /Not read: 1 path, so not known to be clean:\n.*more {2}not followed \(symbolic link\)/],
    page: ['It is 1 when a transcript file or directory could not be opened or a symbolic link was not followed, each listed under `Not read:`'],
  },
  {
    name: 'a directory that holds no transcript',
    lay: dirs => write(dirs.project, { 'transcripts/notes.txt': 'nothing here\n' }),
    exit: 0,
    prints: [/Scanned: 0 files — nothing to report\./],
    omits: [/clean\./],
    page: ['A directory holding no transcript prints `Scanned: 0 files — nothing to report.` rather than calling it clean'],
  },
  {
    name: 'a path that is not there',
    lay: () => undefined,
    exit: 1,
    prints: [/Error: .*transcripts was not found\. Nothing was read\./],
    page: ['a path that is not there prints `Error: <path> was not found. Nothing was read.`', 'each at exit 1'],
  },
  {
    name: 'a path that is a file',
    lay: dirs => write(dirs.project, { transcripts: 'nothing here\n' }),
    exit: 1,
    prints: [/Error: .*transcripts is not a transcript \(\.jsonl or \.md\)\. Nothing was read\./],
    page: ['prints `Error: <path> is not a transcript (.jsonl or .md). Nothing was read.`', 'each at exit 1'],
  },
];

// ---------------------------------------------------------------------------
// A credential found, and the stored secrets it is compared with
// ---------------------------------------------------------------------------

/**
 * What a dry run prints and exits with after it found a credential turns on
 * two things in HOME: the store `~/.secretless-ai/config.json` names, and
 * whether that file defines a profile. A case picked by hand for one of the
 * two passes over what the other changes: with a backend this version does not
 * implement the run prints a `Fix:` line, and with a profile beside that same
 * backend it prints none. So no case here is picked. Every state of
 * CONFIGURED_STORES is run with every state of PROFILES, the sentence of the
 * page that states a pair is found by the rule of UNREAD_STORES, not named by
 * the pair, and a pair no sentence states, or two state, fails.
 */

/** A backend name no version implements, as a newer version might have written. */
const NO_SUCH_BACKEND = 'quantum-vault';

/** A state of the store the config names without a profile. */
interface ConfiguredStore {
  name: string;
  backend: string;
  /** Files under HOME, beside the config. */
  home: Record<string, string>;
  /** Why the store cannot be read, when it cannot. */
  unread?: 'unimplemented' | 'undecryptable';
  /** The reason as the run words it. */
  reason?: RegExp;
}

const CONFIGURED_STORES: ConfiguredStore[] = [
  { name: 'a configured store that can be read', backend: 'local', home: {} },
  {
    name: 'a configured backend this version does not implement',
    backend: NO_SUCH_BACKEND,
    home: {},
    unread: 'unimplemented',
    reason: new RegExp(`backend ${NO_SUCH_BACKEND} is not supported by this version`),
  },
  {
    name: 'a configured local store that cannot be decrypted',
    backend: 'local',
    home: UNDECRYPTABLE_STORE,
    unread: 'undecryptable',
    reason: /The local secret store could not be decrypted\./,
  },
];

/** A state of the `profiles` key of the config. */
interface Profiles {
  name: string;
  /** The value of the key; the key is left out when this is. */
  key?: unknown;
  /** How the run names the profile's store, when the key defines a profile. */
  store?: string;
  /** A profile this version cannot use, so its store is never read. */
  unusable?: boolean;
}

const PROFILES: Profiles[] = [
  { name: 'no `profiles` key' },
  { name: 'an empty `profiles` object', key: {} },
  { name: 'a `profiles` key that is null', key: null },
  { name: 'a profile on the local backend', key: { work: { backend: 'local' } }, store: 'profile work' },
  {
    name: 'a profile on a backend this version does not implement',
    key: { work: { backend: NO_SUCH_BACKEND } },
    store: 'profile work',
    unusable: true,
  },
  { name: 'a profile whose name is not a profile name', key: { 'not a name': { backend: 'local' } }, store: 'profile not a name', unusable: true },
  { name: 'a `profiles` key that is a list', key: [], store: 'profile (profiles)', unusable: true },
];

/** One pair of the two, and its name as a case. */
interface StorePair { name: string; configured: ConfiguredStore; profiles: Profiles }

const STORE_PAIRS: StorePair[] = CONFIGURED_STORES.flatMap(configured => (
  PROFILES.map(profiles => ({ name: `${configured.name}, with ${profiles.name}`, configured, profiles }))
));

/**
 * The stores of a pair the run cannot read, as it names them. A profile on the
 * local backend reads the file the configured local store reads.
 */
function storesUnread({ configured, profiles }: StorePair): string[] {
  const unread = configured.unread ? ['the configured store'] : [];
  if (profiles.store && (profiles.unusable || configured.unread === 'undecryptable')) unread.push(profiles.store);
  return unread;
}

/** The words every list item of the page begins with, by whether a profile is defined. */
const LEAD = { none: '- No profile defined, and ', defined: '- A profile defined, and ' };

/**
 * A list item of the page under `clean --dry-run`: one way the stored secrets
 * go unread, with the exit and the lines it gives. `profile` and `when` are
 * the rule that finds the item of a pair; `profile` is held to the item's
 * first words, so an item cannot be worded for more pairs than its rule takes.
 */
interface UnreadStores {
  words: string;
  profile: boolean;
  when: (configured: ConfiguredStore) => boolean;
  exit: number;
  /** On standard output. */
  prints: RegExp[];
  omits: RegExp[];
}

const UNREAD_STORES: UnreadStores[] = [
  {
    words: `${LEAD.none}the file names a backend this version does not implement: exit 1, and a \`Fix:\` line under \`Not checked:\` gives \`secretless-ai backend set local\`.`,
    profile: false,
    when: configured => configured.unread === 'unimplemented',
    exit: 1,
    prints: [/Not checked: whether a redacted value is one of your stored secrets\.\n\s+Reason:[^\n]*\n\s+Fix:\s+secretless-ai backend set local\n/],
    omits: [/\bVerify:/],
  },
  {
    words: `${LEAD.none}the store could not be read for another reason, such as a local store that cannot be decrypted: exit 0. Only the \`Not checked:\` line and the \`Reason:\` line under it tell a script that the comparison was not made.`,
    profile: false,
    when: configured => configured.unread === 'undecryptable',
    // The read failed and the exit does not say so: only the two lines do.
    exit: 0,
    prints: [/Not checked: whether a redacted value is one of your stored secrets\.\n\s+Reason:[^\n]*\n\s+Verify:\s+secretless-ai secret list\n/],
    omits: [/\bFix:/],
  },
  {
    words: `${LEAD.defined}the configured store or a profile's store could not be read, for either reason above or because this version cannot use the profile: exit 1, and a \`Not compared:\` line on standard error names each such store. There is no \`Fix:\` line here, even when the file names a backend this version does not implement: the \`Reason:\` line names that backend, and the \`Verify:\` line under it gives \`secretless-ai secret list --profile NAME\`.`,
    profile: true,
    when: () => true,
    exit: 1,
    prints: [/Not checked: whether a redacted value is one of the secrets these stores hold\.\n\s+Reason:[^\n]*\n\s+Verify:\s+secretless-ai secret list --profile NAME\n/],
    omits: [/\bFix:/],
  },
];

/** The items of UNREAD_STORES whose rule takes `pair`: one, for a pair with a store unread, when the list is whole. */
const itemsFor = (pair: StorePair): UnreadStores[] => (
  UNREAD_STORES.filter(item => item.profile === (pair.profiles.store !== undefined) && item.when(pair.configured))
);

/** Lay `pair` out under HOME. */
function layStores(dirs: WalkDirs, { configured, profiles }: StorePair): void {
  const config = { backend: configured.backend, ...('key' in profiles ? { profiles: profiles.key } : {}) };
  write(dirs.home, { '.secretless-ai/config.json': JSON.stringify(config), ...configured.home });
}

/** The paragraphs of `text` from the page's `clean --dry-run` command to its next fence. */
function dryRunProse(text: string): string {
  const { lines } = fencedBlocks(text);
  const at = lines.findIndex(line => /secretless-ai clean --dry-run/.test(line));
  const next = lines.findIndex((line, i) => i > at + 1 && /^```/.test(line));
  return at === -1 ? '' : lines.slice(at + 2, next === -1 ? undefined : next).join('\n');
}

/** Directories a case made unreadable, opened again so they can be removed. */
function reopen(root: string): void {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    fs.chmodSync(path.join(root, entry.name), 0o700);
    reopen(path.join(root, entry.name));
  }
}

// ---------------------------------------------------------------------------
// The shell forms the test carries out itself
// ---------------------------------------------------------------------------

/** A command of the page with what the CLI receives and where a shell would send its standard output. */
interface Runnable extends PageCommand {
  argv: string[];
  /** For `> FILE`: the file, relative to the project. */
  stdoutTo?: string;
  /** For `| jq '.a.b'`: the keys of the path. */
  jqPath?: string[];
}

const TO_FILE = /^(.+?)\s*>\s*([A-Za-z0-9_][A-Za-z0-9_.-]*)$/;
const TO_JQ = /^(.+?)\s*\|\s*jq\s+'((?:\.[A-Za-z_]\w*)+)'$/;

/**
 * The command when the test can run it: the tool and its arguments alone, or
 * that followed by `> FILE` for a file name in the project or by `| jq` with a
 * path of keys. Any other line is left as the page reader found it, with the
 * reason a shell is needed, and is run by nothing.
 */
function runnable(command: PageCommand): Runnable | undefined {
  if (command.argv) return { ...command, argv: command.argv };
  const toFile = TO_FILE.exec(command.command);
  const toJq = TO_JQ.exec(command.command);
  const head = argvOf((toFile ?? toJq)?.[1] ?? '');
  if (!('argv' in head)) return undefined;
  if (toFile) return { ...command, argv: head.argv, stdoutTo: toFile[2] };
  if (toJq) return { ...command, argv: head.argv, jqPath: toJq[2].split('.').slice(1) };
  return undefined;
}

/** The value at `keys` of `value`, as jq's `.a.b` gives it; undefined where jq would give null for a missing key. */
function atPath(value: unknown, keys: string[]): unknown {
  let at = value;
  for (const key of keys) {
    if (typeof at !== 'object' || at === null || Array.isArray(at)) return undefined;
    at = (at as Record<string, unknown>)[key];
  }
  return at;
}

// ---------------------------------------------------------------------------
// Running the commands
// ---------------------------------------------------------------------------

/** One run of one command. `stdout` is what a shell would have sent on, when the line sends it anywhere. */
interface Outcome extends Run { stdout?: string; changed: string[] }

/** Run `command` in a fresh project of `scene`. */
async function runIn(scene: Scene, command: Runnable): Promise<Outcome> {
  const dirs = freshDirs(scene);
  const stdoutFile = command.stdoutTo !== undefined
    ? path.join(dirs.project, command.stdoutTo)
    : command.jqPath ? path.join(dirs.scratch, 'stdout') : undefined;
  const { status, output } = await start(
    builtCli(), command.argv, dirs.project, walkEnv(dirs), path.join(dirs.scratch, 'output'), COMMAND_TIMEOUT_MS, stdoutFile,
  );
  const changed = scene === 'planted'
    ? Object.entries(plantedFiles()).flatMap(([file, content]) => (
      fs.existsSync(path.join(dirs.project, file)) && fs.readFileSync(path.join(dirs.project, file), 'utf-8') === content ? [] : [file]
    ))
    : [];
  return {
    status,
    output: normalize(output, dirs.home),
    stdout: stdoutFile === undefined ? undefined : fs.readFileSync(stdoutFile, 'utf-8'),
    changed,
  };
}

/** Each of `commands` the test can run and NOT_RUN does not list, run in a fresh project of `scene` of its own, by line. */
async function runsIn(scene: Scene, commands: PageCommand[]): Promise<Map<number, Outcome>> {
  const notRun = new Set(NOT_RUN.map(e => e.command));
  const runs = new Map<number, Outcome>();
  for (const command of commands) {
    const able = runnable(command);
    if (!able || notRun.has(command.command)) continue;
    runs.set(command.line, await runIn(scene, able));
  }
  return runs;
}

type Exits = typeof EXITS;

/** What `walkProblems` holds the runs of `scene` to. */
const tableOf = (scene: Scene, exits: Exits): Table => ({
  'not run': NOT_RUN,
  'exits non-zero': exits.filter(e => e.project === scene),
});

/** What is wrong with the tables themselves, whatever the page holds. */
function tableProblems(exits: Exits): string[] {
  const problems: string[] = [];
  for (const { command, project, exit, reason } of exits) {
    if (!Number.isInteger(exit) || exit === 0) problems.push(`EXITS lists \`${command}\` in the ${project} project with exit ${exit}: an entry is for an exit other than 0`);
    if (reason.includes('\n')) problems.push(`EXITS lists \`${command}\` in the ${project} project with a reason of more than one line`);
  }
  for (const { command, reason } of NOT_RUN) {
    if (reason.includes('\n')) problems.push(`NOT_RUN lists \`${command}\` with a reason of more than one line`);
  }
  return problems;
}

/** Everything wrong between the commands of `text`, their runs in `scene` and the tables; empty when the page can be followed. */
function sceneProblems(scene: Scene, commands: PageCommand[], runs: Map<number, Run>, exits: Exits): string[] {
  const problems = walkProblems(PAGE, commands, runs, tableOf(scene, exits));
  for (const { command, exit } of exits.filter(e => e.project === scene)) {
    for (const { line } of commands.filter(c => c.command === command)) {
      const status = runs.get(line)?.status;
      if (status === undefined || status === 0 || status === exit) continue;
      const ended = status === null ? 'ran past the timeout or was ended by a signal' : `exited ${status}`;
      problems.push(`${PAGE}:${line}: \`${command}\` is in the table with exit ${exit} and ${ended}. It printed:\n${runs.get(line)?.output}`);
    }
  }
  return problems.map(problem => `in the ${scene} project: ${problem}`);
}

/** Read the commands of `text`, run them in both projects and return what was found wrong. */
async function problemsOf(text: string, exits: Exits): Promise<string[]> {
  const commands = pageCommands(text);
  const problems = tableProblems(exits);
  for (const scene of SCENES) problems.push(...sceneProblems(scene, commands, await runsIn(scene, commands), exits));
  return problems;
}

/** A page whose one bash fence holds `lines`. */
const bashFence = (...lines: string[]): string => ['# Page', '', '```bash', ...lines, '```', ''].join('\n');

/** A budget for a test that runs `count` commands in both projects, each to its timeout at worst. */
const budget = (count: number): number => (SCENES.length * count + 1) * COMMAND_TIMEOUT_MS;

describe('the shell forms the test carries out itself', () => {
  const only = (line: string): PageCommand => pageCommands(bashFence(line))[0];

  it('runs a line that is the tool and its arguments as it is', () => {
    expect(runnable(only('npx secretless-ai scan --json   # comment'))).toMatchObject({ argv: ['scan', '--json'] });
    expect(runnable(only('secretless-ai scan'))?.stdoutTo).toBeUndefined();
  });

  it('reads `> FILE` and `| jq` with a path of keys', () => {
    expect(runnable(only('npx secretless-ai scan --format sarif > out.sarif'))).toMatchObject({
      argv: ['scan', '--format', 'sarif'], stdoutTo: 'out.sarif',
    });
    expect(runnable(only("npx secretless-ai scan --json | jq '.summary.total'"))).toMatchObject({
      argv: ['scan', '--json'], jqPath: ['summary', 'total'],
    });
  });

  it('runs no other line: a file outside the project, another program, a second operator', () => {
    for (const line of [
      'npx secretless-ai scan --json > ../out.json',
      'npx secretless-ai scan --json > /tmp/out.json',
      'npx secretless-ai scan --json >> out.json',
      'npx secretless-ai scan --json | tee out.json',
      "npx secretless-ai scan --json | jq -e '.summary.total == 0'",
      "npx secretless-ai scan --json | jq '.summary' > out.json",
      'cat names.txt | secretless-ai scan',
      'npx secretless-ai scan && npx secretless-ai status',
    ]) {
      expect(runnable(only(line)), line).toBeUndefined();
    }
  });

  it('a line it does not run is a problem until NOT_RUN lists it', () => {
    const commands = pageCommands(bashFence('npx secretless-ai scan --json | tee out.json'));
    expect(sceneProblems('empty', commands, new Map(), [])).toEqual([
      `in the empty project: ${PAGE}:4: \`npx secretless-ai scan --json | tee out.json\` was not run (a shell reads "|" as an operator)`
      + " and is not in the table under 'not run'",
    ]);
  });
});

describe('holding the runs to the tables', () => {
  const commands = pageCommands(bashFence('npx secretless-ai scan', 'npx secretless-ai clean --dry-run --path ./transcripts'));
  const exits: Exits = [
    { command: 'npx secretless-ai clean --dry-run --path ./transcripts', project: 'empty', exit: 1, reason: 'No ./transcripts.' },
  ];
  const runs = (scan: number | null, clean: number | null): Map<number, Run> => new Map([
    [4, { status: scan, output: 'scan said' }],
    [5, { status: clean, output: 'clean said' }],
  ]);

  it('passes when every command exits 0 or with the exit its entry gives', () => {
    expect(sceneProblems('empty', commands, runs(0, 1), exits)).toEqual([]);
    expect(sceneProblems('planted', commands, runs(0, 0), exits)).toEqual([]);
  });

  it('fails when a command exits non-zero in a project it is not listed for', () => {
    expect(sceneProblems('planted', commands, runs(0, 1), exits)).toEqual([
      `in the planted project: ${PAGE}:5: \`npx secretless-ai clean --dry-run --path ./transcripts\` exited 1 and is not in the table. It printed:\nclean said`,
    ]);
    expect(sceneProblems('empty', commands, runs(1, 1), exits)).toEqual([
      `in the empty project: ${PAGE}:4: \`npx secretless-ai scan\` exited 1 and is not in the table. It printed:\nscan said`,
    ]);
  });

  it('fails when a listed command exits with another code than its entry gives, or 0', () => {
    expect(sceneProblems('empty', commands, runs(0, 2), exits)).toEqual([
      `in the empty project: ${PAGE}:5: \`npx secretless-ai clean --dry-run --path ./transcripts\` is in the table with exit 1 and exited 2. It printed:\nclean said`,
    ]);
    expect(sceneProblems('empty', commands, runs(0, 0), exits)).toEqual([
      `in the empty project: ${PAGE}:5: \`npx secretless-ai clean --dry-run --path ./transcripts\` is in the table under 'exits non-zero' and now exits 0: take it out of the table`,
    ]);
  });

  it('fails when a table lists a command the page no longer holds', () => {
    const stale: Exits = [...exits, { command: 'npx secretless-ai scan --no-such', project: 'empty', exit: 2, reason: 'Gone.' }];
    expect(sceneProblems('empty', commands, runs(0, 1), stale)).toEqual([
      `in the empty project: the table lists \`npx secretless-ai scan --no-such\` under 'exits non-zero', and it is no longer a command of ${PAGE}`,
    ]);
  });

  it('fails when an entry gives no reason, a reason of two lines, or exit 0', () => {
    expect(sceneProblems('empty', commands, runs(0, 1), [{ ...exits[0], reason: ' ' }])).toEqual([
      "in the empty project: the table lists `npx secretless-ai clean --dry-run --path ./transcripts` under 'exits non-zero' without a reason",
    ]);
    expect(tableProblems([{ ...exits[0], reason: 'One.\nTwo.' }])).toHaveLength(1);
    expect(tableProblems([{ ...exits[0], exit: 0 }])).toHaveLength(1);
    expect(tableProblems(exits)).toEqual([]);
  });
});

describe.skipIf(process.platform === 'win32')('running the commands of docs/scanning.md in fresh projects', () => {
  const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
  const commands = pageCommands(page);

  it('finds commands to run, in fences it can read', () => {
    // Guards the runs below against passing because nothing was read.
    expect(commands.length).toBeGreaterThan(0);
    expect(unreadFences(page), `${PAGE} lines that open or close a fence the test does not read`).toEqual([]);
  });

  it('a `run:` step of a workflow the page shows is one of the commands it runs', () => {
    const steps = fencedBlocks(page).blocks
      .filter(block => block.language === 'yaml' || block.language === 'yml')
      .flatMap(block => block.body)
      .flatMap(line => /^\s*-?\s*run:\s*(.*\bsecretless-ai\b.*)$/.exec(line)?.[1].trim() ?? []);
    const ran = commands.filter(c => runnable(c) && !NOT_RUN.some(e => e.command === c.command)).map(c => c.command);
    for (const step of steps) expect(ran, `the workflow step \`${step}\` of ${PAGE}`).toContain(step);
  });

  it('every command exits 0 or with the exit EXITS gives for it, and the tables hold nothing else', async () => {
    expect(await problemsOf(page, EXITS)).toEqual([]);
  }, budget(commands.length));

  it('a command sends on what the page says it does, and prints no planted value', async () => {
    const value = plantedValue();
    for (const scene of SCENES) {
      const runs = await runsIn(scene, commands);
      for (const command of commands) {
        const run = runs.get(command.line);
        const able = runnable(command);
        if (!run || !able) continue;
        const where = `${PAGE}:${command.line}: \`${command.command}\` in the ${scene} project`;
        expect(run.output, where).not.toContain(value);
        expect(run.stdout ?? '', where).not.toContain(value);
        // `--dry-run` redacts nothing, and no command of the page writes to a file a user keeps.
        expect(run.changed, `${where} changed a planted file`).toEqual([]);
        if (able.stdoutTo !== undefined || able.jqPath) {
          // What the line sends to a file or to jq is one JSON document, with nothing else on standard output.
          const sent = JSON.parse(run.stdout ?? '') as unknown;
          if (able.jqPath) expect(atPath(sent, able.jqPath), `${where}: jq would print null`).toBeDefined();
          if (able.stdoutTo?.endsWith('.sarif')) expect(atPath(sent, ['version']), where).toBe('2.1.0');
        }
      }
    }
  }, budget(commands.length));

  describe('what the page says the exit of `clean --dry-run` means', () => {
    const dryRuns = commands.filter(c => c.argv?.[0] === 'clean' && c.argv.includes('--dry-run'));
    const prose = dryRunProse(page);

    /** Run each dry run of the page on `dryRunCase`, laid out afresh. */
    async function outcomes(dryRunCase: DryRunCase): Promise<{ where: string; status: number | null; output: string }[]> {
      const value = plantedValue();
      const ran = [];
      for (const { line, command, argv } of dryRuns) {
        const dirs = { project: tempDir('project'), home: tempDir('home'), scratch: tempDir('scratch') };
        dryRunCase.lay(dirs, value);
        try {
          const run = await start(builtCli(), argv ?? [], dirs.project, walkEnv(dirs), path.join(dirs.scratch, 'output'), COMMAND_TIMEOUT_MS);
          // No dry run prints the value, read or not.
          expect(run.output, command).not.toContain(value);
          ran.push({ where: `${PAGE}:${line}: \`${command}\` on ${dryRunCase.name} printed:\n${run.output}`, ...run });
        } finally {
          reopen(dirs.project);
        }
      }
      return ran;
    }

    it('the page holds a dry run of `clean`, and prose under it', () => {
      // Guards the cases below against passing because nothing was run or read.
      expect(dryRuns.length).toBeGreaterThan(0);
      expect(prose).toContain('--path');
    });

    it('does not say the exit tells that the transcripts were read', () => {
      // Exit 0 is given over lines, fields and directories the run did not read.
      expect(prose).not.toMatch(/the exit says the transcripts were read/);
      expect(prose).not.toMatch(/exits 0, as a dry run that finds none does:/);
    });

    it('does not say the `Not read:` lines give all that the count leaves out', () => {
      expect(prose).not.toMatch(/`Not read:` lines beside the exit for what the count leaves out/);
      expect(prose).not.toMatch(/is listed under `Not read:` with its file and line number/);
    });

    describe('a credential found beside each state of the stored secrets', () => {
      /** Run each dry run of the page on `pair`, laid out afresh, with standard output and standard error apart. */
      async function storeRuns(pair: StorePair, found: boolean): Promise<{ where: string; status: number | null; stdout: string; stderr: string }[]> {
        const value = plantedValue();
        const ran = [];
        for (const { line, command, argv } of dryRuns) {
          const dirs = { project: tempDir('project'), home: tempDir('home'), scratch: tempDir('scratch') };
          write(dirs.project, { 'transcripts/session.jsonl': found ? withKey(value) : transcriptLine('nothing here') });
          layStores(dirs, pair);
          const sent = path.join(dirs.scratch, 'stdout');
          const run = await start(builtCli(), argv ?? [], dirs.project, walkEnv(dirs), path.join(dirs.scratch, 'output'), COMMAND_TIMEOUT_MS, sent);
          const stdout = fs.readFileSync(sent, 'utf-8');
          expect(stdout + run.output, command).not.toContain(value);
          const on = `${PAGE}:${line}: \`${command}\` on ${found ? 'a credential' : 'no credential'} beside ${pair.name}`;
          ran.push({ where: `${on} printed:\n${stdout}and on standard error:\n${run.output}`, status: run.status, stdout, stderr: run.output });
        }
        return ran;
      }

      it('the list of the page is UNREAD_STORES, each item led by whether a profile is defined and giving its exit', () => {
        expect(prose.split('\n').filter(line => line.startsWith('- '))).toEqual(UNREAD_STORES.map(item => item.words));
        for (const { words, profile, exit } of UNREAD_STORES) {
          // The lead is the half of the rule the words carry: an item worded without it would read as holding on both sides.
          expect(words.startsWith(profile ? LEAD.defined : LEAD.none), words).toBe(true);
          expect(words, words).toContain(`: exit ${exit}`);
        }
        expect(prose).toContain('which a `Not checked:` line says each time');
        expect(prose).toContain('turn on whether `~/.secretless-ai/config.json` defines a profile:');
        // With no profile defined, a store that cannot be decrypted leaves the exit at 0.
        expect(prose).not.toMatch(/It is 1 when[^.]*stored secrets could not be read/);
      });

      it('every pair with a store unread is stated by one item, and every item states a pair', () => {
        // Guards the runs below against a list with a gap, an overlap or an item nothing runs.
        const unread = STORE_PAIRS.filter(pair => storesUnread(pair).length > 0);
        expect(STORE_PAIRS).toHaveLength(CONFIGURED_STORES.length * PROFILES.length);
        for (const pair of unread) expect(itemsFor(pair).map(item => item.words), pair.name).toHaveLength(1);
        for (const item of UNREAD_STORES) expect(unread.some(pair => itemsFor(pair)[0] === item), item.words).toBe(true);
        // Both sides of the lead are run with each reason a configured store goes unread.
        for (const reason of ['unimplemented', 'undecryptable']) {
          for (const defined of [false, true]) {
            expect(unread.some(pair => pair.configured.unread === reason && (pair.profiles.store !== undefined) === defined), `${reason}, profile ${defined}`).toBe(true);
          }
        }
      });

      it('the page says which `profiles` key defines a profile, as PROFILES has it', () => {
        expect(prose).toContain('A profile is defined when the `profiles` key of that file holds an entry, whether or not this version can use it, or holds something other than an object or `null`, such as a list; an empty object and `null` define none.');
        const defines = (name: string): boolean => PROFILES.find(p => p.name === name)?.store !== undefined;
        expect(['no `profiles` key', 'an empty `profiles` object', 'a `profiles` key that is null'].map(defines)).toEqual([false, false, false]);
        expect([
          'a profile on the local backend', 'a profile on a backend this version does not implement',
          'a profile whose name is not a profile name', 'a `profiles` key that is a list',
        ].map(defines)).toEqual([true, true, true, true]);
      });

      it.each(STORE_PAIRS)('$name: the exit and the lines are those of the one item of the page that states it', async (pair) => {
        const unread = storesUnread(pair);
        const [item] = itemsFor(pair);
        for (const { where, status, stdout, stderr } of await storeRuns(pair, true)) {
          expect(stdout, where).toMatch(FOUND_ONE);
          // The line is printed once, on standard error, and only with a profile defined.
          expect(stdout, where).not.toMatch(/Not compared:/);
          if (unread.length === 0) {
            // Every store was read, so the credential was compared: no item of the list is for this pair.
            expect(status, where).toBe(0);
            expect(stdout, where).not.toMatch(/Not checked:|\bFix:/);
            expect(stderr, where).not.toMatch(/Not compared:/);
            continue;
          }
          expect(status, where).toBe(item.exit);
          for (const printed of item.prints) expect(stdout, where).toMatch(printed);
          for (const omitted of item.omits) expect(stdout, where).not.toMatch(omitted);
          if (pair.configured.reason) expect(stdout, where).toMatch(new RegExp(`Reason:[^\\n]*${pair.configured.reason.source}`));
          if (!item.profile) {
            expect(stderr, where).not.toMatch(/Not compared:/);
            continue;
          }
          // Each store left unread is named, and no store that was read is.
          const named = /Not compared: (.*)\. The run exits 1 until every profile's store can be read\./.exec(stderr)?.[1] ?? '';
          const stores = ['the configured store', ...(pair.profiles.store ? [pair.profiles.store] : [])];
          expect(stores.filter(store => named.includes(`${store} (`)), where).toEqual(unread);
        }
        if (item && unread.length > 0) expect(prose, `${PAGE} states "${pair.name}"`).toContain(item.words);
      }, budget(dryRuns.length));

      it.each(STORE_PAIRS)('no credential beside $name: exit 0 and no `Not checked:` line', async (pair) => {
        for (const { where, status, stdout, stderr } of await storeRuns(pair, false)) {
          expect(status, where).toBe(0);
          expect(stdout, where).toMatch(/No credentials found\. Transcripts are clean\./);
          expect(stdout + stderr, where).not.toMatch(/Not checked:|Not compared:|\bFix:|\bVerify:/);
        }
        expect(prose).toContain('The stored secrets are read only when a credential was found, so a dry run that finds none prints no `Not checked:` line, whatever state the store is in.');
      }, budget(dryRuns.length));
    });

    it.each(DRY_RUN_CASES.filter(c => !c.skip))('$name: the exit and the output are the ones the page gives', async (dryRunCase) => {
      for (const { where, status, output } of await outcomes(dryRunCase)) {
        expect(status, where).toBe(dryRunCase.exit);
        for (const printed of dryRunCase.prints) expect(output, where).toMatch(printed);
        for (const omitted of dryRunCase.omits ?? []) expect(output, where).not.toMatch(omitted);
      }
      for (const words of dryRunCase.page) expect(prose, `${PAGE} states the case "${dryRunCase.name}"`).toContain(words);
    }, budget(dryRuns.length));

    it('a known defect names a command of the page and a case that still shows it, in one line', () => {
      for (const { command, defect, case: name } of KNOWN_DEFECTS) {
        expect(commands.map(c => c.command), `KNOWN_DEFECTS lists \`${command}\`, and it is no longer a command of ${PAGE}`).toContain(command);
        expect(defect.trim(), command).not.toBe('');
        expect(defect, command).not.toContain('\n');
        expect([...DRY_RUN_CASES, ...STORE_PAIRS].map(c => c.name), `KNOWN_DEFECTS names the case "${name}"`).toContain(name);
      }
    });
  });

  it('the output the page shows under a `| jq` command is what the command gives in an empty project', async () => {
    const { lines } = fencedBlocks(page);
    const runs = await runsIn('empty', commands);
    let compared = 0;
    for (const command of commands) {
      const able = runnable(command);
      if (!able?.jqPath) continue;
      // The `#` lines under the command, to the end of the fence or the next command.
      const shown: string[] = [];
      for (let i = command.line; i < lines.length && /^#/.test(lines[i]); i++) shown.push(lines[i].replace(/^#\s?/, ''));
      if (shown.length === 0) continue;
      const sent = JSON.parse(runs.get(command.line)?.stdout ?? '') as unknown;
      expect(atPath(sent, able.jqPath), `${PAGE}:${command.line + 1}: the output shown under \`${command.command}\``)
        .toEqual(JSON.parse(shown.join('\n')));
      compared++;
    }
    // The page shows one such sample today; a page that drops it has nothing here to hold.
    expect(compared).toBe(commands.filter(c => runnable(c)?.jqPath && /^#/.test(lines[c.line] ?? '')).length);
  }, budget(commands.length));

  it('fails when a command of the page is changed to a flag the tool does not know', async () => {
    // Each command with a flag, on a page where that flag alone is misspelled.
    const lines = page.split('\n');
    const flagged = commands.filter(c => runnable(c)?.argv.some(word => /^--[a-z]/.test(word)));
    expect(flagged.length).toBeGreaterThan(0);
    for (const command of flagged) {
      const flag = runnable(command)?.argv.find(word => /^--[a-z]/.test(word)) ?? '';
      const changed = command.command.replace(flag, `${flag}x`);
      const text = lines.map((line, i) => (i === command.line - 1 ? line.replace(command.command, changed) : line)).join('\n');
      expect(text, command.command).not.toBe(page);
      const problems = await problemsOf(text, EXITS);
      for (const scene of SCENES) {
        expect(
          problems.some(p => p.startsWith(`in the ${scene} project: ${PAGE}:${command.line}: \`${changed}\` exited 2 and is not in the table.`)),
          `\`${changed}\` in the ${scene} project; the problems were:\n${problems.join('\n')}`,
        ).toBe(true);
      }
    }
  }, budget(commands.length * (commands.length + 1)));

  it('fails on a command the tool refuses', async () => {
    const problems = await problemsOf(bashFence('secretless-ai no-such-command'), []);
    expect(problems).toHaveLength(2);
    expect(problems[0]).toContain(`in the empty project: ${PAGE}:4: \`secretless-ai no-such-command\` exited 2 and is not in the table.`);
  }, budget(1));
});
