/**
 * Per-command help, reached from the `--help` / `-h` interception in cli.ts.
 *
 * WHY. `migrate --help` printed the 150-line global help, which names neither
 * `--from` nor `--to` — the two flags the refusal `migrate` prints points the
 * user at (`Run \`secretless-ai migrate --help\` for usage.`). The interception
 * stays exactly where it is, because it is what keeps `init --help` from
 * creating a `--help/` directory and `broker start --help` from launching the
 * daemon; it now answers with the verb's own flags instead of the whole list.
 *
 * THE FLAGS COME FROM `VERBS`. The option block is walked from the registry in
 * argv.ts, not written out here, so a flag the parser accepts is always named
 * and a flag it refuses is never advertised. The table below only adds the
 * human description and a value placeholder; a flag registered without an entry
 * still prints, with a generic `<value>`.
 *
 * BRANDING follows help.ts: the `Secretless v<version>` banner only when
 * standalone, every citation through `CLI` so an embedding host's prefix
 * (SECRETLESS_CLI_PREFIX) renders natively. No line here may spell the
 * standalone bin name literally.
 */
import { VERSION, CLI, CLI_BARE, IS_EMBEDDED, wrapList } from './commands/utils';
import { printHelp } from './commands/help';
import { VERBS } from './argv';
import { MANIFEST_FORMAT_HINT } from './manifest';
import {
  CONFIG_SHAPED_BASENAMES,
  CONFIG_SHAPED_EXTENSIONS,
  SOURCE_FILE_EXTENSIONS,
  SOURCE_SKIP_DIRS,
} from './patterns';
import { DEFAULT_IGNORE_PATTERNS, IGNORE_FILENAME } from './secretlessignore';
import {
  SOURCE_SKIP_REASONS,
  HIDDEN_CACHE_DIRS,
  WORKTREE_DIRS,
  TEST_DIRS,
  TEST_FILE_GLOBS,
  KEY_FILE_EXTENSIONS,
  ENV_TEMPLATE_SUFFIXES,
  GLOBAL_CONFIG_LABELS,
  MAX_FILES_LIMIT,
  isEnvFile,
  SCAN_CONFIG_FILES,
} from './scan';
import { validityHelpLines } from './validity';

/** `[placeholder, description]` for a value-taking flag; a description alone otherwise. */
type FlagDoc = string | [string, string];

interface VerbDoc {
  /** One line: what the verb does. */
  summary: string;
  /** Synopses after `<CLI> <verb>`; an empty string is the bare verb. */
  usage: string[];
  /** Descriptions for the flags `VERBS[verb].flags` registers. */
  flags?: Record<string, FlagDoc>;
  /** Lines printed after the options, e.g. what each subcommand does. */
  notes?: string[];
}

const BACKENDS = 'local, keychain, 1password, vault, gcp-sm';
const JSON_DOC = 'Machine-readable JSON output (for CI)';

/**
 * The file the telemetry setting is kept in, as `scan --help` names it. The
 * package that reads and creates it is an ES module loaded in cli.ts, so the
 * two spellings are written here and a test checks each against the file a
 * scan creates.
 */
const TELEMETRY_SETTING_FILE = '~/.config/opena2a/telemetry.json';
const TELEMETRY_SETTING_FILE_XDG = '$XDG_CONFIG_HOME/opena2a/telemetry.json';

/**
 * What each source-walk skip reason covers, keyed like `SOURCE_SKIP_REASONS`.
 *
 * Typed as a Record over the catalog's keys, so a reason added to the walk
 * without a line here does not compile. Each list is read from the set the
 * walk consults rather than written out, and the test-file globs are checked
 * against `isTestFile` by a test, so a list cannot name something the walk
 * opens.
 */
function skipReasonDetails(): Record<keyof typeof SOURCE_SKIP_REASONS, string[]> {
  const at = ' '.repeat(6);
  const pruned = new Set([...TEST_DIRS, ...SOURCE_SKIP_DIRS]);
  const ignoreOnly = DEFAULT_IGNORE_PATTERNS.filter((p) => !pruned.has(p.replace(/\/$/, '')));
  const buildDirs = [...SOURCE_SKIP_DIRS].filter((d) => d !== '.git').map((d) => `${d}/`);
  return {
    unsupportedType: [
      `${at}any other file, e.g. notes.txt, CHANGELOG.md, report.ipynb, and`,
      `${at}generated lockfiles such as package-lock.json`,
    ],
    configNotListed: [
      `${at}a config-format file whose name is not listed above, e.g.`,
      `${at}secrets.json, values.yaml, app.toml; by extension:`,
      ...wrapList([...CONFIG_SHAPED_EXTENSIONS], at),
      `${at}and by name:`,
      ...wrapList([...CONFIG_SHAPED_BASENAMES, 'Dockerfile.*', '*.Dockerfile'], at),
    ],
    testFile: wrapList(TEST_FILE_GLOBS, at, '  '),
    testDir: wrapList([...TEST_DIRS].map((d) => `${d}/`), at, '  '),
    ignoreRule: [
      `${at}a path in .secretlessignore or in the default-ignore list,`,
      `${at}which also holds ${ignoreOnly.join(' ')}`,
    ],
    hiddenCache: [
      ...wrapList([...HIDDEN_CACHE_DIRS].map((d) => `${d}/`), at),
      `${at}source files are not read inside these; the config and key files`,
      `${at}named above are. Every other dot-directory, .claude/ and .github/`,
      `${at}among them, is read after every directory that is not hidden. Its`,
      `${at}source files count toward the --max-files cap, and a scan stopped`,
      `${at}at the cap leaves them unscanned before any other file`,
    ],
    worktrees: [
      ...wrapList([...WORKTREE_DIRS].map((d) => `${d}/`), at),
      `${at}source files are not read inside it; the config and key files are`,
    ],
    hiddenDirOutsideRoot: [
      `${at}one of the directories in the two entries above that is a link out`,
      `${at}of the scanned directory, which no walk follows`,
    ],
    hiddenDirClosed: [`${at}one of those directories that this user cannot list or search`],
    buildOutput: [...wrapList(buildDirs, at), `${at}no flag enters these`],
    gitMetadata: [`${at}.git/`],
  };
}

/**
 * The `scan --help` notes: what a directory scan opens, what it does not and
 * the reason the scan reports for each skip, and that naming a path scans it.
 *
 * The help named only dependency and build output as unread, while the scan
 * prints one of several reasons beside each path it skipped. The reason labels
 * below are the exact strings the scan prints, so a user can look one up here.
 */
function scanCoverageNotes(): string[] {
  const templates = [...ENV_TEMPLATE_SUFFIXES].map((t) => `.env.${t}`).join(' ');
  const configNames = SCAN_CONFIG_FILES.filter((f) => !isEnvFile(f));
  const details = skipReasonDetails();
  const reasons = (Object.keys(SOURCE_SKIP_REASONS) as Array<keyof typeof SOURCE_SKIP_REASONS>)
    .flatMap((key) => [`  ${SOURCE_SKIP_REASONS[key]}`, ...details[key]]);
  return [
    'A directory scan opens only these files, for secrets or for its rules:',
    ...wrapList([...SOURCE_FILE_EXTENSIONS], ' '.repeat(11), ' ', '  source   '),
    '  config   .env and .env.*, except the templates',
    `           ${templates}; and by name:`,
    ...wrapList(configNames, ' '.repeat(11)),
    `  key      ${[...KEY_FILE_EXTENSIONS].join(' ')}`,
    '           (a .p12, .pfx or .secretless-bundle file is a finding by its',
    '           presence alone)',
    // Read on every directory scan, from outside the directory: "it opens
    // nothing else" was untrue while these went unnamed.
    ...wrapList([...GLOBAL_CONFIG_LABELS], ' '.repeat(11), ' ', '  home     '),
    '           (AI tool settings in your home directory)',
    // Read for its rules, never for secrets, and not at all under --no-ignore.
    `  ignore   ${IGNORE_FILENAME} at the top of the scanned directory, for its`,
    '           rules only (--no-ignore leaves it unread)',
    '',
    // "It opens nothing else" was untrue without a scope: a scan, like every
    // command, reads the telemetry setting and creates its file when absent,
    // on a run with telemetry on (#422), and on a run with telemetry off
    // rewrites it to delete an install id an earlier run stored (#426).
    'It opens nothing else for either. Like every command, scan also reads the',
    'telemetry setting, and creates its file when that is absent and the run',
    'has telemetry on. With telemetry off (OPENA2A_TELEMETRY=off, a stored',
    '`telemetry off`, CI or a test runner) it rewrites the file only to delete',
    'an install id an earlier run stored there:',
    `  ${TELEMETRY_SETTING_FILE}`,
    `  (${TELEMETRY_SETTING_FILE_XDG} when that variable is set)`,
    '',
    'These are the reasons the scan reports for what it skipped, each with the',
    'flag that opens it, where one does:',
    ...reasons,
    '',
    'Name a path to scan it. A named file is opened whatever its type, and no',
    'ignore or test-file rule applies to it (scan notes.txt). A named directory',
    'is walked with the rules above, even one a scan of its parent skips',
    '(scan dist, scan .claude).',
  ];
}

const DOCS: Readonly<Record<string, VerbDoc>> = {
  scan: {
    summary: 'Scan config and source files for hardcoded secrets.',
    usage: ['[dir] [options]', '--history [--json]'],
    flags: {
      '--history': 'Scan shell history for credentials instead of files',
      '--include-tests': 'Include test files in the source scan',
      '--include-config': 'Also scan config files not on the built-in list',
      '--explain': 'Detailed per-finding view with remediation',
      '--no-ignore': 'Disable .secretlessignore and the default-ignore list',
      '--show-placeholders': 'Show values hidden as placeholders',
      '--check-validity': 'Ask the provider that issued each credential whether it still accepts it (opt-in; hosts below)',
      '--min-confidence': ['<n>', 'Drop findings with composite confidence below n (0-1)'],
      '--max-files': ['<n>', `Raise the file-count cap (default 5000, at most ${MAX_FILES_LIMIT})`],
      '--max-file-size': ['<size>', 'Raise the per-file size cap (e.g. 20mb, 500kb)'],
      '--json': JSON_DOC,
      '--format': ['<json|sarif>', 'JSON, or SARIF 2.1.0 for GitHub code scanning'],
    },
    notes: [
      ...scanCoverageNotes(),
      '',
      // Generated from the probe registry, so the hosts the help names are the
      // hosts the code contacts (validity.test.ts holds them together).
      ...validityHelpLines(),
    ],
  },
  status: {
    summary: 'Show protection status.',
    usage: ['[dir] [--json]'],
    flags: { '--json': JSON_DOC },
  },
  verify: {
    summary: 'Verify keys are usable but hidden from AI.',
    usage: ['[dir] [--all]'],
    flags: { '--all': 'List every known env var, not only the summary' },
    notes: [
      'Exits 0 when an API key is set in the environment and no credential is',
      'found in AI context or a transcript. Exits 1 when one is found there, when',
      'a transcript could not be read or is a symbolic link, which is not followed,',
      'when no API key is set in the environment (there is then nothing to verify),',
      'or when [dir] is missing or cannot be opened. A refused command line exits 2.',
    ],
  },
  'scan-staged': {
    summary: 'Scan the files staged for commit (the pre-commit hook body).',
    usage: ['[--no-ignore] [--allow-skipped]'],
    flags: {
      '--no-ignore': 'Disable .secretlessignore and the default-ignore list',
      '--allow-skipped': 'Report staged content that was not scanned without failing on it',
    },
    notes: [
      'A staged file git cannot print, a staged file over 5 MB and a line over',
      '4096 characters are not scanned. Each is reported and the command exits 1,',
      'unless --allow-skipped is given: it then reports them and exits by the rest.',
    ],
  },
  'scan-history': {
    summary: 'Scan shell history for credentials.',
    usage: [''],
  },
  'mcp-status': {
    summary: 'Show MCP protection status.',
    usage: ['', '--history'],
    flags: { '--history': 'Print the record of which server was handed which secrets, by name' },
    notes: [
      'Each protected server is shown with its program: pinned, changed since it',
      'was pinned, unpinned, or not pinnable with the reason. The record is',
      '~/.secretless-ai/mcp-history.jsonl, on this machine only.',
    ],
  },
  inventory: {
    summary: 'List the skills and instruction files assistants load here, with their hashes.',
    usage: ['[--json]'],
    flags: { '--json': 'The same listing as JSON' },
    notes: [
      'Covers the current directory and the home directory. Each file is shown as',
      'new, changed, unchanged or removed since the last listing. Files are read',
      'and hashed; nothing of them is sent.',
      'Exit 0 when every file was hashed and compared, 1 when one was not.',
    ],
  },
  feedback: {
    summary: 'Star, file an issue, or join the discussion.',
    usage: [''],
  },
  trust: {
    summary: 'Trust this repository\'s .secretless, so its profile: line is followed.',
    usage: [''],
    notes: [
      'Records the path of the nearest .secretless and the sha256 of its bytes in',
      '~/.secretless-ai/trusted-repositories.json. A file whose bytes change is',
      'untrusted again. The checks that look for stored values in text compare',
      'with every profile, trusted or not.',
    ],
  },
  diff: {
    summary: 'Show how secretless-managed files have changed vs a git ref (default HEAD).',
    usage: ['[<ref>]'],
  },
  clean: {
    summary: 'Scan and redact credentials in AI transcripts.',
    usage: ['[--dry-run] [--last] [--path <p>]'],
    flags: {
      '--dry-run': 'Report findings without redacting or marking secrets exposed',
      '--last': 'Only clean the most recent session per project',
      '--path': ['<p>', 'Scan a directory, or one .jsonl or .md file'],
    },
    notes: [
      'A redacted value that matches a stored secret marks that secret exposed',
      '(`secret list --needs-rotation`). To find the match, the stored values are',
      'read whenever a credential is found, on a dry run too, so a keychain store',
      'can ask to be unlocked.',
    ],
  },
  'clean-history': {
    summary: 'Redact credentials in shell history.',
    usage: ['[--dry-run]'],
    flags: { '--dry-run': 'Preview without modifying' },
    notes: [
      'A dry run writes nothing: it counts the files that would change and the',
      'lines that would be redacted. Without it, each changed file is backed up',
      'with a .bak extension first.',
    ],
  },
  run: {
    summary: 'Run a command with secrets injected into its environment.',
    usage: ['[--only KEY1,KEY2] [--allow-argv] -- <command> [args...]'],
    flags: {
      '--only': ['KEY1,KEY2', 'Inject only the named secrets'],
      '--allow-argv': 'Start the command even when a secret value is on its command line',
      '--profile': ['<name>', 'Read the secrets of this profile'],
    },
    notes: [
      'A secret value on the command line is visible in process listings (ps), so',
      'run refuses one of eight or more characters, verbatim or URL-encoded, unless',
      '--allow-argv is given. Shorter values are not checked. Let the command read',
      'the value from its environment instead.',
      '',
      'The command inherits the variables of the shell that starts it. With --only,',
      'one named after a stored secret that --only did not name is left out, and a',
      'line on standard error names it. Every other variable is passed on.',
    ],
  },
  env: {
    summary: 'Output export statements for the shell.',
    usage: ['[--only KEY1,KEY2]'],
    flags: {
      '--only': ['KEY1,KEY2', 'Export only the named secrets'],
      '--profile': ['<name>', 'Export the secrets of this profile'],
    },
    notes: [
      'Prints an export line for each stored secret, for a shell profile to read',
      `with eval: eval "$(${CLI_BARE} env)".`,
      'Refused in an AI agent runtime, where the output would enter the agent\'s',
      'context. To give one command a secret instead:',
      `  ${CLI_BARE} run --only NAME -- <command>`,
    ],
  },
  init: {
    summary: 'Set up protections for your AI tools.',
    usage: ['[dir] [--no-watch]'],
    flags: { '--no-watch': 'Leave the transcript watcher as it is, without asking to install it' },
    notes: [
      'For Claude Code, init also registers `hook --check-prompt` as a UserPromptSubmit',
      'hook, which refuses a prompt that holds a credential before it is sent. On a',
      'terminal, init then asks whether to install the transcript watcher (default',
      'yes); with no terminal to ask on, or with --no-watch, it leaves the watcher as',
      'it is and names `watch install`.',
    ],
  },
  doctor: {
    summary: 'Diagnose shell profile issues and plaintext git credential files.',
    usage: ['[--fix]'],
    flags: { '--fix': 'Apply the shell profile fixes it finds' },
    notes: [
      'Also reports ~/.git-credentials, ~/.config/git/credentials and ~/.netrc lines',
      'that hold a credential (count and line numbers, never values) and a',
      'credential.helper set to store. --fix does not change these.',
    ],
  },
  import: {
    summary: 'Import secrets from a .env file, or from a bundle written by `export`.',
    usage: ['<file>', '--detect', '<bundle> [--force]'],
    flags: {
      '--detect': 'Auto-find and import .env files',
      '--force': 'Replace names already in this machine\'s store (bundle only)',
    },
    notes: [
      'A bundle asks for its passphrase in the terminal, or reads SECRETLESS_EXPORT_PASSPHRASE.',
      'Nothing is written when the passphrase is wrong or a name already exists without --force.',
    ],
  },
  export: {
    summary: 'Write secrets to an encrypted bundle, to move them to another machine.',
    usage: ['--out <file>.secretless-bundle [--only KEY1,KEY2]'],
    flags: {
      '--out': ['<file>.secretless-bundle', 'The bundle to create; an existing file is never replaced'],
      '--only': ['KEY1,KEY2', 'Export only the named secrets'],
    },
    notes: [
      'The passphrase is asked for twice in the terminal, or read from SECRETLESS_EXPORT_PASSPHRASE;',
      'it is never accepted as an argument. Import the bundle with `import <bundle>`.',
    ],
  },
  setup: {
    summary: 'Set up secrets from the .secretless manifest.',
    usage: ['[--check] [--backend <type>]'],
    flags: {
      '--check': 'Check for missing required secrets without prompting (CI); a name set in the environment counts',
      '--backend': ['<type>', `Check or store in this backend instead of the configured one (${BACKENDS})`],
    },
    notes: [
      'Reads .secretless and prompts for each declared secret not yet stored.',
      'A name set in the environment counts as present, as CI provides it.',
      'Without a terminal, setup does not prompt, and exits 1 if a required',
      'secret is missing.',
      '',
      ...MANIFEST_FORMAT_HINT.split('\n'),
    ],
  },
  secret: {
    summary: 'Store, list, describe, retrieve, remove, sync or push secrets, and track exposed ones until rotated.',
    usage: [
      'set <NAME> [--description <text>] [--meta <key=value>]... [--no-shell-hook]',
      'set <NAME> --from-clipboard [--keep-clipboard] [--description <text>] [--meta <key=value>]... [--no-shell-hook]',
      'list [--long] [--json] [--app <name>] [--needs-rotation]',
      'list --all-profiles [--json]',
      'show [--json] <NAME>',
      'exposed <NAME> --where <note> [--at <date>]',
      'get [--force] <NAME>',
      'rm <NAME>',
      'sync --from <backend> [--only K1,K2 | --manifest <file>] [--dry-run] [--force]',
      'push <NAME[,NAME2...]> --to <azure-kv|vault|gcp-sm> [--vault <name>] [--as <names>] [--dry-run]',
    ],
    flags: {
      '--force': 'get: retrieve in non-interactive contexts; refused inside an AI agent runtime. sync: replace local values that differ',
      '--description': ['<text>', 'set: record what the secret is for'],
      '--meta': ['<key=value>', 'set: record a metadata field; repeatable; key= removes it'],
      '--from-clipboard': 'set: read the value from the clipboard, then clear it (recommended for a key copied from a web page)',
      '--keep-clipboard': 'set: with --from-clipboard, leave the value in the clipboard',
      '--no-shell-hook': 'set: leave the shell profile as it is, without asking to add the hook',
      '--long': 'list: show descriptions and metadata',
      '--app': ['<name>', 'list: only secrets recorded with --meta app=<name>'],
      '--needs-rotation': 'list: exposed secrets not yet rotated; exits 1 while any is open',
      '--all-profiles': 'list: the names each profile holds; exits 1 when a profile cannot be read',
      '--where': ['<note>', 'exposed: where the value was exposed (never the value)'],
      '--at': ['<date>', 'exposed: when, as 2026-10-07 or an ISO 8601 time (default now)'],
      '--json': 'list, show: machine-readable JSON output',
      '--from': ['<backend>', `sync: backend to copy from (${BACKENDS})`],
      '--only': ['K1,K2', 'sync: copy only the named secrets'],
      '--manifest': ['<file>', 'sync: copy the required names of this .secretless file'],
      '--dry-run': 'sync, push: report what each name would get (created, updated, a new version); write nothing',
      '--to': ['<target>', 'push: cloud store to write to (azure-kv, vault, gcp-sm)'],
      '--vault': ['<name>', 'push: the Azure Key Vault to write to (--to azure-kv)'],
      '--as': ['<names>', 'push: the names to use in the target, one per secret, in order'],
      '--profile': ['<name>', 'Use the store of this profile'],
    },
    notes: [
      'To store a key copied from a web page, use `set NAME --from-clipboard`: the value',
      'never reaches the command line, the screen or shell history, and the clipboard',
      'is cleared afterwards unless it changed since it was read. `set NAME` on a',
      'terminal prompts with input hidden.',
      'On a terminal, `set` asks before it adds a hook to ~/.zshenv or ~/.bashrc that',
      'exports every stored secret in each new shell; without a terminal, or with',
      '--no-shell-hook, it leaves the profile as it is. `run --only NAME -- <cmd>`',
      'gives one command one secret without the hook.',
      'Descriptions and metadata are not secrets: they are kept beside the store in',
      'plain text and printed by `show` and `list --long`. Values never are.',
      'Keys are free-form; app, provider, scopes, tokenTtl, redirectUri and expiresAt',
      'are conventions, not a schema. Without --description or --meta, `set` keeps',
      'what was recorded before, so rotating a value does not erase it.',
      'sync copies by name into this machine\'s store; values are never printed.',
      'Without --only or --manifest it copies the required names of ./.secretless.',
      'A local value that differs is left as is and reported unless --force is given.',
      'push sends each value in an HTTPS request body, never on a command line, and',
      'prints the identifier, version and the reference to use next; never the value.',
      'A name not stored here stops the push before anything is written.',
      '`exposed` records exposedAt and exposedWhere in the metadata. `set` with a',
      'different value closes the exposure and records rotatedAt; the same value',
      'leaves it open. `clean` and `watch` mark a stored secret exposed when they',
      'redact its value. A value written by `sync`, `import` (a .env file or a',
      'bundle) or `setup` closes or leaves an exposure the same way, but those',
      'commands do not print which; `list --needs-rotation` shows what is open.',
      'When `get` finds no NAME, and another profile holds it, that profile is',
      'named (never the value); `run --only NAME` does the same.',
      'A missing NAME, an unknown subcommand and an unknown option are usage',
      'errors: each exits 2.',
    ],
  },
  watch: {
    summary: 'Monitor transcripts in real time.',
    usage: ['<start|stop|status|install|uninstall> [--dir <path>]...'],
    flags: { '--dir': 'start, install: a directory to watch besides the default; repeatable' },
    notes: [
      'start       Start watching (foreground)',
      'stop        Stop the watcher',
      'status      Check if watcher is running, and which directories it covers',
      'install     Start the watcher in the background; on macOS also at each login (LaunchAgent)',
      'uninstall   Remove LaunchAgent and stop the watcher',
      '',
      'The default directory is projects/ under the Claude Code configuration',
      'directory: ~/.claude, or CLAUDE_CONFIG_DIR where that is set. Each file redacted',
      'is logged to ~/.secretless-ai/watch.log and shown as a desktop notification',
      '(osascript on macOS, notify-send on Linux), naming the pattern and never the value.',
    ],
  },
  hook: {
    summary: 'Manage the pre-commit secret scanner.',
    usage: ['<install|uninstall|status>', '--check-only', '--check-prompt'],
    flags: {
      '--check-only': 'Session check (for PreToolUse hooks)',
      '--check-prompt': 'Prompt check (for UserPromptSubmit hooks): reads the prompt on stdin and exits 2 when it holds a credential',
    },
    notes: [
      '--check-prompt compares the prompt with the credential catalog and with the values',
      'of the stored secrets, in this process. The stored values are read through the',
      'configured backend: a local read for the local store and the OS keychain; for Vault',
      'and GCP Secret Manager a request to that service, and for 1Password a run of the op',
      'CLI, whenever the value cache (300 s by default) has expired. A refusal names the',
      'pattern or the stored secret, never the value. A variable reference such as',
      '$API_KEY, or a documented example key, is not refused. init registers it for',
      'Claude Code.',
    ],
  },
  'git-credential': {
    summary: 'Serve a stored token to git over HTTPS, instead of a plaintext credential file.',
    usage: [
      'install --host <host> --name <NAME> [--username <user>]',
      'uninstall --host <host>',
    ],
    flags: {
      '--host': ['<host>', 'Host name, with :port if the remote uses one (github.com)'],
      '--name': ['<NAME>', 'Secret store name holding the token (GITHUB_TOKEN)'],
      '--username': ['<user>', 'Username to send (default: the remote URL\'s, else x-access-token)'],
    },
    notes: [
      'install adds an empty entry and this helper to credential.https://<host>.helper',
      'in the global git config. The empty entry keeps other helpers, such as store,',
      'from being asked for that host or handed the token. No value is written to any',
      'config file. uninstall removes those two entries and nothing else.',
      'get, store and erase are run by git. get answers only https requests for its',
      'host and refuses when stdin or stdout is a terminal; store and erase write nothing.',
    ],
  },
  warm: {
    summary: 'Warm the biometric session (Touch ID on macOS).',
    usage: ['[--ttl <duration>] [--no-broker]'],
    flags: {
      '--ttl': ['<duration>', 'Set session TTL (300, 5m, 1h, 1d)'],
      '--no-broker': 'Skip auto-starting the broker daemon',
    },
  },
  install: {
    summary: 'Install the broker as a login daemon (macOS).',
    usage: ['', 'uninstall', 'status'],
  },
  'protect-mcp': {
    summary: 'Encrypt MCP server secrets.',
    usage: ['[--backend <type>]'],
    flags: { '--backend': ['<type>', `Backend for the MCP secrets (${BACKENDS})`] },
  },
  'mcp-pin': {
    summary: 'Pin a protected MCP server to its program as it is now.',
    usage: ['<server>', '<client>/<server>', '--all'],
    flags: { '--all': 'Every protected server' },
    notes: [
      'A server whose program is not the pinned one does not start. Look at what',
      'changed (mcp-status prints it), then run this to accept it.',
    ],
  },
  'mcp-unprotect': {
    summary: 'Restore original MCP configs.',
    usage: [''],
  },
  ignore: {
    summary: 'Append a path or glob to .secretlessignore, so the scanner skips that path and reports it as excluded (exit 1).',
    usage: ['<path>', '--pattern <glob>'],
    flags: { '--pattern': ['<glob>', 'Append a glob pattern rather than a path'] },
  },
  telemetry: {
    summary: 'Show or change usage telemetry.',
    usage: ['[on|off|status]'],
    notes: [
      'on       Send usage events, each with the per-machine install ID',
      'off      Send nothing',
      'status   Show the current setting (the default with no action), and the',
      '         one action that would change it',
    ],
  },
  rules: {
    summary: 'List, create or test custom deny rules.',
    usage: ['', 'init', 'test <pattern> [--env|--file|--bash]'],
    flags: {
      '--env': 'Test the pattern as an environment variable rule',
      '--file': 'Test the pattern as a file rule',
      '--bash': 'Test the pattern as a bash command rule',
    },
  },
  backend: {
    summary: 'Show or change the secret storage backend.',
    usage: ['', 'set <type>', 'list', 'purge [--prefix mcp|secret] [--yes]'],
    flags: {
      '--yes': 'Skip the confirmation prompt (purge)',
      '--prefix': ['mcp|secret', 'Limit purge to one kind of entry'],
      '--from': ['<backend>', `Source backend (${BACKENDS})`],
      '--to': ['<backend>', `Destination backend (${BACKENDS})`],
    },
  },
  migrate: {
    summary: 'Migrate secrets between backends.',
    usage: ['--from <backend> --to <backend>'],
    flags: {
      '--from': ['<backend>', `Backend to read secrets from (${BACKENDS})`],
      '--to': ['<backend>', `Backend to write them to (${BACKENDS})`],
    },
  },
  cache: {
    summary: 'Secret cache (reduces OS auth prompts for keychain/1password).',
    usage: ['', 'ttl <duration>', 'clear'],
    notes: [
      'ttl <duration>   Set TTL (5m, 1h, 1d, off)',
      'clear            Clear cached secrets',
    ],
  },
  scope: {
    summary: 'Discover and check the permissions an agent uses.',
    usage: ['discover <name>', 'check <name>', 'list', 'reset <name>'],
  },
  broker: {
    summary: 'Control the credential broker daemon.',
    usage: [
      'start [options]', 'stop', 'status', 'try [--replay-refusal]',
      'check <id> [--grant <grant://name>] [--path <path>] [--grant-file <path>]',
      'connect <id> --token-endpoint <url> [--client-id <id>] --grant <grant://name> --trust-class <class> [--min-trust-level <n>] [--oasb-level <floor>] --scope <scope> --audience <url> --ttl <seconds> [--grant-file <path>]',
      'issuer export --out <dir> [--grant-file <path>] [--no-previous]',
    ],
    flags: {
      '--aim-url': ['<url>', 'AIM server URL for identity verification'],
      '--aim-token': ['<token>', 'Bearer token for AIM auth; prefer env SECRETLESS_AIM_TOKEN (a flag value shows in ps and shell history)'],
      '--port': ['<port>', 'HTTP port (default: 19421)'],
      '--grant-file': ['<path>', 'Grant file path (turns on POST /grant)'],
      '--agent-atx': ['<path>', 'Agent credential file (turns on /g/<grant>/)'],
      '--policy-file': ['<path>', 'Policy file path (turns on POST /resolve)'],
      '--no-resolve': 'Keep POST /resolve off (default policy file not read)',
      '--replay-refusal': 'try only: replay the stand-in token endpoint\'s refusal',
      '--grant': ['<grant>', 'check: the grant to check, when the provider has several; connect: the grant the new binding is for'],
      '--path': ['<path>', 'check only: the path of the audience the GET is made on (default: /)'],
      '--token-endpoint': ['<url>', 'connect only: the URL of the new provider\'s OAuth token endpoint'],
      '--client-id': ['<id>', 'connect only: the client id the provider registered for the broker'],
      '--trust-class': ['<class>', 'connect only: the capability an agent must hold for the grant'],
      '--min-trust-level': ['<n>', 'connect only: the lowest trust level the grant admits'],
      '--oasb-level': ['<floor>', 'connect only: the lowest OASB level the grant admits, such as \'>=L2\''],
      '--scope': ['<scope>', 'connect only: the scope the broker asks the provider for'],
      '--audience': ['<url>', 'connect only: the origin of the API the token is for'],
      '--ttl': ['<seconds>', 'connect only: the longest life of a credential under the grant'],
      '--out': ['<dir>', 'issuer export only: folder the two files are written under'],
      '--no-previous': 'issuer export only: leave the previous key out of the key set',
    },
    notes: [
      'POST /grant and POST /resolve are on only when their files load. With no',
      'path given, the broker loads ~/.secretless-ai/broker-grants.json and',
      '~/.secretless-ai/broker-policies.json when they exist. A path named on the',
      'command line must exist.',
      '',
      'Serve grants only:',
      `  ${CLI} broker start --grant-file <path> --no-resolve`,
      '',
      'Serve one agent\'s API calls under its grants. The agent sets its API base',
      'URL to http://127.0.0.1:<port>/g/<grant> and sends the broker token as its',
      'bearer token:',
      `  ${CLI} broker start --grant-file <path> --agent-atx <path>`,
      '',
      'Watch one grant work end to end on this machine, against a local stand-in',
      'token endpoint and API, then watch one refused:',
      `  ${CLI} broker try`,
      `  ${CLI} broker try --replay-refusal`,
      '',
      'Test one provider of the grant file against its real token endpoint and API.',
      'It prints ok only after a token and a 2xx answer from the API:',
      `  ${CLI} broker check <id> --path /orders`,
      '',
      'Add one exchange provider and one binding to the grant file. The file is',
      'replaced only by one that loads, an id that is there is never overwritten,',
      'and no request is made. The broker reads the file at start:',
      `  ${CLI} broker connect orders-idp --token-endpoint https://idp.example.com/token \\`,
      '    --grant grant://orders-db --trust-class orders:read --scope orders.read \\',
      '    --audience https://api.example.com --ttl 300',
      '',
      'Write the discovery document and key set a verifier reads the broker\'s keys',
      'from, for the grant file named or ~/.secretless-ai/broker-grants.json:',
      `  ${CLI} broker issuer export --out <dir>`,
    ],
  },
  vault: {
    summary: 'Identity vault (requires @opena2a/aim-core).',
    usage: [
      'init',
      'register <namespace> [options]',
      'list',
      'rotate <namespace> [--env <VAR>]',
      'rotate [--env <VAR>] -- <namespace>',
      'revoke <namespace>',
      'exec <namespace> [--env-name <VAR>] -- <command> [args...]',
      'audit [--limit <n>] [--since <ISO-date>] [--namespace <ns>]',
      'scan [dir]',
      'test',
      'migrate [--env-file <path>] [--dry-run]',
    ],
    flags: {
      '--name': ['<name>', 'Agent name (init)'],
      '--value': ['<value>', 'Value as an argument (shell history keeps it); omit it to be prompted'],
      '--env': ['<VAR>', 'Read the value from an environment variable'],
      '--description': ['<desc>', 'Namespace description'],
      '--operations': ['<ops>', 'Comma-separated: read,write,delete,admin'],
      '--url-patterns': ['<pats>', 'Comma-separated URL patterns'],
      '--limit': ['<n>', 'Max audit events to show (default: 50)'],
      '--since': ['<ISO-date>', 'Audit events after this timestamp'],
      '--namespace': ['<ns>', 'Filter audit events by namespace'],
      '--env-name': ['<VAR>', 'Env var name for the credential (default: NAMESPACE)'],
      '--env-file': ['<path>', 'Migrate from a .env file'],
      '--dry-run': 'Preview the migration without writing',
    },
    notes: [
      'register and rotate read the value from a prompt, a pipe or --env <VAR>, which',
      'keeps it out of shell history and the process list.',
    ],
  },
};

/** `--path <p>` for a value-taking flag, `--dry-run` otherwise. */
function label(flag: string, takesValue: boolean, doc: FlagDoc | undefined): string {
  if (!takesValue) return flag;
  const placeholder = Array.isArray(doc) ? doc[0] : '<value>';
  return `${flag} ${placeholder}`;
}

function description(doc: FlagDoc | undefined): string {
  if (doc === undefined) return '';
  return Array.isArray(doc) ? doc[1] : doc;
}

/**
 * Print help for one registered verb. A token that is not a key of `VERBS`
 * (`--help` itself, `-h`, or an unknown command) gets the global help, which is
 * what the interception printed for everything before this module existed.
 */
export function printCommandHelp(verb: string): void {
  const spec = VERBS[verb];
  if (!spec) {
    printHelp();
    return;
  }
  const doc = DOCS[verb] ?? { summary: `Run \`${verb}\`.`, usage: ['[options]'] };
  const banner = IS_EMBEDDED ? '' : `  Secretless v${VERSION}\n`;

  const rows: Array<[string, string]> = Object.keys(spec.flags).map((flag) => [
    label(flag, spec.flags[flag], doc.flags?.[flag]),
    description(doc.flags?.[flag]),
  ]);
  rows.push(['-h, --help', 'Show this help']);
  const width = Math.max(...rows.map(([l]) => l.length)) + 3;

  const lines: string[] = [];
  lines.push('');
  if (banner) lines.push(banner.replace(/\n$/, ''));
  lines.push(`  ${doc.summary}`);
  lines.push('');
  lines.push('  Usage:');
  for (const u of doc.usage) {
    lines.push(`    ${CLI} ${verb}${u ? ` ${u}` : ''}`);
  }
  lines.push('');
  lines.push('  Options:');
  for (const [l, d] of rows) {
    // A description too long for its row continues under itself, so an option
    // line stays inside 80 columns as the notes do.
    const row = d ? wrapList(d.split(' '), ' '.repeat(width), ' ', l.padEnd(width)) : [l];
    for (const line of row) lines.push(`    ${line}`);
  }
  if (doc.notes && doc.notes.length > 0) {
    lines.push('');
    for (const n of doc.notes) lines.push(n ? `    ${n}` : '');
  }
  lines.push('');
  lines.push(`  Run \`${CLI} --help\` for every command.`);
  lines.push('');
  console.log(lines.join('\n'));
}
