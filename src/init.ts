/**
 * Initialize Secretless for a project.
 * Auto-detects AI tools and installs appropriate protections.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { detectAITools, toolDisplayName, AIDER_IGNORE_FILE, type AITool } from './detect';
import { SECRET_FILE_PATTERNS, CREDENTIAL_PATTERNS, KNOWN_EXAMPLE_KEYS, PLACEHOLDER_INDICATORS } from './patterns';
import { loadCustomRulesDetailed, customRulesToDenyRules, customRulesToHookBlocks, customRulesToFilePatterns, filePatternToDenyRules, filesystemPathForm, mergeRules } from './custom-rules';
import type { CustomRules, RulesFileIssue } from './custom-rules';
import { scan, newScanStats, coverageIncomplete } from './scan';
import { commandPrefixForHooks, missingPrefixTarget, resolveHookPrefix, targetCheck } from './hook-prefix';
import { shellQuote } from './env';
import { VERSION } from './commands/utils';

/**
 * The names the guard hook keeps beside SECRET_FILE_PATTERNS: `*.env`
 * (`prod.env`), `.netrc` and the store folder of older versions. They are
 * added to the list's own entries, never in place of one.
 */
const GUARD_ONLY_FILE_PATTERNS: readonly string[] = ['*.env', '.netrc', '.secretless-ai/'];

/** SECRET_FILE_PATTERNS sorted into the shapes the guard hook's rules match. */
export interface SecretFileRuleParts {
  /** `*.key` gives `key`: a suffix of the file name. */
  extensions: string[];
  /** `.npmrc`: a whole file name. */
  dotfileNames: string[];
  /** `.ssh/*` gives `.ssh/`, `secrets/` stays: text anywhere in the path. */
  pathFragments: string[];
  /** The tool's own store folders, which the data-directory rule refuses to every program. */
  storeFragments: string[];
}

/**
 * The one reading of SECRET_FILE_PATTERNS every secret-file rule of the guard
 * hook is made from: the file-path rule (Read, Grep, Glob, Edit, Write), the
 * Bash rule for a reader followed by a secret-file name, the one-liner rule and
 * the data-directory rule. An entry added to the list is refused on the file
 * path and on the shell path without a second edit, and
 * src/guard-secret-file-list.test.ts fails when the two paths differ for an
 * entry. An entry of a shape not named here is matched as text anywhere in the
 * path, so it is refused rather than passed over.
 */
export function secretFileRuleParts(patterns: readonly string[] = SECRET_FILE_PATTERNS): SecretFileRuleParts {
  const parts: SecretFileRuleParts = { extensions: [], dotfileNames: [], pathFragments: [], storeFragments: [] };
  const add = (list: string[], value: string): void => {
    if (value && !list.includes(value)) list.push(value);
  };
  for (const raw of [...GUARD_ONLY_FILE_PATTERNS.filter((p) => p.startsWith('*.')), ...patterns, ...GUARD_ONLY_FILE_PATTERNS.filter((p) => !p.startsWith('*.'))]) {
    const p = raw.trim();
    const ext = p.match(/^\*\.([A-Za-z0-9]+)$/);
    if (ext) add(parts.extensions, ext[1].toLowerCase());
    else if (p.startsWith('.') && !p.includes('/') && !p.includes('*')) add(parts.dotfileNames, p.toLowerCase());
    else {
      const fragment = p.replace(/^\*+|\*+$/g, '').toLowerCase();
      add(fragment.includes('secretless-ai') ? parts.storeFragments : parts.pathFragments, fragment);
    }
  }
  return parts;
}

const SECRET_FILE_RULE_PARTS = secretFileRuleParts();

/**
 * Secret file extensions, matched as a suffix (`server.key`, `prod.env`): the
 * `*.ext` entries of SECRET_FILE_PATTERNS, and `env`. The suffix-form Read,
 * Grep and Bash deny rules init writes for Claude Code (`Read(*.key)`,
 * `Bash(cat *.key)`, ...), the guard hook's file-path rule and its command
 * rule (SECRET_FILE_EXT) are generated from this list.
 */
export const SECRET_FILE_EXTENSIONS: readonly string[] = SECRET_FILE_RULE_PARTS.extensions;

interface InitResult {
  toolsDetected: AITool[];
  toolsConfigured: AITool[];
  filesCreated: string[];
  filesModified: string[];
  /**
   * Hardcoded credentials in the project, as `secretless-ai scan` counts them:
   * the same walk, patterns and placeholder check, over project files only.
   */
  secretsFound: number;
  /**
   * True when the scan behind `secretsFound` did not read the whole tree (it
   * stopped at the file cap, a path could not be read, or a file was skipped
   * for size), so the count is a lower bound rather than a result.
   */
  secretsScanIncomplete: boolean;
  /**
   * Total deny rules now in `.claude/settings.json` after merge. Useful for
   * rendering "21 deny patterns" in the configured-tools line.
   */
  denyRulesTotal: number;
  /**
   * Deny rules added during this `init` invocation. Zero when re-running
   * over an already-configured project. Used by `runInit` to tell the user
   * "Added 21 deny patterns" vs "Already up to date".
   */
  denyRulesAdded: number;
  /**
   * Deprecated deny rules pruned during this `init` invocation (migration).
   * Non-zero when an older config carried a broad glob (e.g. `Read(.env*)`)
   * that newer versions replaced with enumerated rules. Lets `runInit` report
   * "removed N deprecated pattern(s)" so a re-run isn't a silent no-op.
   */
  denyRulesRemoved: number;
  /**
   * True when the managed guard hook (`.claude/hooks/secretless-guard.sh`) was
   * rewritten this run because its content differed from the text `init`
   * generates. Older `init` only wrote the hook when absent, so an outdated
   * hook would persist across upgrades. A difference is not proof of an older
   * version: `hooksReplaced` carries what was replaced.
   */
  hookRefreshed: boolean;
  /**
   * The generated hooks this run replaced because they differed from the text
   * it writes, each with the digest of the bytes it replaced and where a copy
   * of them was kept.
   */
  hooksReplaced: ReplacedHook[];
  /**
   * The prefix the Stop hook command carries when this copy runs from the
   * npx cache: npm may remove that copy, so the versioned npx form was
   * written in place of its path. Unset otherwise.
   */
  hookPrefixFromNpxCache?: string;
  /**
   * True when this run wrote the UserPromptSubmit prompt-check hook into
   * `.claude/settings.json` (#237): a fresh install, or an install made before
   * the check existed. False when it was already there.
   */
  promptCheckAdded: boolean;
  /**
   * Set when `.claude/settings.json` exists but could not be merged into, so
   * `init` deliberately left it untouched. Its presence means the deny rules
   * and the guard-hook wiring were NOT installed: the guard script on disk is
   * inert until settings.json references it, so the project is unprotected.
   * `runInit` reports this and exits non-zero — an init that configured
   * nothing is not a pass.
   */
  settingsUnusable?: { path: string; kind: SettingsUnusableKind; reason: string };
  /**
   * Set when `.secretless-rules.yaml` exists but part or all of it could not
   * be honoured. 'unrecognised-content': the parser did not read some lines,
   * so the patterns on them generate no deny rules (any lines that WERE read
   * are still applied). 'load-error': the file was refused outright (e.g.
   * unsafe pattern characters) and none of it was applied. Either way the
   * operator wrote restrictions that are not in force, so `runInit` reports
   * it and exits non-zero — silence here is the defect this field closes.
   */
  rulesFileProblem?:
    | { kind: 'unrecognised-content'; issues: RulesFileIssue[] }
    | { kind: 'load-error'; reason: string };
  /**
   * Project-relative paths `init` refused to write through, with the tool
   * each was for. A path is refused when it, or a directory on the way to
   * it, is a symbolic link, is not the kind of entry the layout needs, or
   * resolves outside the project, and when it is a file with more than one
   * hard link. The tool is then absent from
   * `toolsConfigured` and nothing was written for it: following a link out
   * of the project would create or append to a file the user never pointed
   * `init` at.
   */
  pathsRefused: Array<{ tool: AITool; path: string; reason: string }>;
}

/** The two scripts `init` generates for Claude Code to execute. */
export type ManagedHookKind = 'guard' | 'output-check';

/** A generated hook `init` found different from the text it writes, and replaced. */
export interface ReplacedHook {
  /** The script, relative to the project. */
  file: string;
  kind: ManagedHookKind;
  /** SHA-256 of the replaced bytes, in hex. */
  sha256: string;
  /** Where the replaced bytes were copied. Unset when they could not be. */
  copy?: string;
  /** Why no copy was kept. */
  copyError?: string;
}

/**
 * Deny rules that older versions of `init` generated but newer versions no
 * longer do — `init` prunes these on every run so an upgrade actually migrates
 * an existing `.claude/settings.json` instead of leaving stale rules in place.
 *
 * `Read(.env*)` / `Grep(*.env*)`: broad globs replaced (0.18.1, #82) by an
 * enumerated real-env-file list so committed templates (`.env.example` etc.)
 * are no longer blocked. The enumerated replacements are re-added in the same
 * run, so pruning here never leaves a real env file unprotected.
 */
export const DEPRECATED_DENY_RULES: readonly string[] = [
  'Read(.env*)',
  'Grep(*.env*)',
];

/**
 * Initialize Secretless protections for the project.
 * This is the main entry point called by `npx secretless-ai init`.
 */
export function init(projectDir: string): InitResult {
  const result: InitResult = {
    toolsDetected: [],
    toolsConfigured: [],
    filesCreated: [],
    filesModified: [],
    secretsFound: 0,
    secretsScanIncomplete: false,
    denyRulesTotal: 0,
    denyRulesAdded: 0,
    denyRulesRemoved: 0,
    hookRefreshed: false,
    hooksReplaced: [],
    promptCheckAdded: false,
    pathsRefused: [],
  };

  // Detect AI tools
  const detected = detectAITools(projectDir);
  result.toolsDetected = detected.map(d => d.tool);

  // If no tools detected, default to Claude Code (most common for npx users)
  if (detected.length === 0) {
    detected.push({
      tool: 'claude-code',
      configDir: '.claude',
      settingsFile: '.claude/settings.json',
      instructionFiles: ['CLAUDE.md'],
      hooksSupported: true,
    });
  }

  // Count existing secrets the way the `scan` the warning points to does
  const counted = countProjectCredentials(projectDir);
  result.secretsFound = counted.found;
  result.secretsScanIncomplete = counted.incomplete;

  // Load custom rules HERE, not inside configureClaudeCode: a rules file that
  // cannot be honoured must reach the result even when Claude Code is not
  // among the configured tools — otherwise an operator with only .cursorrules
  // and a broken rules file gets exit 0 and no mention of it. The previous
  // bare catch inside configureClaudeCode was worse still: a file refused for
  // unsafe patterns configured nothing and `init` exited 0.
  let projectCustomRules: CustomRules | null = null;
  try {
    const loaded = loadCustomRulesDetailed(projectDir);
    projectCustomRules = loaded.rules;
    if (loaded.status === 'unrecognised-content') {
      result.rulesFileProblem = { kind: 'unrecognised-content', issues: loaded.issues ?? [] };
    }
  } catch (err) {
    result.rulesFileProblem = {
      kind: 'load-error',
      reason: err instanceof Error ? err.message : String(err),
    };
  }

  // Configure each detected tool
  for (const tool of detected) {
    switch (tool.tool) {
      case 'claude-code':
        configureClaudeCode(projectDir, result, projectCustomRules);
        break;
      case 'cursor':
        configureCursor(projectDir, result);
        break;
      case 'copilot':
        configureCopilot(projectDir, result);
        break;
      case 'windsurf':
        configureWindsurf(projectDir, result);
        break;
      case 'cline':
        configureCline(projectDir, result);
        break;
      case 'aider':
        configureAider(projectDir, result);
        break;
    }
    // A tool whose settings file we refused to touch was not configured.
    // Listing it under "Configured:" would restore the defect this release
    // exists to fix, one line further down the same output.
    if (tool.tool === 'claude-code' && result.settingsUnusable) continue;
    // Likewise a tool whose instruction path was refused (a symbolic link, or
    // a destination outside the project) had nothing written for it.
    if (result.pathsRefused.some(r => r.tool === tool.tool)) continue;
    result.toolsConfigured.push(tool.tool);
  }

  return result;
}

// ============================================================================
// Claude Code Configuration
// ============================================================================

const GUARD_FILE = 'secretless-guard.sh';
const OUTPUT_CHECK_NAME = 'secretless-output-check';
const OUTPUT_CHECK_FILE = `${OUTPUT_CHECK_NAME}.cjs`;

/**
 * How a generated hook script compares with the text this version of `init`
 * writes for it. `unreadable` is a script that could not be read and, for the
 * guard, a rules file that could not be loaded: the guard `init` writes
 * carries those rules, so without them there is nothing to compare with, and
 * that is never read as `current`.
 */
export type ManagedHookState = 'current' | 'differs' | 'missing' | 'unreadable';

/**
 * Compare a generated hook script with the text this version writes for it,
 * byte for byte. `kind` defaults to the one the file name names. The guard is
 * generated from the rules file in the directory `init` writes
 * `.claude/hooks/` under, loaded the way `init` loads it there. Neither text
 * carries a path or anything else that differs between two copies of one
 * version, so a byte comparison is stable across projects and machines. Each
 * names the version that wrote it, so a script another version wrote differs.
 */
export function compareManagedHook(file: string, kind?: ManagedHookKind): { state: ManagedHookState; reason?: string } {
  const name = path.basename(file);
  const which = kind ?? (name === GUARD_FILE ? 'guard' : name === OUTPUT_CHECK_FILE ? 'output-check' : null);
  if (!which) return { state: 'unreadable', reason: `${name} is not a script init writes` };

  let bytes: Buffer;
  try {
    bytes = fs.readFileSync(file);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return { state: 'missing' };
    return { state: 'unreadable', reason: (err as Error).message };
  }

  let text: string;
  if (which === 'output-check') {
    text = generateClaudeOutputCheckScript();
  } else {
    try {
      text = generateClaudeHookScript(loadCustomRulesDetailed(path.resolve(file, '..', '..', '..')).rules);
    } catch (err) {
      // `init` writes the guard without rules it cannot load, and exits 1.
      return { state: 'unreadable', reason: (err as Error).message.split('\n')[0].replace(/:$/, '') };
    }
  }
  return { state: bytes.equals(Buffer.from(text, 'utf-8')) ? 'current' : 'differs' };
}

/** `compareManagedHook` for the state alone. */
export function managedHookState(file: string): ManagedHookState {
  return compareManagedHook(file).state;
}

/** Where `init` keeps the bytes of a generated hook it replaced. */
export function replacedHooksDir(): string {
  return path.join(os.homedir(), '.secretless-ai', 'replaced');
}

/**
 * Copy the bytes of a generated hook `init` is about to replace to
 * `~/.secretless-ai/replaced/<UTC yyyymmddThhmmssZ>-<file name>`, the
 * directory at 0700 and the copy at 0600. A copy that cannot be written is
 * reported in `copyError`, and the caller replaces the hook anyway.
 */
function keepReplacedHook(bytes: Buffer, file: string, kind: ManagedHookKind): ReplacedHook {
  const record: ReplacedHook = { file, kind, sha256: crypto.createHash('sha256').update(bytes).digest('hex') };
  try {
    const dir = replacedHooksDir();
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    // A link here would put the copy, and the mode below, on another path.
    if (!fs.lstatSync(dir).isDirectory()) throw new Error(`${dir} is not a directory`);
    fs.chmodSync(dir, 0o700);
    const stamp = new Date().toISOString().replace(/\.\d+Z$/, 'Z').replace(/[-:]/g, '');
    for (let n = 1; !record.copy; n++) {
      const copy = path.join(dir, n === 1 ? `${stamp}-${path.basename(file)}` : `${stamp}-${n}-${path.basename(file)}`);
      try {
        // `wx` creates a new file or fails, so nothing at that name, a link
        // included, is written through.
        fs.writeFileSync(copy, bytes, { mode: 0o600, flag: 'wx' });
        record.copy = copy;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST' || n >= 100) throw err;
      }
    }
  } catch (err) {
    record.copyError = (err as Error).message;
  }
  return record;
}

/**
 * Write a generated hook unless the file already holds exactly that text, and
 * say whether one that differed was replaced. A difference is not assumed to
 * come from an older version: it may be an edit, so its bytes are kept before
 * the file is replaced, and the control is restored whether or not they could
 * be.
 */
function writeManagedHook(hooksDir: string, name: string, kind: ManagedHookKind, text: string, result: InitResult): boolean {
  const file = path.join(hooksDir, name);
  const shown = `.claude/hooks/${name}`;
  if (!fs.existsSync(file)) {
    fs.writeFileSync(file, text, { mode: 0o755 });
    result.filesCreated.push(shown);
    return false;
  }
  const current = fs.readFileSync(file);
  if (current.equals(Buffer.from(text, 'utf-8'))) return false;
  result.hooksReplaced.push(keepReplacedHook(current, shown, kind));
  fs.writeFileSync(file, text, { mode: 0o755 });
  result.filesModified.push(shown);
  return true;
}

function configureClaudeCode(
  projectDir: string,
  result: InitResult,
  projectCustomRules: CustomRules | null,
): void {
  const claudeDir = path.join(projectDir, '.claude');
  const hooksDir = path.join(claudeDir, 'hooks');

  // Ensure directories exist
  fs.mkdirSync(hooksDir, { recursive: true });

  // 1. Install (or refresh) the PreToolUse guard hook. The hook is a managed
  // file we own — older `init` only wrote it when absent, so an outdated hook
  // (e.g. one without the template-exempt arm shipped in 0.18.1) would survive
  // an upgrade. Regenerate and compare: write only when the content differs, so
  // a fresh project Creates it and an upgraded project Modifies it in place.
  if (writeManagedHook(hooksDir, GUARD_FILE, 'guard', generateClaudeHookScript(projectCustomRules), result)) {
    result.hookRefreshed = true;
  }

  // The PostToolUse output check is managed the same way: regenerated, written
  // only when it differs. It covers what the guard above cannot see (#129).
  writeManagedHook(hooksDir, OUTPUT_CHECK_FILE, 'output-check', generateClaudeOutputCheckScript(), result);

  // 2. Update settings.json with hook config and deny rules.
  //
  // A settings file we cannot merge into is never overwritten. Writing a
  // Secretless-only document over it would discard every user key with no
  // backup, so `init` reports the refusal and leaves the file byte-identical
  // (#122). CLAUDE.md handling below still runs — it is additive and safe.
  const settingsPath = path.join(claudeDir, 'settings.json');
  // Which list names the file is decided by whether the path is there before
  // this run writes it, taken here: a file this run creates is not one it
  // modified. An existing empty file reads as `absent` below and still counts
  // as existing, so it is listed as modified.
  const settingsList = fs.existsSync(settingsPath) ? result.filesModified : result.filesCreated;
  const listSettings = (): void => {
    if (!settingsList.includes('.claude/settings.json')) settingsList.push('.claude/settings.json');
  };
  const read = readSettingsFile(settingsPath);
  if (read.status === 'unusable') {
    result.settingsUnusable = {
      path: '.claude/settings.json',
      kind: read.kind,
      reason: read.reason,
    };
    // No Stop hook is added on this path, so the block says nothing about a cleanup.
    addSecretlessInstructions(path.join(projectDir, 'CLAUDE.md'), 'claude-code', result, '', false);
    return;
  }
  const settings = read.status === 'ok' ? read.data : {};

  // Add hooks config
  if (!settings.hooks) settings.hooks = {};
  if (!settings.hooks.PreToolUse) settings.hooks.PreToolUse = [];

  const hookExists = settings.hooks.PreToolUse.some(
    (h: any) => h.hooks?.some((hh: any) => hh.command?.includes('secretless-guard'))
  );

  if (!hookExists) {
    settings.hooks.PreToolUse.push({
      matcher: 'Read|Grep|Glob|Bash|Write|Edit',
      hooks: [{
        type: 'command',
        command: '"$CLAUDE_PROJECT_DIR"/.claude/hooks/secretless-guard.sh',
      }],
    });
    listSettings();
  }

  // Add the PostToolUse output check for Bash. Bash is the channel #129 names:
  // a command that fetches credentials over the network names no local path,
  // so nothing that runs before it has anything to match. Read, Grep and Glob
  // are gated on the path they open.
  if (!settings.hooks.PostToolUse) settings.hooks.PostToolUse = [];

  const outputCheckExists = settings.hooks.PostToolUse.some(
    (h: any) => h.hooks?.some((hh: any) => hh.command?.includes(OUTPUT_CHECK_NAME))
  );

  if (!outputCheckExists) {
    settings.hooks.PostToolUse.push({
      matcher: 'Bash',
      hooks: [{
        type: 'command',
        command: `"$CLAUDE_PROJECT_DIR"/.claude/hooks/${OUTPUT_CHECK_FILE}`,
      }],
    });
    listSettings();
  }

  // Add Stop hook for transcript cleaning after conversations
  if (!settings.hooks.Stop) settings.hooks.Stop = [];

  // A Stop hook an earlier `init` wrote is brought to the current command, so
  // a re-run replaces an unversioned prefix or a node path that has moved.
  const hookPrefix = resolveHookPrefix();
  if (hookPrefix.npxCache) result.hookPrefixFromNpxCache = hookPrefix.prefix;
  const stopCommand = stopHookCommand(hookPrefix.prefix);
  for (const h of settings.hooks.Stop) {
    if (!Array.isArray(h?.hooks)) continue;
    for (const hh of h.hooks) {
      if (hh && isOwnStopCommand(hh.command) && hh.command !== stopCommand) {
        hh.command = stopCommand;
        listSettings();
      }
    }
  }

  const hasTranscriptHook = hasTranscriptStopHook(settings.hooks.Stop);

  if (!hasTranscriptHook) {
    settings.hooks.Stop.push({
      matcher: '',
      hooks: [{
        type: 'command',
        command: stopCommand,
      }],
    });
  }

  // The prompt check (#237): a UserPromptSubmit hook that refuses a prompt
  // holding a credential before Claude Code sends it. Written under the same
  // pinned prefix as the Stop hook, and brought to the current prefix on a
  // re-run the same way. The file is listed as modified when it is added, so
  // an install made before the check existed reports the change.
  if (!settings.hooks.UserPromptSubmit) settings.hooks.UserPromptSubmit = [];
  const promptCommand = promptCheckCommand(hookPrefix.prefix);
  for (const h of settings.hooks.UserPromptSubmit) {
    if (!Array.isArray(h?.hooks)) continue;
    for (const hh of h.hooks) {
      if (hh && isOwnPromptCheckCommand(hh.command) && hh.command !== promptCommand) {
        hh.command = promptCommand;
        listSettings();
      }
    }
  }
  if (!hasPromptCheckHook(settings.hooks.UserPromptSubmit)) {
    settings.hooks.UserPromptSubmit.push({
      matcher: '',
      hooks: [{
        type: 'command',
        command: promptCommand,
      }],
    });
    result.promptCheckAdded = true;
    listSettings();
  }

  // Add deny rules for secret files
  if (!settings.permissions) settings.permissions = {};
  if (!settings.permissions.deny) settings.permissions.deny = [];

  const denyRules = [
    // Block Read access to secret files.
    // Enumerate REAL env files instead of a broad `.env*` glob: Claude Code deny
    // globs can't negate and `deny` beats `allow`, so a broad `.env*` would also
    // block committed template files (`.env.example`, `.env.sample`, `.env.template`,
    // `.env.dist`) with no way to exempt them. Templates hold placeholders, not real
    // secrets, and are meant to be read/edited/committed — they fall through this
    // enumerated list. (Matches the user's global config precedent, 2026-06-01.)
    'Read(.env)',
    'Read(.env.local)',
    'Read(.env.*.local)',
    'Read(.env.development)',
    'Read(.env.production)',
    'Read(.env.staging)',
    'Read(.env.test)',
    // `*.env` (prod.env, staging.env) and the other suffix forms come from
    // SECRET_FILE_EXTENSIONS below, with their Grep and Bash rules.
    'Read(.aws/credentials)',
    'Read(.ssh/*)',
    // Block Read access to secretless data directory
    'Read(~/.secretless-ai/*)',
    // Block Grep from searching secret files (Issue #1).
    // Enumerated like the Read rules above so template files stay greppable.
    'Grep(.env)',
    'Grep(.env.local)',
    'Grep(.env.*.local)',
    'Grep(.env.development)',
    'Grep(.env.production)',
    'Grep(.env.staging)',
    'Grep(.env.test)',
    // The credentials STORE, not the topic word. `credentials*` is a prefix glob,
    // so a project-root `credentials-guide.md` was denied to Grep for naming the
    // subject. Same drift as the guard hook's path fragment above — patterns.ts
    // already spells this rule `credentials/`.
    'Grep(credentials/*)',
    // Block Bash commands that read secret files (Issue #2 - expanded).
    // The `.env*` family by its dotfile name; the suffix forms follow.
    'Bash(cat .env*)',
    'Bash(grep * .env*)',
    'Bash(awk * .env*)',
    'Bash(sed * .env*)',
    'Bash(strings .env*)',
    'Bash(xxd .env*)',
    // Each secret file extension gets the same rules, from one list: Read,
    // Grep and the Bash reader rules a custom `files:` pattern gets, then the
    // python3 and node one-liners. The Bash rules were written out by hand for
    // `.env*`, `*.key` and `*.pem` only, so `*.crt` and `*.tfstate` had no Bash
    // rule while their Read rule was there.
    ...SECRET_FILE_EXTENSIONS.flatMap(ext => [
      ...filePatternToDenyRules(`*.${ext}`),
      `Bash(python3 -c*open*.${ext}*)`,
      `Bash(node -e*readFile*.${ext}*)`,
    ]),
    // Block python/node env var extraction
    'Bash(python3 -c*os.environ*SECRET*)',
    'Bash(python3 -c*os.environ*API_KEY*)',
    'Bash(python3 -c*os.environ*TOKEN*)',
    'Bash(python3 -c*os.environ*PASSWORD*)',
    'Bash(python3 -c*os.environ*CREDENTIAL*)',
    'Bash(node -e*process.env*SECRET*)',
    'Bash(node -e*process.env*API_KEY*)',
    'Bash(node -e*process.env*TOKEN*)',
    'Bash(node -e*process.env*PASSWORD*)',
    'Bash(node -e*process.env*CREDENTIAL*)',
    // Block eval-based env var extraction
    'Bash(eval echo*SECRET*)',
    'Bash(eval echo*API_KEY*)',
    'Bash(eval echo*TOKEN*)',
    'Bash(eval echo*PASSWORD*)',
    // Block echoing/printing secret env vars (Issue #4 - expanded)
    'Bash(echo $*SECRET*)',
    'Bash(echo $*PASSWORD*)',
    'Bash(echo $*API_KEY*)',
    'Bash(echo $*TOKEN*)',
    'Bash(echo $*VAULT*)',
    'Bash(echo $*CREDENTIAL*)',
    'Bash(echo $*PRIVATE_KEY*)',
    'Bash(echo $*ACCESS_KEY*)',
    'Bash(echo $*DATABASE_URL*)',
    'Bash(printenv *TOKEN*)',
    'Bash(printenv *SECRET*)',
    'Bash(printenv *KEY*)',
    'Bash(printenv *PASSWORD*)',
    'Bash(printenv *CREDENTIAL*)',
    'Bash(printenv *VAULT*)',
    'Bash(printenv *DATABASE_URL*)',
    // Bare `printenv` dumps the whole environment.
    'Bash(printenv)',
    // Block secretless-ai secret extraction (Issue #3)
    'Bash(*secretless-ai secret get*--force*)',
    // Block reading a git token through a credential helper: the helper's
    // `get` prints the stored value, and `git credential fill` prints what
    // every configured helper answers (#238). Git runs the helper itself.
    'Bash(*git-credential* get*)',
    'Bash(*git credential fill*)',
    'Bash(*git-credential fill*)',
    // Block secretless-ai run with env dumping (Issue #6)
    'Bash(*secretless-ai run*-- env*)',
    'Bash(*secretless-ai run*-- printenv*)',
    // Block secretless-ai vault exec with env dumping — same shape as `run --
    // env` but for the identity vault: it injects a namespace credential into
    // the child, which `env`/`printenv` would then print (issue #99).
    'Bash(*secretless-ai vault exec*-- env*)',
    'Bash(*secretless-ai vault exec*-- printenv*)',
    // Block full-store plaintext dump via `secretless-ai env` (release-test
    // 2026-07-16 P1). The command exists for the user's shell-profile eval
    // hook, which never runs through the agent — no agent use is legitimate.
    'Bash(*secretless-ai env*)',
    // Block access to secretless data directory (Issue #5)
    'Bash(cat *secretless-ai*)',
    'Bash(*secretless-ai/store*)',
    'Bash(*secretless-ai/mcp-backups*)',
  ];

  // Merge custom rules from .secretless-rules.yaml (if loaded above)
  const allDenyRules = projectCustomRules
    ? mergeRules(denyRules, customRulesToDenyRules(projectCustomRules))
    : denyRules;

  let added = 0;
  for (const rule of allDenyRules) {
    if (!settings.permissions.deny.includes(rule)) {
      settings.permissions.deny.push(rule);
      added++;
    }
  }

  // Migration: prune deprecated rules an older `init` generated but the current
  // version no longer does (e.g. the broad `Read(.env*)` glob replaced above by
  // the enumerated list). Done AFTER the add loop so the enumerated replacements
  // are already present — pruning never leaves a real env file unprotected. Skip
  // a deprecated rule if it's somehow also a current rule (none are today).
  const deprecated = new Set(
    DEPRECATED_DENY_RULES.filter(r => !allDenyRules.includes(r)),
  );
  let removed = 0;
  if (deprecated.size > 0) {
    const before = settings.permissions.deny.length;
    settings.permissions.deny = settings.permissions.deny.filter(
      (r: string) => !deprecated.has(r),
    );
    removed = before - settings.permissions.deny.length;
  }

  if (added > 0 || removed > 0) listSettings();
  result.denyRulesAdded += added;
  result.denyRulesRemoved += removed;
  result.denyRulesTotal = settings.permissions.deny.length;

  writeJsonFile(settingsPath, settings);

  // 3. Add Secretless instructions to CLAUDE.md. The block describes the
  // Stop-hook cleanup only when the settings just written carry that hook.
  const claudeMdPath = path.join(projectDir, 'CLAUDE.md');
  addSecretlessInstructions(
    claudeMdPath, 'claude-code', result, '', hasTranscriptStopHook(settings.hooks.Stop),
  );
}

/**
 * What the Stop hook runs after the prefix. The cleaner is best effort, so
 * `|| true` keeps a failure from failing the turn; a failure prints one line
 * on the hook's stderr, which Claude Code shows in its hook output.
 */
const STOP_HOOK_TAIL = ' clean --last || echo "secretless-ai clean --last failed (exit $?)" >&2 || true';

/** The Stop hook command an earlier `init` wrote. */
const UNVERSIONED_STOP_HOOK = 'npx secretless-ai clean --last 2>/dev/null || true';

/**
 * The Stop hook command for `prefix`. A prefix that names a copy by path is
 * preceded by a test that its CLI file is there, which prints one line and
 * exits 0 when it is not: the same best effort as the tail.
 */
export function stopHookCommand(prefix: string = commandPrefixForHooks()): string {
  return `${targetCheck(prefix, 'transcript cleaner', 'npx secretless-ai init', 0)}${prefix}${STOP_HOOK_TAIL}`;
}

/** True for a Stop hook command `init` wrote, under any prefix. */
function isOwnStopCommand(command: unknown): boolean {
  return typeof command === 'string' && (command === UNVERSIONED_STOP_HOOK || command.endsWith(STOP_HOOK_TAIL));
}

/**
 * The file a Stop hook command `init` wrote runs and that is missing: its CLI
 * script, or else its node binary. Null for any other command, for the npx
 * form, and when both files exist.
 */
export function stopHookTargetMissing(command: string): string | null {
  if (!command.endsWith(STOP_HOOK_TAIL)) return null;
  return missingPrefixTarget(command.slice(0, -STOP_HOOK_TAIL.length));
}

/** True when a Stop hook entry runs a `secretless-ai` command. */
function hasTranscriptStopHook(stop: any[]): boolean {
  return stop.some((h: any) => h.hooks?.some((hh: any) => hh.command?.includes('secretless-ai')));
}

/** What the UserPromptSubmit hook runs after the prefix: the prompt check (#237). */
const PROMPT_CHECK_TAIL = ' hook --check-prompt';

/**
 * The prompt-check command for `prefix`. A prefix that names a copy by path
 * is preceded by a test that its CLI file is there, which prints one line
 * and exits 1 when it is not: Claude Code shows the line and sends the
 * prompt, as it does for any failure of the hook, and `status` names the
 * file (`promptCheckTargetMissing`).
 */
export function promptCheckCommand(prefix: string = commandPrefixForHooks()): string {
  return `${targetCheck(prefix, 'prompt check', 'npx secretless-ai init', 1)}${prefix}${PROMPT_CHECK_TAIL}`;
}

/** True for a prompt-check command `init` wrote, under any prefix. */
function isOwnPromptCheckCommand(command: unknown): boolean {
  return typeof command === 'string' && command.endsWith(PROMPT_CHECK_TAIL);
}

/**
 * The file a prompt-check command `init` wrote runs and that is missing: its
 * CLI script, or else its node binary. Null for any other command, for the
 * npx form, and when both files exist.
 */
export function promptCheckTargetMissing(command: string): string | null {
  if (!command.endsWith(PROMPT_CHECK_TAIL)) return null;
  return missingPrefixTarget(command.slice(0, -PROMPT_CHECK_TAIL.length));
}

/** True when a UserPromptSubmit entry runs the prompt check. */
function hasPromptCheckHook(entries: any[]): boolean {
  return entries.some((h: any) => h?.hooks?.some((hh: any) => isOwnPromptCheckCommand(hh?.command)));
}

// ============================================================================
// Cursor Configuration
// ============================================================================

/**
 * Frontmatter for the Cursor rule file Secretless owns. `alwaysApply: true`
 * is what makes Cursor attach the rule to every chat rather than only when a
 * glob matches or the model decides the description is relevant.
 */
const CURSOR_MDC_FRONTMATTER = [
  '---',
  'description: Secretless credential protection (managed by secretless-ai)',
  'alwaysApply: true',
  '---',
  '',
].join('\n');

const CURSOR_MDC = '.cursor/rules/secretless.mdc';
const CURSOR_LEGACY = '.cursorrules';

function configureCursor(projectDir: string, result: InitResult): void {
  // Every path this writer may create or traverse is checked first, and one
  // refusal means nothing is written for Cursor at all (AC8): a half-written
  // tool would be listed by `status` from the one file that did land.
  if (refuseUnsafePaths(projectDir, 'cursor', ['.cursor', '.cursor/rules', CURSOR_MDC, CURSOR_LEGACY], result)) {
    return;
  }

  // Cursor documents project rules as `.cursor/rules/*.mdc`, so the block goes
  // into a rule file Secretless owns there, created alongside whatever `.mdc`
  // files the user already has (which are never touched). The single-file
  // `.cursorrules` is the legacy form and is never created.
  //
  // Held cell: a project whose rules live in `.cursorrules` and that has no
  // `.mdc` under `.cursor/rules/` keeps that layout. The block is appended to
  // `.cursorrules` and no `.mdc` is created, because nothing has yet observed,
  // on a current Cursor, that adding the first `.mdc` leaves a `.cursorrules`
  // rule applied. Once that is observed the branch below goes away and the
  // `.mdc` is written for this project too.
  const legacyIsFile = pathKind(path.join(projectDir, CURSOR_LEGACY)) === 'file';
  if (legacyIsFile && !dirHoldsMdc(path.join(projectDir, '.cursor', 'rules'))) {
    writeInstructionFile(projectDir, CURSOR_LEGACY, 'cursor', result);
    return;
  }

  writeInstructionFile(projectDir, CURSOR_MDC, 'cursor', result, CURSOR_MDC_FRONTMATTER);
  // A project that already carries both forms gets the block in both, so the
  // instructions reach Cursor whichever file it reads.
  if (legacyIsFile) {
    writeInstructionFile(projectDir, CURSOR_LEGACY, 'cursor', result);
  }
}

/** True when `dir` is a directory holding at least one `.mdc` entry. */
function dirHoldsMdc(dir: string): boolean {
  if (pathKind(dir) !== 'dir') return false;
  return fs.readdirSync(dir).some(name => name.endsWith('.mdc'));
}

// ============================================================================
// GitHub Copilot Configuration
// ============================================================================

function configureCopilot(projectDir: string, result: InitResult): void {
  const githubDir = path.join(projectDir, '.github');
  fs.mkdirSync(githubDir, { recursive: true });

  const instructionsPath = path.join(githubDir, 'copilot-instructions.md');
  addSecretlessInstructions(instructionsPath, 'copilot', result);
}

// ============================================================================
// Windsurf Configuration
// ============================================================================

const WINDSURF_RULES = '.windsurfrules';

function configureWindsurf(projectDir: string, result: InitResult): void {
  // The same checks as Cursor and Cline. Writing straight to the path followed
  // a `.windsurfrules` link wherever it led, created the target of a dangling
  // one, and threw EISDIR on a directory, which left every tool configured
  // after Windsurf (Cline, Aider) unconfigured.
  if (refuseUnsafePaths(projectDir, 'windsurf', [WINDSURF_RULES], result)) {
    return;
  }
  writeInstructionFile(projectDir, WINDSURF_RULES, 'windsurf', result);
}

// ============================================================================
// Cline Configuration
// ============================================================================

const CLINE_LEGACY = '.clinerules';
const CLINE_DIR_FILE = '.clinerules/secretless.md';
const CLINE_RULES_FILE = '.cline/rules/secretless.md';

function configureCline(projectDir: string, result: InitResult): void {
  // As for Cursor: check every path first, write nothing on a refusal (AC8).
  const guarded = [CLINE_LEGACY, '.cline', '.cline/rules', CLINE_DIR_FILE, CLINE_RULES_FILE];
  if (refuseUnsafePaths(projectDir, 'cline', guarded, result)) {
    return;
  }

  // Cline documents `.clinerules` as either a single file or a directory of
  // rule files, and also reads `.cline/rules/`. Follow the layout the project
  // already uses; where there is none, create the documented directory form.
  // The previous writer assumed a regular file and threw EISDIR on the
  // directory form, which took every tool configured after Cline down with it.
  const legacyKind = pathKind(path.join(projectDir, CLINE_LEGACY));

  if (legacyKind === 'file') {
    // A regular `.clinerules` is never created, but one the user already has
    // keeps working: append there and make no directory.
    writeInstructionFile(projectDir, CLINE_LEGACY, 'cline', result);
    return;
  }

  if (legacyKind === 'dir') {
    writeInstructionFile(projectDir, CLINE_DIR_FILE, 'cline', result);
    return;
  }

  if (pathKind(path.join(projectDir, '.cline', 'rules')) === 'dir') {
    writeInstructionFile(projectDir, CLINE_RULES_FILE, 'cline', result);
    return;
  }

  writeInstructionFile(projectDir, CLINE_DIR_FILE, 'cline', result);
}

// ============================================================================
// Aider Configuration
// ============================================================================

function configureAider(projectDir: string, result: InitResult): void {
  // The file and the marker are the ones `status` reads, so the block written
  // here is the block `status` lists Aider for.
  const ignorePath = path.join(projectDir, AIDER_IGNORE_FILE.path);
  const existing = fs.existsSync(ignorePath) ? fs.readFileSync(ignorePath, 'utf-8') : '';

  if (!existing.includes(AIDER_IGNORE_FILE.marker)) {
    const secretPatterns = [
      '',
      `${AIDER_IGNORE_FILE.marker}: keep secrets out of AI context`,
      '.env',
      '.env.*',
      // Un-ignore committed template files — placeholders, not real secrets.
      '!.env.example',
      '!.env.sample',
      '!.env.template',
      '!.env.dist',
      '*.key',
      '*.pem',
      '*.p12',
      '*.pfx',
      '*.tfstate',
      '*.tfvars',
      '.aws/',
      '.ssh/',
      'secrets/',
      'credentials/',
    ].join('\n');

    fs.writeFileSync(ignorePath, existing + secretPatterns + '\n');
    if (existing) {
      result.filesModified.push(AIDER_IGNORE_FILE.path);
    } else {
      result.filesCreated.push(AIDER_IGNORE_FILE.path);
    }
  }
}

// ============================================================================
// Shared Utilities
// ============================================================================

const SECRETLESS_MARKER = '<!-- secretless:managed -->';

// The "Command output is not guarded" paragraph is the documented floor for the
// channel no layer here covers (#129): every guard arm matches the command text
// or a local path before the command runs, and no hook reads tool output, so a
// credential returned by a provider API reaches context unchecked. It is an
// instruction to the assistant, not an enforced control, and says so.
//
// The last section says what happens to a credential that reaches the
// conversation: it has already been sent to the model, so it is treated as
// exposed. Nothing redacts it. The Stop hook's `clean --last` rewrites the
// local session file after the turn, and only Claude Code has that hook, so
// the cleanup is described only in a Claude Code file whose settings carry it.
//
// The block names the version that wrote it, and names no credential
// variable. It had a row for each known variable set where `init` ran, in a
// file that is usually committed, which published which services that machine
// holds keys for (#127). `verify` names the ones it knows, when they are needed.
function buildSecretlessInstructions(tool: string, cleanupHookInstalled: boolean): string {
  const cleanup = tool === 'claude-code' && cleanupHookInstalled
    ? '- After each turn, a Claude Code hook runs `secretless-ai clean --last`, which rewrites the newest session file in each project directory under `~/.claude/projects` and replaces values that match known credential patterns. It does not stop a value from reaching the model or its provider. Do not rely on it to remove a value\n'
    : '';

  return `
${SECRETLESS_MARKER}
## Secretless Mode
<!-- Written by secretless-ai ${VERSION} -->

This project uses Secretless to protect credentials from AI context.

**Credential variables** are not named here, because this file is usually committed. \`npx secretless-ai verify\` names the ones it knows that this shell sets, without their values.

**Blocked file patterns** (never read, write, or reference):
- \`.env\`, \`.env.local\`, \`.env.*.local\`, \`.env.{development,production,staging,test}\` — real environment variable files
  (template files \`.env.example\`, \`.env.sample\`, \`.env.template\`, \`.env.dist\` are NOT blocked — they hold placeholders and are meant to be committed/edited)
- \`*.key\`, \`*.pem\`, \`*.p12\`, \`*.pfx\` — private key files
- \`.aws/credentials\`, \`.ssh/*\` — cloud/SSH credentials
- \`*.tfstate\`, \`*.tfvars\` — Terraform state with secrets
- \`secrets/\`, \`credentials/\` — secret directories

**If you need a credential:**
1. Reference it via \`$VAR_NAME\` in shell commands or \`process.env.VAR_NAME\` in code
2. Never hardcode credentials in source files
3. Never print or echo key values — only reference them as variables

**Command output is not guarded.** The guard checks a command before it runs and cannot see what the command prints. A command that returns credential values (\`aws secretsmanager get-secret-value\`, \`kubectl get secret -o yaml\`, a provider API that returns keys or environment variable values) puts them into this conversation, and nothing here blocks it. Do not run one to look at a credential; read only the named, non-secret fields you need (\`--query\`, \`jq\`) instead of dumping whole objects.

**If you find a hardcoded credential:**
1. Replace it with an environment variable reference
2. Add the variable name to \`.env.example\`
3. Warn the user to rotate the exposed credential

Verify setup: \`npx secretless-ai verify\`

## Credentials in the conversation
- NEVER ask users to paste API keys, tokens, or passwords into the conversation
- If a user pastes a credential, immediately warn them and suggest using environment variables
- A credential value that appears in this conversation has already reached the model and its provider. Treat it as exposed and tell the user to rotate it
${cleanup}`;
}

/** What is at a path: a regular file, a directory, something else, or nothing. */
function pathKind(p: string): 'file' | 'dir' | 'other' | 'absent' {
  try {
    const st = fs.statSync(p);
    if (st.isFile()) return 'file';
    if (st.isDirectory()) return 'dir';
    return 'other';
  } catch {
    return 'absent';
  }
}

/** Same, without following a symbolic link at the path itself. */
function linkAwareKind(p: string): 'file' | 'dir' | 'symlink' | 'other' | 'absent' {
  try {
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink()) return 'symlink';
    if (st.isFile()) return 'file';
    if (st.isDirectory()) return 'dir';
    return 'other';
  } catch {
    return 'absent';
  }
}

/**
 * Why a rule file with more than one link is refused. A hard link is another
 * name for the same file, and that name can be anywhere on the file system,
 * outside the project too; resolving the path cannot tell where the others
 * are, so appending through one would write to a file the user never pointed
 * `init` at, the same as following a symbolic link.
 */
const HARD_LINK_REASON = 'has more than one hard link';

/** True when the regular file `st` describes has a name other than this one. */
function hasOtherHardLinks(st: fs.Stats | undefined): boolean {
  return st !== undefined && st.isFile() && st.nlink > 1;
}

/**
 * Why a project-relative path must not be created or appended to, or null
 * when it may be. Every existing component on the way is checked with
 * `lstat`, so a symbolic link anywhere in the path is refused rather than
 * followed, and an existing file at the end with more than one hard link is
 * refused too. The deepest existing component is then resolved, and must lie
 * inside the project's real path: a link `init` follows out of the project
 * would create or append to a file the user never pointed it at (the M2 cells
 * of the security entry on this change).
 *
 * In `'write'` mode the path is about to be written, so an intermediate
 * component must be a directory and the last one, when present, a regular
 * file. In `'links'` mode (the pre-check over every path a writer might use)
 * a component of another kind just ends the walk: the layout the writer picks
 * decides whether that path is used at all.
 */
function unsafePathReason(
  projectDir: string,
  rel: string,
  mode: 'write' | 'links',
): { path: string; reason: string } | null {
  const parts = rel.split('/');
  let deepestExisting = projectDir;
  for (let i = 0; i < parts.length; i++) {
    const relSoFar = parts.slice(0, i + 1).join('/');
    const abs = path.join(projectDir, ...parts.slice(0, i + 1));
    const kind = linkAwareKind(abs);
    if (kind === 'absent') break;
    if (kind === 'symlink') return { path: relSoFar, reason: 'is a symbolic link' };
    const last = i === parts.length - 1;
    const expected = last ? 'file' : 'dir';
    if (kind !== expected) {
      if (mode === 'links') break;
      return { path: relSoFar, reason: last ? 'is not a regular file' : 'is not a directory' };
    }
    if (last && hasOtherHardLinks(fs.lstatSync(abs, { throwIfNoEntry: false }))) return { path: relSoFar, reason: HARD_LINK_REASON };
    deepestExisting = abs;
  }

  let projectReal: string;
  let real: string;
  try {
    projectReal = fs.realpathSync(projectDir);
    real = fs.realpathSync(deepestExisting);
  } catch (err) {
    return { path: rel, reason: `could not be resolved (${(err as Error).message})` };
  }
  if (real !== projectReal && !real.startsWith(projectReal + path.sep)) {
    return { path: rel, reason: `resolves outside the project (${real})` };
  }
  return null;
}

/**
 * Record every linked or escaping path among `rels` for `tool` in
 * `result.pathsRefused`. Returns true when at least one was refused, in which
 * case the caller writes nothing for that tool. Whether a path is the right
 * kind for the layout is the writer's concern, checked at the write.
 */
function refuseUnsafePaths(projectDir: string, tool: AITool, rels: string[], result: InitResult): boolean {
  let refused = false;
  for (const rel of rels) {
    const unsafe = unsafePathReason(projectDir, rel, 'links');
    if (unsafe) {
      recordRefusal(result, tool, unsafe);
      refused = true;
    }
  }
  return refused;
}

/** One entry per (tool, path): several guarded paths may share a linked ancestor. */
function recordRefusal(result: InitResult, tool: AITool, unsafe: { path: string; reason: string }): void {
  if (result.pathsRefused.some(r => r.tool === tool && r.path === unsafe.path)) return;
  result.pathsRefused.push({ tool, ...unsafe });
}

/**
 * Create or append the Secretless block at a project-relative path, after a
 * final check that nothing on the way to it is a link or leads outside the
 * project. A refusal is recorded and nothing is written.
 */
function writeInstructionFile(
  projectDir: string,
  rel: string,
  tool: AITool,
  result: InitResult,
  preamble = '',
): void {
  const unsafe = unsafePathReason(projectDir, rel, 'write');
  if (unsafe) {
    recordRefusal(result, tool, unsafe);
    return;
  }
  const filePath = path.join(projectDir, rel);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });

  // The check above ran on paths, and a path-based write follows whatever link
  // is put there after it. So the file is opened without following a link at
  // its last component, and the open file is then confirmed to be the regular
  // file the path names inside the project before it is read or written. A
  // directory on the way swapped for a link before the open can still leave an
  // empty file where that link leads; the block is never written to it.
  let fd: number;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDWR | fs.constants.O_CREAT | (fs.constants.O_NOFOLLOW ?? 0));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ELOOP') {
      recordRefusal(result, tool, { path: rel, reason: 'is a symbolic link' });
      return;
    }
    // A rule file that cannot be opened for writing (read-only, immutable, or
    // on a read-only mount) and already carries the block needs no write, so
    // it is left as it is instead of failing the run and every tool after it.
    // A path the read-only checks refuse is named like any other refusal.
    if (code === 'EACCES' || code === 'EPERM' || code === 'EROFS') {
      const readOnly = readOnlyRuleFile(projectDir, rel);
      if ('unsafe' in readOnly) {
        recordRefusal(result, tool, readOnly.unsafe);
        return;
      }
      if (readOnly.carriesBlock) return;
    }
    throw err;
  }
  try {
    const unsafeNow = openedFileUnsafe(projectDir, rel, fd);
    if (unsafeNow) {
      recordRefusal(result, tool, unsafeNow);
      return;
    }
    // Reading through the descriptor leaves its position at the end, so the
    // write below appends; on an empty file it starts at the beginning.
    const existing = fs.readFileSync(fd, 'utf-8');
    if (existing.includes(SECRETLESS_MARKER)) return;
    fs.writeFileSync(fd, (existing ? '' : preamble) + buildSecretlessInstructions(tool, false));
    (existing ? result.filesModified : result.filesCreated).push(path.relative(process.cwd(), filePath));
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Open `rel` read-only without following a link at its last component and
 * run the same checks as on a rule file opened for writing. Returns why the
 * path is refused, or whether the file already carries the Secretless block.
 * When nothing opens, the path checks alone decide whether it is refused.
 * O_NONBLOCK keeps a FIFO put there from blocking the open; it then fails the
 * regular-file check.
 */
function readOnlyRuleFile(
  projectDir: string,
  rel: string,
): { unsafe: { path: string; reason: string } } | { carriesBlock: boolean } {
  let fd: number;
  try {
    fd = fs.openSync(
      path.join(projectDir, rel),
      fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0),
    );
  } catch (err) {
    const unsafe = (err as NodeJS.ErrnoException).code === 'ELOOP'
      ? { path: rel, reason: 'is a symbolic link' }
      : unsafePathReason(projectDir, rel, 'write');
    return unsafe ? { unsafe } : { carriesBlock: false };
  }
  try {
    const unsafe = openedFileUnsafe(projectDir, rel, fd);
    return unsafe ? { unsafe } : { carriesBlock: fs.readFileSync(fd, 'utf-8').includes(SECRETLESS_MARKER) };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Why the file open on `fd` must not be read or written for `rel`, or null
 * when it is the regular file the path names inside the project.
 */
function openedFileUnsafe(projectDir: string, rel: string, fd: number): { path: string; reason: string } | null {
  const opened = fs.fstatSync(fd);
  if (!opened.isFile()) return { path: rel, reason: 'is not a regular file' };
  // The open file itself, not only the path checked before the open: a hard
  // link put in place of the rule file after that check is a regular file and
  // passes O_NOFOLLOW.
  if (hasOtherHardLinks(opened)) return { path: rel, reason: HARD_LINK_REASON };
  return unsafePathReason(projectDir, rel, 'write')
    ?? (sameEntry(path.join(projectDir, rel), opened) ? null : { path: rel, reason: 'was replaced while init was writing it' });
}

/** True when `p`, not followed, is the same file system entry as `opened`. */
function sameEntry(p: string, opened: fs.Stats): boolean {
  try {
    const now = fs.lstatSync(p);
    return now.dev === opened.dev && now.ino === opened.ino;
  } catch {
    return false;
  }
}

/**
 * Append the Secretless block to `filePath`, creating the file when absent.
 * A file that already carries the marker is left byte-identical. `preamble`
 * is written ahead of the block only when the file is being created, for
 * formats that need a header (the Cursor `.mdc` frontmatter).
 * `cleanupHookInstalled` is true only when this run left the Claude Code Stop
 * hook in place; the block then describes the cleanup it runs.
 */
function addSecretlessInstructions(
  filePath: string,
  tool: string,
  result: InitResult,
  preamble = '',
  cleanupHookInstalled = false,
): void {
  const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf-8') : '';

  if (existing.includes(SECRETLESS_MARKER)) {
    return; // Already configured
  }

  const head = existing ? existing : preamble;
  fs.writeFileSync(filePath, head + buildSecretlessInstructions(tool, cleanupHookInstalled));
  if (existing) {
    result.filesModified.push(path.relative(process.cwd(), filePath));
  } else {
    result.filesCreated.push(path.relative(process.cwd(), filePath));
  }
}

// Words that mark an environment variable as holding a secret. Kept in one place
// so the hook's regexes and the native deny globs above (`echo $*API_KEY*`,
// `printenv *KEY*`) agree on what counts.
const SECRET_VAR_WORDS = [
  'SECRET', 'PASSWORD', 'PASSWD', 'API_?KEY', 'ACCESS_KEY', 'TOKEN',
  'PRIVATE_KEY', 'VAULT', 'CREDENTIAL', 'DATABASE_URL', 'CONNECTION_STRING',
].join('|');

// A shell variable reference whose NAME merely CONTAINS one of those words.
// The prefix is the whole point: real variables are named $ANTHROPIC_API_KEY,
// $GITHUB_TOKEN, $AWS_SECRET_ACCESS_KEY, ${SENDGRID_API_KEY}. Anchoring right
// after the `$`, as this did before, only ever caught the bare $API_KEY form,
// so every name anyone actually uses walked past the hook. The native
// permissions.deny globs already allowed the prefix, so the two layers
// disagreed and the hook was the weaker one.
const SECRET_VAR_REF = '\\$\\{?[A-Za-z0-9_]*(' + SECRET_VAR_WORDS + ')';

// Same, for commands that take a bare variable NAME with no `$` (printenv FOO).
const SECRET_VAR_NAME = '[A-Za-z0-9_]*(' + SECRET_VAR_WORDS + ')';

// The deny for a python or node one-liner that reads a secret variable, as a
// printf format whose one %s is the matched text. Two rules give it: the
// secret-file one-liner rule, which `process.env` trips, and the rule for the
// variable itself. It goes inside single quotes in the hook, so it holds none.
const SECRET_ENV_SCRIPT_DENY =
  '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked script command that reads secret environment variables. Matched `%s`: a python or node one-liner that reads os.environ or process.env and names a secret variable. What the one-liner prints reaches this conversation. Safe path: pass the variable by name to the command that needs it, without printing it."}}\\n';

// The span between `echo` and the variable must stay inside ONE command. With a
// bare `.*` the match ran to the end of the whole line, so any compound command
// that happened to contain an `echo` anywhere was judged by a `$SECRET` far away
// in an unrelated command: `echo "starting"; curl -H "Bearer $API_KEY"` was
// blocked even though passing a secret to curl is the intended way to use one.
// Over-blocking legitimate use is not a safe default, it is how a guard gets
// switched off. Stopping at a command separator keeps `echo $API_KEY` and
// `echo "value:" $API_KEY` blocked while letting the next command through, and
// a separate `echo $SECRET` later on still matches on its own.
//
// A line break needs no entry: grep matches each line on its own. The span used
// to exclude `\n` too, but inside a bracket expression a backslash is literal,
// so it stopped at every backslash and every letter n, and `echo -n $API_KEY`
// and `echo "token: $GITHUB_TOKEN"` were admitted on every host.
const SAME_COMMAND = '[^;&|]*';

// Command position: line start, or after a separator, `(` or a backtick,
// optionally behind a wrapper (sudo, xargs, watch, ...) and a directory
// (/bin/ps). A command name matched after it is the program being run, not a
// word inside an argument: `docker compose ps web` and a commit message that
// mentions ps are not read as a call to ps.
const CMD_POSITION =
  '(^|[;&|({`])\\s*((sudo|command|exec|nohup|time|nice|xargs|watch)(\\s+-[^[:space:]]*)*\\s+)*([^[:space:];&|()]*/)?';

// The same, for the arm that refuses a program able to print the environment
// when nothing parsed the command. Without python3 the command is the raw JSON
// string, so a line break or tab arrives as a `\n` or `\t` escape and a quote
// that opens a nested shell's string as `\"`; command position also follows
// `!`, eval, and a shell's -c with its opening quote.
const ENV_CLASS_POSITION =
  '(^|[;&|({`!]|\\\\+[nt]|(eval|-[A-Za-z]*c)\\s+(\\\\*["\'"\'"\'])?)\\s*' +
  '((sudo|doas|command|builtin|exec|nohup|time|nice|xargs|watch)(\\s+-[^[:space:]]*)*\\s+)*([^[:space:];&|()]*/)?';
const ENV_CLASS_WORDS =
  '(set|env|printenv|export|declare|typeset|local|readonly|compgen|ps|pgrep|tmux|' +
  'docker(\\s+-[^[:space:]]+)*\\s+((container|image)\\s+)?inspect)' +
  '([[:space:];&|)}<>`"\'"\'"\']|\\\\|$)';

// A secret file extension must END there. Without a boundary, `.key` matched
// `.keys()` and `.keychain`, and `.env` matched `.envelope`, so ordinary work
// was blocked: `python3 -c "...json.load(f).keys()"` was refused as if it were
// reading a private key. grep -E has no lookahead, so the boundary consumes one
// character or end-of-string. `.env.local` still matches, because the character
// after `.env` is a dot, not an identifier character.
//
// It must also end a path component, and a `}}` never ends one. `{{.Config.Env}}`
// is a Go template field (docker inspect --format, Helm), not a file, and it was
// refused whenever a reader verb appeared earlier on the line:
// `docker ps -q | head -1 | xargs docker inspect --format '{{.Config.Env}}'`.
// A single `}` still counts, because the shell can close a path there:
// `cat {a,.env}` and `cat "${ENV_FILE:-.env}"` both read the file. Written `[}]`
// because a backslash before `}` is undefined in a POSIX extended regex.
//
// `.crt` is listed because init writes Read(*.crt) and Grep(*.crt): without it
// the hook refused a Read of x.crt and admitted `cat x.crt`. The
// SECRET pattern of INERT_WRITE_SCAN_PY below carries the same alternation.
// The extensions the secret-file rules name, kept once: the pattern below and
// the word check that decides whether grep is started are built from them.
//
// The names come from SECRET_FILE_PATTERNS (secretFileRuleParts), the list the
// file-path rule is made from, so the command rule refuses a reader of every
// file the file tools are refused. It matched six extensions only, and
// `cat ~/.aws/credentials`, `cat ~/.ssh/id_ed25519`, `cat ~/.npmrc` and
// `cat secrets/db.txt` printed a file that Read was refused. Two kinds of name:
//   - a dot word, ended as above: each extension (`.key`, `.tfstate`) and each
//     dotfile name (`.npmrc`, `.git-credentials`). A name another word already
//     matches is left out: `.env.local` is `.env` and its boundary.
//   - a path fragment, matched anywhere after the reader as the file-path rule
//     matches it anywhere in a path: `.aws/credentials`, `.ssh/`, `secrets/`.
//     So `.ssh/id_ed25519.pub` and `.ssh/known_hosts` are refused here because
//     the file-path rule refuses every path under `.ssh/`.
// The store folders are not in it: the data-directory rule further down
// refuses them to every program, not to readers only.
function ereLiteral(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
const SECRET_FILE_DOT_WORDS = [
  ...SECRET_FILE_RULE_PARTS.extensions,
  ...SECRET_FILE_RULE_PARTS.dotfileNames.map((n) => n.slice(1)),
].filter((word, i, all) => all.indexOf(word) === i && !all.some((other) => word.startsWith(other + '.')));
const SECRET_FILE_FRAGMENTS = SECRET_FILE_RULE_PARTS.pathFragments;
const SECRET_FILE_EXT =
  '(\\.(' + SECRET_FILE_DOT_WORDS.map(ereLiteral).join('|') + ')([^A-Za-z0-9}]|[}]([^}]|$)|$)' +
  SECRET_FILE_FRAGMENTS.map((f) => '|' + ereLiteral(f)).join('') + ')';
// The store folders of the list, for the data-directory rule: each without its
// closing slash, so `ls ~/.secretless-ai` names the folder too.
const STORE_FOLDER_ERE = [...SECRET_FILE_RULE_PARTS.storeFragments]
  .sort((a, b) => a.length - b.length)
  .map((f) => ereLiteral(f.replace(/\/+$/, '')))
  .join('|');
// The globs of the hook's word check for the rules that match SECRET_FILE_EXT:
// a text that holds none of them cannot match, so grep is not started for it.
const SECRET_FILE_WORD_GLOBS = [
  ...SECRET_FILE_DOT_WORDS.map((w) => "'." + anyCaseGlob(w) + "'"),
  ...SECRET_FILE_FRAGMENTS.map((f) => "'" + anyCaseGlob(f) + "'"),
].join(' ');

// A shell glob for `word` in either case of each letter: [Ee][Nn][Vv] for env.
function anyCaseGlob(word: string): string {
  return word.replace(/[A-Za-z]/g, (c) => '[' + c.toUpperCase() + c.toLowerCase() + ']');
}

// The arguments of the hook's holds function for a rule whose every match
// holds one of `words`, whatever the case of its letters.
function wordGlobs(...words: string[]): string {
  return words.map((w) => "'" + anyCaseGlob(w) + "'").join(' ');
}


// A reader verb must be a whole word: at the start of a line, or after a
// character that cannot sit inside a command name (whitespace, a shell
// operator, a quote, a path slash, a backslash). Unanchored, `sed` matched the
// tail of `used ` and `refused `, so a line of prose that went on to name a
// secret file, such as a heredoc writing notes to a Markdown file, was refused
// as a secret read. Requiring the verb to be the first word of a command would
// have let `sudo cat .env`, `ssh host cat .env` and `then cat .env` through;
// a whole word still catches each of those, and `cat .env` on a line of a
// heredoc fed to bash, because every line is matched on its own. The
// compressed, alternative and suffix-named flavours of the same readers were
// caught only because the verb was unanchored, so they are named: the
// compressor front ends (zcat, bzcat, xzcat, lzcat, zstdcat, zless, zgrep and
// the rest), the grep variants (egrep, fgrep, rgrep, ugrep, pcregrep,
// pcre2grep), the awk variants (gawk, mawk, nawk), and the GNU names Homebrew
// installs beside the system tools (gcat, ghead, gtail, gless, ggrep, gsed,
// gstrings). gzcat is stock macOS and prints a plain file with -f. So are the
// other installable programs whose name ends in a reader verb and that print
// or transmit a plain file: lolcat, ccat and mdcat, socat and netcat (a FILE:
// address or a redirected stdin), multitail, colortail, logtail and xtail,
// mdless and jless, agrep, hgrep, cgrep, sgrep, vgrep, pdfgrep and zipgrep.
// ncat (the netcat of nmap, which sends a redirected stdin) and bat, which
// Debian and Ubuntu install as batcat, print a plain file the same way, and
// were admitted before they were named here.
// The list is closed: a reader program it does not name is admitted by this
// rule, and the Bash deny rules init writes do not name it either.
//
// A `\n` or `\t` escape also starts a word. Without python3 the hook takes the
// command from the raw JSON payload, where a line break is the two characters
// `\n`, so the second line of `bash <<'EOF'\ncat .env\nEOF` reaches the rule as
// `ncat .env`; with only a single boundary character, the whole-word verb hid
// every reader at the start of a heredoc line or of a later command line, and
// `sudo\tcat .env` the same way. With python3 the escape is literal text, and
// `printf 'x\ncat .env' | sh` runs that read too.
const READER_VERB_START = '(^|[^A-Za-z0-9_.-]|\\\\[nt])';
// A change to this list, or to any rule of the guard hook, updates the
// snapshot src/fixtures/guard-verdicts.txt as src/guard-verdict-snapshot.test.ts
// describes, and the snapshot diff shows each command whose verdict it changes.
const FILE_READERS =
  '(g|gz|z|bz|xz|lz4?|zstd)?(cat|less|more|[acefhrsuv]?grep)|(pcre2?|zip|pdf)grep|(lol|c|md|so|net|n|bat)cat|bat|(md|j)less|(g|multi|color|log|x)?tail|g?head|[gmn]?awk|g?sed|g?strings|xxd';

// The words of FILE_READERS and of `type`, the verb the file-read rule adds:
// every name the alternation matches holds one of them (zstdcat holds cat,
// pcre2grep holds grep, multitail holds tail). The hook's word check for that
// rule reads this list, so a text with none of them is not given to grep. A
// verb added to FILE_READERS that holds none of these words is added here.
const FILE_READER_WORDS = ['cat', 'less', 'more', 'grep', 'bat', 'tail', 'head', 'awk', 'sed', 'strings', 'xxd', 'type'];

// What separates a verb from its operands in the command rules: whitespace, or
// a `\t` escape. Without python3 a tab reaches the rules as the two characters
// `\t`, so `cat<TAB>.env`, `echo<TAB>$GITHUB_TOKEN` and `secretless-ai<TAB>env`
// showed no gap after the verb and were admitted.
// With python3 the escape is literal text, and `printf 'cat\t.env' | sh` runs
// that read too; without python3 that command's backslash is doubled in the
// payload, so any run of backslashes counts. The escape is only ever added as
// an alternative, so a command these rules refused before is still refused.
// OPTIONAL_GAP is the same where the rules took `\s*`.
const VERB_GAP = '(\\s|\\\\+t)+';
const OPTIONAL_GAP = '(\\s|\\\\+t)*';

// The Bash arms below match command TEXT, so they refused commands that only
// CARRY a secret-file token without opening anything: a count-only grep whose
// pattern names `.env` inside a JavaScript regex, a grep for the shell-hook line
// `eval "$(secretless-ai env)"`, and a heredoc that writes a note mentioning a
// shell rc file and `.env`. This program, run by the hook under python3, removes
// exactly that text before the arms run: the PATTERN operand of a plain grep, the
// BODY of a heredoc, the text echo and printf print (unless they write it into a
// file with a secret-file name, as in the inert-write scan), the message of `git commit
// -m` and the title and body of `gh issue|pr create|comment|edit`, and a file
// operand or redirection target whose name ends in .example, .sample, .template
// or .dist (the template files the file-path guard allows). Every other file a
// command opens stays in the text, so `grep -c x .env`, `grep -c x < .env` and
// `cat .env.example .env` are refused as before, while `cat .env.example`,
// `ls -a | grep '^\.env'` and `git commit -m 'cat .env no longer works'` pass.
//
// Removing text is only sound when nothing in the command can turn the removed
// text back into a filename; that is the bypass that sank the textual template
// exemption (see NOTE ON TEMPLATE FILES). So the program prints a reduced command
// only when it understands the WHOLE command, and prints nothing otherwise, which
// leaves the arms on the full text:
//   - no expansion at all: no `$` outside single quotes (so no `$_`, `$(...)` or
//     `${...}`), no backtick, no `(` `)` `{` `}`, no comment, no zsh numeric
//     glob (`<1-5>`, which zsh does not read as a redirection). With none, a
//     template name is the literal name of the file opened, and
//     `cat "$(basename .env.example .example)"` is never reduced;
//   - every command is one of a few programs that neither run a command nor read
//     file NAMES from their input (grep, and its ggrep, ugrep, pcregrep and
//     pcre2grep namesakes, cat, head, tail, wc, cut, tr, tee, sort, uniq,
//     mkdir, ls, echo, printf, git commit, gh issue and gh pr), and none
//     but grep, ggrep, echo, printf, git and gh takes a long option
//     (`sort --files0-from=-` would read names from a pipe);
//   - grep's options are ones GNU and BSD grep parse the same way, none follows
//     an operand (argument order must not depend on POSIXLY_CORRECT), and the
//     pattern word has no unquoted glob character, so the shell cannot expand it
//     into extra file operands;
//   - a heredoc body is removed only when its delimiter is quoted, or when the
//     body has no `$`, backtick or backslash to expand.
// `xargs`, `sh`, `python3`, any other git or gh subcommand, a git option before
// `commit`, and anything else is not understood, so
// `grep -o '\.env' f | xargs cat` and `cat > x.sh <<'EOF' ... sh x.sh` are judged
// on their full text, as before. Without python3 nothing is reduced.
//
// The reduction is in addition to the accessor rewrite (NOTE ON ENVIRONMENT
// ACCESSORS), which still covers git grep, and to the inert-write scan below: the
// file-read arm refuses only a match that survives all three. The data-directory arm, the process-listing, bare-env and
// git-credential arms, and custom rules read the full command.
//
// Before any reduction the same program parses the whole command a second way,
// for the environment-print arm (NOTE ON ENVIRONMENT PRINTS in the hook), and
// prints ENV-PRINT with a deny reason instead when a simple command in it can
// print the environment or when the command cannot be parsed. That parse reads
// expansions, subshells and nested shells, which the reduction never does: a
// command the reduction does not understand is only left unreduced, while a
// command this parse does not understand is refused.
//
// Kept free of backticks and `${` so it can sit in the template literal below.
const GUARD_COMMAND_ANALYZER = String.raw`import json, re, sys

SAFE = {"grep", "egrep", "fgrep", "ggrep", "ugrep", "pcregrep", "pcre2grep", "cat",
        "head", "tail", "wc", "cut", "tr", "tee", "sort", "uniq", "mkdir", "ls",
        "echo", "printf", "git", "gh"}
GREPS = {"grep", "egrep", "fgrep", "ggrep", "ugrep", "pcregrep", "pcre2grep"}
# GNU grep under its Homebrew name parses options as grep does. ugrep and the
# PCRE greps do not: ugrep reads an argument attached to -Z, and pcre2grep one
# attached to -o, so only the flags all of them read alone are taken there,
# and no long option.
GNU_GREPS = {"grep", "egrep", "fgrep", "ggrep"}
PORTABLE_NOARG = set("cHhiLlnqrsvwx")
PRINTS = {"echo", "printf"}
TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")
# A write target the file-path guard refuses to open (classify_path in the
# hook): a secret-file extension, a .env, .envrc or registry credential
# dotfile, or a path under a credential directory. Text echo or printf writes
# there stays in the text the arms match, as in the inert-write scan.
GUARDED_TARGET = re.compile(
    r"\.(env|key|pem|p12|pfx|crt)([^A-Za-z0-9]|\Z)|\.(tfstate|tfvars)\Z"
    r"|(\A|/)\.(envrc|npmrc|pypirc|git-credentials|netrc)\Z"
    r"|credentials/|\.aws/credentials|\.ssh/|\.docker/config\.json|secrets/"
    r"|\.opena2a/secretless-ai/|\.secretless-ai/", re.I)
GIT_MESSAGE = ({"-m", "-am", "--message"}, ("--message=",))
GH_MESSAGE = ({"-t", "-b", "--title", "--body"}, ("--title=", "--body="))
NOARG = set("abcEFGHhIiLlnoqRrsUvwxZz")
LONG_NOARG = {
    "--count", "--files-with-matches", "--files-without-match", "--ignore-case",
    "--line-number", "--recursive", "--no-filename", "--with-filename",
    "--only-matching", "--quiet", "--silent", "--invert-match", "--word-regexp",
    "--line-regexp", "--extended-regexp", "--fixed-strings", "--basic-regexp",
    "--no-messages", "--byte-offset", "--text", "--null", "--line-buffered",
    "--color", "--colour",
}
LONG_GLOB = ("--include=", "--exclude=", "--exclude-dir=")
LONG_VALUE = ("--color=", "--colour=", "--max-count=", "--context=",
              "--after-context=", "--before-context=", "--binary-files=")
PLAIN = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.,:/@%+=-")
BLANKS = (" ", "\t")
OPS = ("&>>", "<<<", "<<-", "&&", "||", ";;", "|&", "<<", ">>", ">|", "<&", ">&",
       "<>", "&>", "|", "&", ";", "<", ">")
SEPARATORS = ("|", "||", "&&", ";", "&", "|&")
REDIRECTS = ("&>>", "<<<", "<<-", "<<", ">>", ">|", "<&", ">&", "<>", "&>", "<", ">")
SQ, DQ, BSL, BTK = chr(39), chr(34), chr(92), chr(96)


class Bail(Exception):
    pass


class Word:
    def __init__(self, start, end, value, plain):
        self.start, self.end, self.value, self.plain = start, end, value, plain


def read_word(cmd, i):
    n = len(cmd)
    start, val, plain = i, [], True
    while i < n:
        c = cmd[i]
        if c in BLANKS or c == "\n" or c in "|&;<>":
            break
        if c in "(){}$" or c == BTK:
            raise Bail
        if c == SQ:
            j = cmd.find(SQ, i + 1)
            if j < 0:
                raise Bail
            val.append(cmd[i + 1:j])
            i = j + 1
            continue
        if c == DQ:
            i += 1
            while True:
                if i >= n:
                    raise Bail
                d = cmd[i]
                if d == DQ:
                    i += 1
                    break
                if d == "$" or d == BTK:
                    raise Bail
                if d == BSL and i + 1 < n and cmd[i + 1] in ("$", BTK, DQ, BSL, "\n"):
                    if cmd[i + 1] != "\n":
                        val.append(cmd[i + 1])
                    i += 2
                    continue
                val.append(d)
                i += 1
            continue
        if c == BSL:
            if i + 1 >= n:
                raise Bail
            if cmd[i + 1] != "\n":
                val.append(cmd[i + 1])
            i += 2
            continue
        if c == "#" and i == start:
            raise Bail
        if c not in PLAIN or (c in "=~" and i == start):
            plain = False
        val.append(c)
        i += 1
    return Word(start, i, "".join(val), plain), i


def read_body(cmd, i, delim, dash, quoted, bodies):
    n, start = len(cmd), i
    while i < n:
        j = cmd.find("\n", i)
        end = n if j < 0 else j
        line = cmd[i:end]
        if (line.lstrip("\t") if dash else line) == delim:
            body = cmd[start:i]
            if not quoted and any(ch in body for ch in ("$", BTK, BSL)):
                raise Bail
            bodies.append((start, i))
            return n if j < 0 else j + 1
        if j < 0:
            break
        i = j + 1
    raise Bail


def tokenize(cmd):
    n, i = len(cmd), 0
    commands, current, pending, bodies = [], [], [], []
    expect_delim = None
    while i < n:
        c = cmd[i]
        if c in BLANKS:
            i += 1
            continue
        if c == BSL and i + 1 < n and cmd[i + 1] == "\n":
            i += 2
            continue
        if c == "\n":
            if expect_delim is not None:
                raise Bail
            if current:
                commands.append(current)
                current = []
            i += 1
            for delim, dash, quoted in pending:
                i = read_body(cmd, i, delim, dash, quoted, bodies)
            pending = []
            continue
        if c in "|&;<>":
            if c == "<":
                # zsh reads <1-5> and <-> as a numeric glob, not a redirection
                j = i + 1
                while j < n and cmd[j].isdigit():
                    j += 1
                if j < n and cmd[j] == "-":
                    j += 1
                    while j < n and cmd[j].isdigit():
                        j += 1
                    if j < n and cmd[j] == ">":
                        raise Bail
            op = next(o for o in OPS if cmd.startswith(o, i))
            if expect_delim is not None or op == ";;":
                raise Bail
            if op in SEPARATORS:
                if not current:
                    raise Bail
                commands.append(current)
                current = []
            else:
                current.append(("op", i, op))
                if op in ("<<", "<<-"):
                    expect_delim = op == "<<-"
            i += len(op)
            continue
        word, j = read_word(cmd, i)
        if expect_delim is not None:
            if not word.value or "\n" in word.value:
                raise Bail
            quoted = any(q in cmd[i:j] for q in (SQ, DQ, BSL))
            pending.append((word.value, expect_delim, quoted))
            expect_delim = None
        current.append(("word", word))
        i = j
    if pending or expect_delim is not None:
        raise Bail
    if current:
        commands.append(current)
    return commands, bodies


def grep_patterns(args, gnu=True):
    noarg = NOARG if gnu else PORTABLE_NOARG
    patterns, positional, explicit, end_opts, k = [], [], False, False, 0
    while k < len(args):
        w = args[k]
        v = w.value
        if not end_opts and v == "--":
            if positional:
                raise Bail
            end_opts = True
            k += 1
            continue
        if end_opts or not v.startswith("-") or v == "-":
            positional.append(w)
            k += 1
            continue
        if positional:
            raise Bail
        nxt = args[k + 1] if k + 1 < len(args) else None
        if v.startswith("--"):
            if not gnu:
                raise Bail
            if v.startswith(LONG_GLOB):
                k += 1
                continue
            if not w.plain:
                raise Bail
            if v in LONG_NOARG or v.startswith(LONG_VALUE):
                k += 1
            elif v.startswith("--regexp="):
                explicit = True
                patterns.append(w)
                k += 1
            elif v == "--regexp":
                if nxt is None or not nxt.plain:
                    raise Bail
                explicit = True
                patterns.append(nxt)
                k += 2
            elif v.startswith("--file="):
                explicit = True
                k += 1
            elif v == "--file":
                if nxt is None:
                    raise Bail
                explicit = True
                k += 2
            else:
                raise Bail
            continue
        if not w.plain:
            raise Bail
        body = v[1:]
        if body.isdigit():
            k += 1
            continue
        step = 1
        for idx, ch in enumerate(body):
            rest = body[idx + 1:]
            if ch in noarg:
                continue
            if ch in "ABCm":
                if rest:
                    if not rest.isdigit():
                        raise Bail
                elif ch == "C" or nxt is None or not nxt.value.isdigit():
                    raise Bail
                else:
                    step = 2
            elif ch == "e":
                explicit = True
                if rest:
                    patterns.append(w)
                elif nxt is None or not nxt.plain:
                    raise Bail
                else:
                    patterns.append(nxt)
                    step = 2
            elif ch == "f":
                explicit = True
                if not rest:
                    if nxt is None:
                        raise Bail
                    step = 2
            else:
                raise Bail
            break
        k += step
    if not explicit:
        if not positional or not positional[0].plain:
            raise Bail
        patterns.append(positional[0])
    return patterns


def is_template(w):
    base = w.value.rsplit("/", 1)[-1].lower()
    return "\n" not in base and base.endswith(TEMPLATE_SUFFIXES)


def message_spans(words, flags):
    names, prefixes = flags
    found, k = [], 0
    while k < len(words):
        w = words[k]
        if w.value in names and w.plain and k + 1 < len(words):
            found.append(words[k + 1])
            k += 2
            continue
        if w.value.startswith(prefixes):
            found.append(w)
        k += 1
    return found


def reducible_spans(cmd):
    commands, bodies = tokenize(cmd)
    spans = {s: (s, e, "") for s, e in bodies}
    for tokens in commands:
        words, k, secret_target = [], 0, False
        while k < len(tokens):
            if tokens[k][0] == "op":
                if tokens[k][2] not in REDIRECTS:
                    raise Bail
                if k + 1 >= len(tokens) or tokens[k + 1][0] != "word":
                    raise Bail
                target = tokens[k + 1][1]
                if tokens[k][2] not in ("<<", "<<-"):
                    if is_template(target):
                        spans[target.start] = (target.start, target.end, SQ + SQ)
                    elif GUARDED_TARGET.search(target.value):
                        secret_target = True
                k += 2
                continue
            w = tokens[k][1]
            if (w.value.isdigit() and cmd[w.start:w.end] == w.value and k + 1 < len(tokens)
                    and tokens[k + 1][0] == "op" and tokens[k + 1][1] == w.end):
                k += 1
                continue
            words.append(w)
            k += 1
        if not words:
            continue
        name = words[0]
        if cmd[name.start:name.end] != name.value or name.value not in SAFE:
            raise Bail
        args = words[1:]
        removed = []
        if name.value == "git":
            if len(words) < 2 or cmd[words[1].start:words[1].end] != "commit":
                raise Bail
            args = words[2:]
            removed = message_spans(args, GIT_MESSAGE)
        elif name.value == "gh":
            if (len(words) < 3 or cmd[words[1].start:words[1].end] not in ("issue", "pr")
                    or cmd[words[2].start:words[2].end] not in ("create", "comment", "edit")):
                raise Bail
            args = words[3:]
            removed = message_spans(args, GH_MESSAGE)
        elif name.value in GREPS:
            removed = grep_patterns(args, name.value in GNU_GREPS)
        elif name.value in PRINTS:
            # As in the inert-write scan, text written into a file with a
            # secret-file name stays in the text the arms match.
            removed = [] if secret_target else args
        elif any(w.value.startswith("--") and w.value != "--" for w in args):
            raise Bail
        if name.value not in PRINTS:
            removed = removed + [w for w in args if is_template(w)]
        for w in removed:
            spans[w.start] = (w.start, w.end, SQ + SQ)
    return list(spans.values())


# ENVIRONMENT PRINTS. Everything below parses the WHOLE command into its simple
# commands and judges each one by what it runs; see NOTE ON ENVIRONMENT PRINTS.
SENT = chr(0xE000)
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
ASSIGN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=")
ARRAY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=\Z")
CLUSTER_RE = re.compile(r"[-+][A-Za-z]+\Z")
BRACE_RE = re.compile(r"\{[^{}]*(,|\.\.)[^{}]*\}")
ANSI_RE = re.compile(r"x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|c(.)")
WORD_END = " \t\n|&;<>()"
RESERVED_SKIP = {"{", "}", "then", "do", "else", "if", "elif", "while", "until",
                 "!", "fi", "done", "esac", "coproc"}
MAX_DEPTH = 16


class Unparsed(Exception):
    def __init__(self, src, pos, why, fix):
        Exception.__init__(self, why)
        self.src, self.pos, self.why, self.fix = src, pos, why, fix


class Refuse(Exception):
    def __init__(self, reason):
        Exception.__init__(self, reason)
        self.reason = reason


# A word: its value has SENT where an expansion stands, so a word is literal
# only when its value holds no SENT and no unquoted glob or brace.
class PW:
    def __init__(self, start, value=""):
        self.start, self.end, self.value, self.quoted, self.glob = start, start, value, False, False


# A simple command, with the text it reads on its input when the command line
# shows that text (a here-document, a here-string, or a pipe from echo).
class PC:
    def __init__(self, src):
        self.src, self.words, self.start, self.end = src, [], None, None
        self.stdin, self.pipe_from, self.kind, self.display = [], None, "simple", None

    def text(self):
        if self.display is not None:
            return self.display
        return "" if self.start is None else self.src[self.start:self.end].strip()


def lit(w):
    return None if (SENT in w.value or w.glob) else w.value


class Parser:
    def __init__(self, s, depth, out):
        if depth > MAX_DEPTH:
            raise Unparsed(s, 0, "commands nested more deeply than the guard reads",
                           "run the inner command on its own")
        self.s, self.n, self.i, self.depth, self.out = s, len(s), 0, depth, out
        self.pending, self.nest = [], 0

    def fail(self, why, fix, pos=None):
        raise Unparsed(self.s, self.i if pos is None else pos, why, fix)

    def at(self, k=0):
        j = self.i + k
        return self.s[j] if j < self.n else ""

    def skip_blanks(self):
        while self.i < self.n:
            c = self.s[self.i]
            if c in BLANKS:
                self.i += 1
            elif c == BSL and self.at(1) == "\n":
                self.i += 2
            else:
                break

    def skip_comment(self):
        j = self.s.find("\n", self.i)
        self.i = self.n if j < 0 else j

    def skip_ws(self):
        while True:
            self.skip_blanks()
            if self.at() == "\n":
                self.i += 1
                if self.pending:
                    self.read_heredocs()
            elif self.at() == "#":
                self.skip_comment()
            else:
                return

    def word_here(self, word):
        if not self.s.startswith(word, self.i):
            return False
        j = self.i + len(word)
        return j >= self.n or self.s[j] in WORD_END

    def read_word(self, paren_ok=False):
        w = PW(self.i)
        val, bare = [], []
        while self.i < self.n:
            c = self.s[self.i]
            if c in BLANKS or c == "\n":
                break
            if c in "<>" and self.at(1) == "(" and self.i == w.start:
                self.i += 2
                self.parse_list(")")
                val.append(SENT)
                bare.append("_")
                continue
            if c == "(":
                if self.i > w.start and ARRAY_RE.match("".join(val)):
                    self.read_array()
                    val.append(SENT)
                    bare.append("_")
                    continue
                if (self.i == w.start and not paren_ok) or re.match(r"\([ \t]*\)", self.s[self.i:self.i + 8]):
                    break
                self.read_glob_group()
                w.glob = True
                val.append(SENT)
                bare.append("_")
                continue
            if c in "|&;<>)":
                break
            if c == SQ:
                j = self.s.find(SQ, self.i + 1)
                if j < 0:
                    self.fail("a single quote that is never closed", "close the quote")
                val.append(self.s[self.i + 1:j])
                bare.append("_")
                w.quoted = True
                self.i = j + 1
            elif c == DQ:
                self.i += 1
                val.append(self.read_dq())
                bare.append("_")
                w.quoted = True
            elif c == BSL:
                if self.i + 1 >= self.n:
                    val.append(BSL)
                    self.i += 1
                    continue
                d = self.s[self.i + 1]
                self.i += 2
                if d != "\n":
                    val.append(d)
                    bare.append("_")
                    w.quoted = True
            elif c == "$":
                val.append(self.read_dollar(False))
                bare.append("_")
            elif c == BTK:
                val.append(self.read_backtick(False))
                bare.append("_")
            else:
                if c in "*?[":
                    w.glob = True
                val.append(c)
                bare.append(c)
                self.i += 1
        w.end = self.i
        w.value = "".join(val)
        if BRACE_RE.search("".join(bare)):
            w.glob = True
        return w

    def read_array(self):
        self.i += 1
        while True:
            self.skip_ws()
            if self.i >= self.n:
                self.fail("an array assignment whose ( is never closed", "close the parenthesis")
            if self.s[self.i] == ")":
                self.i += 1
                return
            start = self.i
            self.read_word()
            if self.i == start:
                self.fail("an array assignment the guard cannot read", "assign the values one by one")

    def read_glob_group(self):
        start, depth = self.i, 0
        while self.i < self.n:
            c = self.s[self.i]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    self.i += 1
                    group = self.s[start:self.i]
                    if re.search(r"[^A-Za-z0-9_.|*?!@^~#,/:\[\]()=%-]", group) or \
                            ("|" not in group and re.search(r"[e+]", group)):
                        self.fail("a parenthesized glob the guard cannot read",
                                  "list the files without a glob qualifier or pattern group", start)
                    return
            elif c in BLANKS or c in "\n$;&<>" or c in (BTK, SQ, DQ, BSL):
                break
            self.i += 1
        self.fail("a ( the guard cannot read as a subshell or a glob",
                  "put the subshell at the start of a command", start)

    def read_dq(self):
        val = []
        while True:
            if self.i >= self.n:
                self.fail("a double quote that is never closed", "close the quote")
            c = self.s[self.i]
            if c == DQ:
                self.i += 1
                return "".join(val)
            if c == BSL and self.at(1) in ("$", BTK, DQ, BSL, "\n"):
                if self.at(1) != "\n":
                    val.append(self.at(1))
                self.i += 2
            elif c == "$":
                val.append(self.read_dollar(True))
            elif c == BTK:
                val.append(self.read_backtick(True))
            else:
                val.append(c)
                self.i += 1

    def read_dollar(self, in_dq):
        start, nxt = self.i, self.at(1)
        if nxt == "(":
            if self.at(2) == "(":
                mark, outlen = self.i, len(self.out)
                self.i += 3
                if self.try_arith():
                    return SENT
                self.i = mark
                del self.out[outlen:]
            self.i += 2
            self.parse_list(")")
            return SENT
        if nxt == "{":
            self.i += 2
            depth = 1
            while True:
                if self.i >= self.n:
                    self.fail("a parameter expansion that is never closed", "close the brace", start)
                c = self.s[self.i]
                if c == BSL:
                    self.i += 2
                elif c == SQ and not in_dq:
                    j = self.s.find(SQ, self.i + 1)
                    if j < 0:
                        self.fail("a single quote that is never closed", "close the quote")
                    self.i = j + 1
                elif c == DQ:
                    self.i += 1
                    self.read_dq()
                elif c == "$" and self.at(1) == "{":
                    depth += 1
                    self.i += 2
                elif c == "$":
                    self.read_dollar(in_dq)
                elif c == BTK:
                    self.read_backtick(in_dq)
                elif c == "}":
                    depth -= 1
                    self.i += 1
                    if depth == 0:
                        return SENT
                else:
                    self.i += 1
        if nxt == SQ and not in_dq:
            self.i += 2
            return self.read_ansi()
        if nxt == DQ and not in_dq:
            self.i += 2
            return self.read_dq()
        if nxt and (nxt.isalnum() or nxt == "_"):
            self.i += 2
            if not nxt.isdigit():
                while self.i < self.n and (self.s[self.i].isalnum() or self.s[self.i] == "_"):
                    self.i += 1
            return SENT
        if nxt and nxt in "@*#?-$!":
            self.i += 2
            return SENT
        self.i += 1
        return "$"

    def read_ansi(self):
        val = []
        simple = {"a": "\a", "b": "\b", "e": chr(27), "E": chr(27), "f": "\f", "n": "\n",
                  "r": "\r", "t": "\t", "v": "\v", BSL: BSL, SQ: SQ, DQ: DQ, "?": "?"}
        while True:
            if self.i >= self.n:
                self.fail("a $' quote that is never closed", "close the quote")
            c = self.s[self.i]
            if c == SQ:
                self.i += 1
                return "".join(val)
            if c != BSL:
                val.append(c)
                self.i += 1
                continue
            d = self.at(1)
            if d in simple:
                val.append(simple[d])
                self.i += 2
                continue
            m = ANSI_RE.match(self.s, self.i + 1)
            if m:
                if m.group(5) is not None:
                    val.append(chr(ord(m.group(5)) & 31))
                elif m.group(4) is not None:
                    val.append(chr(int(m.group(4), 8) & 255))
                else:
                    val.append(chr(min(int(m.group(1) or m.group(2) or m.group(3), 16), 0x10FFFF)))
                self.i = m.end()
                continue
            val.append(BSL)
            self.i += 1

    def read_backtick(self, in_dq):
        start = self.i
        self.i += 1
        inner = []
        while True:
            if self.i >= self.n:
                self.fail("a backquote that is never closed", "close the backquote", start)
            c = self.s[self.i]
            if c == BTK:
                self.i += 1
                break
            if c == BSL and (self.at(1) in ("$", BTK, BSL) or (in_dq and self.at(1) == DQ)):
                inner.append(self.at(1))
                self.i += 2
                continue
            inner.append(c)
            self.i += 1
        Parser("".join(inner), self.depth + 1, self.out).parse_list(None)
        return SENT

    # Reads (( ... )) arithmetic up to its closing )); False when the text is
    # not arithmetic, and then the caller reads it as nested subshells.
    def try_arith(self):
        depth = 0
        try:
            while self.i < self.n:
                c = self.s[self.i]
                if c == "(":
                    depth += 1
                    self.i += 1
                elif c == ")":
                    if depth == 0:
                        if self.at(1) == ")":
                            self.i += 2
                            return True
                        return False
                    depth -= 1
                    self.i += 1
                elif c == "$":
                    self.read_dollar(False)
                elif c == BTK:
                    self.read_backtick(False)
                elif c == DQ:
                    self.i += 1
                    self.read_dq()
                elif c == SQ:
                    j = self.s.find(SQ, self.i + 1)
                    if j < 0:
                        return False
                    self.i = j + 1
                elif c == BSL:
                    self.i += 2
                else:
                    self.i += 1
        except Unparsed:
            return False
        return False

    def read_delim(self):
        val, quoted = [], False
        while self.i < self.n:
            c = self.s[self.i]
            if c in BLANKS or c in "\n|&;<>()":
                break
            if c in (SQ, DQ):
                j = self.s.find(c, self.i + 1)
                if j < 0:
                    self.fail("a quote that is never closed", "close the quote")
                val.append(self.s[self.i + 1:j])
                quoted, self.i = True, j + 1
            elif c == BSL:
                val.append(self.at(1))
                quoted = True
                self.i += 2
            else:
                val.append(c)
                self.i += 1
        if not "".join(val):
            self.fail("a here-document with no delimiter", "name the delimiter after <<")
        return "".join(val), quoted

    def read_heredocs(self):
        pending, self.pending = self.pending, []
        for delim, dash, quoted, owner in pending:
            start, body_end = self.i, self.n
            while self.i < self.n:
                j = self.s.find("\n", self.i)
                end = self.n if j < 0 else j
                line = self.s[self.i:end]
                nxt = self.n if j < 0 else j + 1
                if (line.lstrip("\t") if dash else line) == delim:
                    body_end = self.i
                    self.i = nxt
                    break
                self.i = nxt
            body = self.s[start:body_end]
            if not quoted:
                body = Parser(body, self.depth + 1, self.out).expand_body()
            owner.stdin.append(body)

    def expand_body(self):
        val = []
        while self.i < self.n:
            c = self.s[self.i]
            if c == BSL and self.at(1) in ("$", BTK, BSL, "\n"):
                if self.at(1) != "\n":
                    val.append(self.at(1))
                self.i += 2
            elif c == "$":
                val.append(self.read_dollar(True))
            elif c == BTK:
                val.append(self.read_backtick(True))
            else:
                val.append(c)
                self.i += 1
        return "".join(val)

    def finish(self, cmd):
        if cmd is not None and cmd.words:
            self.out.append(cmd)
        return None

    def parse_list(self, closer, case_item=False):
        self.nest += 1
        if self.nest > 48:
            self.fail("commands nested more deeply than the guard reads", "run the inner command on its own")
        try:
            return self.parse_list_body(closer, case_item)
        finally:
            self.nest -= 1

    def parse_list_body(self, closer, case_item):
        cmd, pipe_from = None, None
        while True:
            self.skip_blanks()
            if self.i >= self.n:
                self.finish(cmd)
                if self.pending:
                    self.read_heredocs()
                if closer:
                    self.fail("a ( or $( that is never closed", "close the parenthesis")
                return None
            c = self.s[self.i]
            if c == "\n":
                cmd, pipe_from = self.finish(cmd), None
                self.i += 1
                if self.pending:
                    self.read_heredocs()
                continue
            if c == "#" and (self.i == 0 or self.s[self.i - 1] in " \t\n;&|()"):
                self.skip_comment()
                continue
            if c == ")":
                if closer == ")":
                    self.finish(cmd)
                    self.i += 1
                    return None
                self.fail("a ) with no ( before it", "remove the stray parenthesis")
            if c in "|&;":
                op = next(o for o in (";;&", ";;", ";&", "||", "|&", "&&", "&>>", "&>", "|", "&", ";")
                          if self.s.startswith(o, self.i))
                if op in ("&>", "&>>"):
                    if cmd is None:
                        cmd = PC(self.s)
                        cmd.pipe_from = pipe_from
                    self.read_redirect(cmd, op)
                    continue
                if op in (";;", ";&", ";;&"):
                    if not case_item:
                        self.fail("a ;; outside a case statement", "remove the extra semicolon")
                    self.finish(cmd)
                    self.i += len(op)
                    return op
                prev = cmd
                cmd = self.finish(cmd)
                pipe_from = prev if op in ("|", "|&") else None
                self.i += len(op)
                continue
            if c in "<>" and self.at(1) != "(":
                if cmd is None:
                    cmd = PC(self.s)
                    cmd.pipe_from = pipe_from
                self.read_redirect(cmd, None)
                continue
            if c == "(" and cmd is not None and len(cmd.words) == 1 and not cmd.words[0].quoted and \
                    cmd.words[0].value == "time":
                cmd.words, cmd.start = [], None
            at_start = cmd is None or (not cmd.words and cmd.kind == "simple")
            if at_start and c == "(":
                if self.at(1) == "(":
                    mark, outlen = self.i, len(self.out)
                    self.i += 2
                    if self.try_arith():
                        cmd = PC(self.s)
                        cmd.kind = "compound"
                        continue
                    self.i = mark
                    del self.out[outlen:]
                self.i += 1
                self.parse_list(")")
                cmd = PC(self.s)
                cmd.kind = "compound"
                continue
            if at_start and case_item and self.word_here("esac"):
                self.finish(cmd)
                return "esac"
            if c == "(" and cmd is not None and len(cmd.words) == 1 and cmd.kind == "simple":
                j = self.i + 1
                while j < self.n and self.s[j] in BLANKS:
                    j += 1
                if j < self.n and self.s[j] == ")":
                    self.i = j + 1
                    cmd = PC(self.s)
                    continue
            start = self.i
            w = self.read_word(paren_ok=cmd is not None and bool(cmd.words))
            if self.i == start:
                self.fail("a character the guard cannot read here", "rewrite the command more simply")
            if not w.quoted and self.at() in ("<", ">") and self.at(1) != "(" and \
                    (w.value.isdigit() or re.match(r"\{[A-Za-z_][A-Za-z0-9_]*\}\Z", w.value)):
                continue
            if cmd is None or cmd.kind == "compound":
                cmd = PC(self.s)
                cmd.pipe_from = pipe_from
            if cmd.kind == "for":
                if not w.quoted and w.value == "do":
                    cmd = self.finish(cmd)
                continue
            if not cmd.words and not w.quoted:
                v = w.value
                if v in RESERVED_SKIP:
                    continue
                if v == "case":
                    self.parse_case()
                    cmd = PC(self.s)
                    cmd.kind = "compound"
                    continue
                if v in ("for", "select"):
                    self.skip_blanks()
                    if self.s.startswith("((", self.i):
                        self.i += 2
                        if not self.try_arith():
                            self.fail("a for (( )) loop the guard cannot read", "loop over a word list")
                    cmd.kind = "for"
                    continue
                if v == "[[":
                    self.parse_cond()
                    cmd = PC(self.s)
                    cmd.kind = "compound"
                    continue
                if v == "function":
                    self.skip_blanks()
                    self.read_word()
                    self.skip_blanks()
                    if self.s.startswith("()", self.i):
                        self.i += 2
                    continue
            if cmd.start is None:
                cmd.start = start
            cmd.words.append(w)
            cmd.end = self.i

    def read_redirect(self, cmd, op):
        if op is None:
            op = next(o for o in ("<<<", "<<-", "<<", ">>", ">|", "<&", ">&", "<>", "<", ">")
                      if self.s.startswith(o, self.i))
        if cmd.start is None:
            cmd.start = self.i
        self.i += len(op)
        self.skip_blanks()
        if op in ("<<", "<<-"):
            delim, quoted = self.read_delim()
            self.pending.append((delim, op == "<<-", quoted, cmd))
        else:
            if self.i >= self.n or self.s[self.i] in "\n|&;)":
                self.fail("a redirection with no target", "name the file after the redirection")
            w = self.read_word()
            if op == "<<<":
                cmd.stdin.append(w.value + "\n")
        cmd.end = self.i

    def parse_case(self):
        self.skip_ws()
        self.read_word()
        self.skip_ws()
        if not self.word_here("in"):
            self.fail("a case statement the guard cannot read", "write it as if statements")
        self.i += 2
        while True:
            self.skip_ws()
            if self.i >= self.n:
                self.fail("a case statement with no esac", "close it with esac")
            if self.word_here("esac"):
                self.i += 4
                return
            if self.s[self.i] == "(":
                self.i += 1
            while True:
                self.skip_blanks()
                if self.i >= self.n:
                    self.fail("a case pattern with no )", "close the pattern with )")
                c = self.s[self.i]
                if c == ")":
                    self.i += 1
                    break
                if c == "|":
                    self.i += 1
                    continue
                start = self.i
                self.read_word(paren_ok=True)
                if self.i == start:
                    self.fail("a case pattern the guard cannot read", "write it as if statements")
            end = self.parse_list(None, case_item=True)
            if end == "esac":
                self.i += 4
                return
            if end is None:
                self.fail("a case statement with no esac", "close it with esac")

    def parse_cond(self):
        while True:
            self.skip_ws()
            if self.i >= self.n:
                self.fail("a [[ test with no ]]", "close it with ]]")
            if self.word_here("]]"):
                self.i += 2
                return
            if self.s.startswith("&&", self.i) or self.s.startswith("||", self.i):
                self.i += 2
                continue
            if self.s[self.i] in "()!<>":
                self.i += 1
                continue
            start = self.i
            self.read_word(paren_ok=True)
            if self.i == start:
                self.fail("a [[ test the guard cannot read", "use [ ] or test")


def parse_all(text, depth):
    out = []
    Parser(text, depth, out).parse_list(None)
    return out


def shown(text):
    t = "".join(ch if 32 <= ord(ch) < 127 or ord(ch) > 159 else "?" for ch in text.replace(SENT, "$"))
    return t if len(t) <= 160 else t[:157] + "..."


SAFE_TEST = 'check that a variable is set without printing its value, [ -n "$NAME" ] && echo set'
SET_LETTERS = {
    "x": "traces each later command with its variables expanded.",
    "v": "prints each later command line as the shell reads it.",
    "a": "exports every variable set after it to each program run.",
    "k": "turns NAME=value arguments into environment assignments.",
    "A": "with no name prints every array with its values.",
}
SET_SAFE = "set only with a literal option, set -e, set -u or set -o pipefail"


def refuse(cmd, what, safe):
    raise Refuse("Secretless: blocked a command that can print the environment, credentials included. Matched " +
                 BTK + shown(cmd.text()) + BTK + ": " + what + " Safe path: " + safe + ".")


def cmd_name(w):
    base = w.value.rsplit("/", 1)[-1]
    if base in ("[", "[["):
        return base
    if SENT in base or (w.glob and re.search(r"[*?\[{]", base)):
        return None
    if base.startswith("=") and not w.quoted:
        base = base[1:]
    return base.lower()


def opt_skip(args, k, with_arg, long_arg=()):
    while k < len(args):
        v = args[k].value
        if v == "--":
            return k + 1
        if not v.startswith("-") or v == "-" or SENT in v:
            return k
        if v.startswith("--"):
            k += 2 if ("=" not in v and v in long_arg) else 1
            continue
        step = 1
        for idx, ch in enumerate(v[1:]):
            if ch in with_arg:
                if idx == len(v) - 2:
                    step = 2
                break
        k += step
    return k


def word(value):
    return PW(0, value)


def strip_assign(words):
    k = 0
    while k < len(words) and ASSIGN_RE.match(words[k].value):
        k += 1
    return words[k:]


def unescape(t):
    table = {"n": "\n", "t": "\t", "r": "\r", BSL: BSL, "a": "\a", "b": "\b", "f": "\f", "v": "\v"}

    def one(m):
        g = m.group(1)
        if g[0] == "0" and len(g) > 1:
            return chr(int(g[1:], 8) & 255)
        if g[0] == "x" and len(g) > 1:
            return chr(int(g[1:], 16))
        return table.get(g, BSL + g)
    return re.sub(r"\\(0[0-7]{0,3}|x[0-9A-Fa-f]{1,2}|.)", one, t, flags=re.S)


def literal_out(prod):
    """What a cat of a here-document, or an echo or printf of literal words, writes; else None."""
    words = strip_assign(prod.words)
    if not words:
        return None
    name = cmd_name(words[0])
    args = [w.value for w in words[1:]]
    if name == "cat" and prod.stdin and all(a.startswith("-") for a in args):
        return prod.stdin[-1]
    if name == "echo":
        while args and re.match(r"-[neE]+\Z", args[0]):
            args = args[1:]
        return unescape(" ".join(args)) + "\n"
    if name == "printf" and args:
        fmt, rest, out = unescape(args[0]), args[1:], []
        for _ in range(64):
            used = False
            for p in re.split(r"(%%|%[-+ #0-9.]*[a-zA-Z])", fmt):
                if p == "%%":
                    out.append("%")
                elif p.startswith("%") and len(p) > 1:
                    used = True
                    out.append(unescape(rest.pop(0)) if rest else "")
                else:
                    out.append(p)
            if not rest or not used:
                break
        return "".join(out)
    return None


def stdin_text(cmd):
    """The text a command reads on its input when the command line shows it, else None."""
    if cmd.stdin:
        return cmd.stdin[-1]
    if cmd.pipe_from is not None:
        return literal_out(cmd.pipe_from)
    return None


def judge_text(cmd, text, depth, what):
    if SENT in text:
        refuse(cmd, what + " carries an expansion, so the guard cannot read the commands it runs.",
               "pass values as arguments, bash -c " + SQ + 'cmd "$1"' + SQ + ' _ "$VALUE"')
    for sub in parse_all(text, depth + 1):
        sub.display = cmd.text()
        judge(sub, sub.words, depth + 1)


SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "yash", "posh"}
DECLARE = {"export", "readonly", "declare", "typeset", "local"}
TRACE_NAMES = ("xtrace", "verbose", "allexport", "keyword")


def judge(cmd, words, depth):
    words = strip_assign(words)
    if not words or cmd.kind != "simple":
        return
    name = cmd_name(words[0])
    if name is None:
        refuse(cmd, "the program name comes from an expansion, so the guard cannot tell which program runs.",
               "name the program literally")
    args = words[1:]
    if name in ("sudo", "doas"):
        k = opt_skip(args, 0, "ugCDhprtTUc", ("--user", "--group", "--prompt", "--chdir", "--host", "--role",
                                               "--type", "--other-user", "--close-from", "--command-timeout"))
        if any(re.match(r"-[A-Za-z]*[elvkKV]", a.value) or a.value in ("--edit", "--list", "--validate")
               for a in args[:k]):
            return
        return judge(cmd, args[k:], depth)
    if name in ("nohup", "builtin", "noglob", "nocorrect", "busybox", "unbuffer", "chronic"):
        return judge(cmd, args, depth)
    if name in ("stdbuf", "setsid", "caffeinate", "ionice"):
        return judge(cmd, args[opt_skip(args, 0, {"stdbuf": "ioe", "caffeinate": "tw", "ionice": "cnp"}.get(name, ""),
                                        ("--input", "--output", "--error", "--class", "--classdata")):], depth)
    if name == "su":
        k = 0
        while k < len(args):
            v = args[k].value
            if v in ("-c", "--command"):
                if k + 1 < len(args):
                    judge_text(cmd, args[k + 1].value, depth, "the string su -c runs")
                return
            if v.startswith("--command="):
                return judge_text(cmd, v.split("=", 1)[1], depth, "the string su -c runs")
            k += 2 if v in ("-s", "--shell", "-g", "--group") else 1
        return
    if name == "alias":
        for a in args:
            if "=" in a.value and not a.value.startswith("-"):
                judge_text(cmd, a.value.split("=", 1)[1], depth, "the alias body")
        return
    if name == "trap":
        k = opt_skip(args, 0, "")
        if k < len(args) and args[k].value not in ("-", "") and len(args) > k + 1:
            judge_text(cmd, args[k].value, depth, "the trap action")
        return
    if name == "command":
        k = opt_skip(args, 0, "")
        if any(re.match(r"-[a-zA-Z]*[vV]", a.value) for a in args[:k]):
            return
        return judge(cmd, args[k:], depth)
    if name == "exec":
        return judge(cmd, args[opt_skip(args, 0, "a"):], depth)
    if name == "nice":
        return judge(cmd, args[opt_skip(args, 0, "n", ("--adjustment",)):], depth)
    if name == "time":
        return judge(cmd, args[opt_skip(args, 0, "fo", ("--format", "--output")):], depth)
    if name == "timeout":
        return judge(cmd, args[opt_skip(args, 0, "sk", ("--signal", "--kill-after")) + 1:], depth)
    if name == "xargs":
        k = opt_skip(args, 0, "IadELnPsRSJ", ("--arg-file", "--delimiter", "--eof", "--max-lines", "--max-args",
                                              "--max-procs", "--max-chars", "--process-slot-var"))
        return judge(cmd, args[k:], depth)
    if name == "watch":
        k = opt_skip(args, 0, "n", ("--interval",))
        if any(re.match(r"-[a-wyz]*x", a.value) or a.value == "--exec" for a in args[:k]):
            return judge(cmd, args[k:], depth)
        if k < len(args):
            judge_text(cmd, " ".join(a.value for a in args[k:]), depth, "the command watch runs")
        return
    if name == "find":
        k = 0
        while k < len(args):
            if args[k].value in ("-exec", "-execdir", "-ok", "-okdir"):
                j = k + 1
                while j < len(args) and args[j].value not in (";", "+"):
                    j += 1
                judge(cmd, args[k + 1:j], depth)
                k = j
            k += 1
        return
    if name == "env":
        return judge_env(cmd, args, depth)
    if name in SHELLS:
        return judge_shell(cmd, name, args, depth)
    if name == "eval":
        if args:
            judge_text(cmd, " ".join(a.value for a in args), depth, "the text eval runs")
        return
    if name in ("source", "."):
        if args and (SENT in args[0].value or args[0].value in ("/dev/stdin", "/dev/fd/0")):
            text = None if SENT in args[0].value else stdin_text(cmd)
            if text is None:
                refuse(cmd, "it runs shell code the guard cannot read before it runs.", "run the commands directly")
            judge_text(cmd, text, depth, "the text source runs")
        return
    if name == "set":
        return judge_set(cmd, args)
    if name in ("setopt", "unsetopt"):
        for a in args:
            n = a.value.lower().replace("_", "")
            if SENT in n or n in TRACE_NAMES or (n.startswith("no") and n[2:] in TRACE_NAMES):
                refuse(cmd, name + " " + a.value + " can turn on tracing or export every variable in zsh.",
                       "leave tracing off; setopt pipefail and setopt errexit are allowed")
        return
    if name == "printenv":
        refuse(cmd, "printenv prints the whole environment, or the value of each variable it names.", SAFE_TEST)
    if name == "compgen":
        refuse(cmd, "compgen lists shell variables, functions and names.", SAFE_TEST)
    if name in DECLARE:
        return judge_declare(cmd, name, args)
    fam = interp_family(name)
    if fam:
        return judge_interp(cmd, fam, args)
    if name in ("docker", "podman"):
        return judge_docker(cmd, args, depth)
    if name in ("docker-compose", "podman-compose"):
        return judge_compose(cmd, args, depth)
    if name == "kubectl":
        return judge_kubectl(cmd, args, depth)
    if name == "tmux":
        if any(a.value == "showenv" or a.value.startswith("show-e") for a in args):
            refuse(cmd, "tmux show-environment prints the environment of the tmux server or session.", SAFE_TEST)
        return
    if name == "launchctl":
        if args and args[0].value in ("getenv", "print", "export"):
            refuse(cmd, "launchctl " + args[0].value + " prints environment values.", SAFE_TEST)
        return
    if name == "systemctl":
        if any(a.value == "show-environment" for a in args):
            refuse(cmd, "systemctl show-environment prints the service manager environment.", SAFE_TEST)
        return
    if name == "npm":
        k = opt_skip(args, 0, "")
        if k < len(args) and args[k].value in ("run", "run-script", "rum", "urn"):
            j = opt_skip(args, k + 1, "")
            if j < len(args) and args[j].value == "env":
                refuse(cmd, "npm run env prints the whole environment npm gives a script.", SAFE_TEST)


def judge_env(cmd, args, depth):
    k = 0
    while k < len(args):
        v = args[k].value
        if SENT in v:
            break
        if v == "--":
            k += 1
            break
        if re.match(r"-[iv0]+\Z", v) or v in ("-", "--ignore-environment", "--null", "--debug"):
            k += 1
        elif v in ("-u", "--unset", "-C", "--chdir", "-P"):
            k += 2
        elif re.match(r"-[iv0]*[uCP].|--unset=|--chdir=", v):
            k += 1
        elif re.match(r"-[iv0]*S|--split-string", v):
            if v == "--split-string" or v.endswith("S"):
                text, rest = (args[k + 1].value if k + 1 < len(args) else ""), args[k + 2:]
            else:
                text, rest = (v.split("=", 1)[1] if v.startswith("--") else v[v.index("S") + 1:]), args[k + 1:]
            if SENT in text:
                refuse(cmd, "the string env -S splits carries an expansion.", "write the program after env literally")
            return judge_env(cmd, [word(t) for t in text.split()] + list(rest), depth)
        elif v.startswith(("--block-signal", "--default-signal", "--ignore-signal", "--list-signal-handling")):
            k += 1
        elif v.startswith("-"):
            refuse(cmd, "env has an option the guard does not know, so it cannot tell whether a program follows.",
                   "use env -u NAME or env NAME=value before the program it runs")
        else:
            break
    while k < len(args) and ASSIGN_RE.match(args[k].value):
        k += 1
    if k >= len(args):
        refuse(cmd, "env with no program after its options and assignments prints the whole environment.",
               "use env only as a prefix that runs a program (env -u NAME cmd), or " + SAFE_TEST)
    judge(cmd, args[k:], depth)


def judge_shell(cmd, name, args, depth):
    k, code_flag, reads_stdin = 0, False, False
    while k < len(args):
        v = args[k].value
        if SENT in v:
            break
        if v in ("--", "-"):
            k += 1
            break
        if v in ("--rcfile", "--init-file"):
            k += 2
            continue
        if v in ("--verbose", "--debugger"):
            refuse(cmd, name + " " + v + " prints the commands it runs.", "run the shell without it")
        if v.startswith("--"):
            k += 1
            continue
        if not CLUSTER_RE.match(v):
            break
        if v[0] == "-" and ("x" in v or "v" in v):
            refuse(cmd, name + " " + v + " traces each command with its variables expanded.",
                   "run the shell without -x or -v")
        k += 1
        if "o" in v[1:] or "O" in v[1:]:
            if k < len(args) and args[k].value.lower().replace("_", "") in TRACE_NAMES:
                refuse(cmd, name + " -o " + args[k].value + " traces commands or exports every variable.",
                       "run the shell without that option")
            k += 1
        code_flag = code_flag or "c" in v[1:]
        reads_stdin = reads_stdin or "s" in v[1:]
    if code_flag:
        if k < len(args):
            judge_text(cmd, args[k].value, depth, "the string " + name + " -c runs")
        return
    if k < len(args) and not reads_stdin:
        return
    text = stdin_text(cmd)
    if text is not None:
        judge_text(cmd, text, depth, "the text " + name + " reads on its input")


def judge_set(cmd, args):
    if not args:
        refuse(cmd, "a bare set prints every shell variable.", SET_SAFE)
    first = lit(args[0])
    if first is None or not CLUSTER_RE.match(first):
        refuse(cmd, "set prints every variable unless its first word is a literal option such as -e, and a word "
                    "that is an expansion may expand to nothing.", SET_SAFE)
    want_name = False
    for w in args:
        v = lit(w)
        if v is None:
            refuse(cmd, "a set word that is an expansion may turn on tracing.", "write every set option literally")
        if want_name:
            n = v.lower().replace("_", "")
            if n in TRACE_NAMES or (n.startswith("no") and n[2:] in TRACE_NAMES):
                refuse(cmd, "set -o " + v + " traces commands with their variables expanded, or exports every "
                            "variable.", SET_SAFE)
            want_name = False
            continue
        if v == "--":
            break
        if CLUSTER_RE.match(v):
            bad = [ch for ch in v[1:] if ch in SET_LETTERS]
            if bad:
                refuse(cmd, "set " + v[0] + bad[0] + " " + SET_LETTERS[bad[0]], SET_SAFE)
            want_name = "o" in v[1:]
            continue
        if v[:1] in ("-", "+"):
            refuse(cmd, "set " + v + " is not an option the guard reads.", SET_SAFE)
        break
    if want_name:
        refuse(cmd, "set -o with no option name prints every shell option.", SET_SAFE)


def judge_declare(cmd, name, args):
    names, opts, after = 0, "", False
    for w in args:
        v = w.value
        if SENT in v.split("=", 1)[0]:
            refuse(cmd, name + " has an argument that is an expansion, which may be an option that prints "
                               "variables.", "write each name literally, " + name + " NAME=value")
        if not after and v == "--":
            after = True
            continue
        if not after and v[:1] in ("-", "+"):
            if re.search(r"[pfFm]", v[1:]):
                refuse(cmd, name + " " + v + " prints variables or functions with their values.", SAFE_TEST)
            opts += v[1:] or v
            continue
        if ASSIGN_RE.match(v):
            names += 1
            continue
        if NAME_RE.match(v):
            if name in ("declare", "typeset", "local") and not opts:
                refuse(cmd, name + " " + v + " with no option prints the variable with its value in zsh when it is "
                                            "already set.", "assign it, " + name + " " + v + "=value; to check it, " +
                       SAFE_TEST)
            names += 1
            continue
        refuse(cmd, name + " has an argument that is neither NAME=value nor NAME.", "write each name literally")
    if names == 0:
        refuse(cmd, "a bare " + name + " lists variables with their values.",
               "assign one, " + name + " NAME=value; to check a variable, " + SAFE_TEST)


PY_WHOLE = [re.compile(r"\benvironb?\b(?!\s*\[)(?!\s*\.\s*get\s*\()")]
JS_TAIL = r"(?!\s*(\?\.|\.)\s*[A-Za-z_$])(?!\s*(\?\.)?\s*\[)"
JS_WHOLE = [re.compile(r"\bprocess\s*(\?\.|\.)\s*env\b" + JS_TAIL),
            re.compile(r"\bprocess\s*(\?\.)?\s*\[\s*[" + SQ + DQ + BTK + r"]env[" + SQ + DQ + BTK + r"]\s*\]" + JS_TAIL),
            re.compile(r"\brequire\s*\(\s*[" + SQ + DQ + BTK + r"](node:)?process[" + SQ + DQ + BTK +
                       r"]\s*\)\s*(\?\.|\.)\s*env\b" + JS_TAIL),
            re.compile(r"\bDeno\s*\.\s*env\s*\.\s*toObject\b"),
            re.compile(r"\bBun\s*\.\s*env\b" + JS_TAIL)]
WHOLE_ENV = {
    "python": PY_WHOLE, "node": JS_WHOLE, "bun": JS_WHOLE, "deno": JS_WHOLE,
    "ruby": [re.compile(r"\bENV\b(?!\s*\[)(?!\s*\.\s*fetch\b)")],
    "perl": [re.compile(r"%(main)?(::)?ENV\b")],
    "php": [re.compile(r"\bgetenv\s*\(\s*\)"), re.compile(r"\$_(ENV|SERVER)\b(?!\s*\[)")],
    "awk": [re.compile(r"\bENVIRON\b(?!\s*\[)")],
    "jq": [re.compile(r"(^|[^.\w$" + SQ + DQ + r"])env\b(?!\s*[." + SQ + DQ + r"])"),
           re.compile(r"\$ENV\b(?!\s*[.\[])")],
}


def interp_family(name):
    if re.match(r"(python|pypy)(\d+(\.\d+)*)?\Z", name):
        return "python"
    if name in ("node", "nodejs"):
        return "node"
    if name in ("awk", "gawk", "mawk", "nawk"):
        return "awk"
    return name if name in ("bun", "deno", "ruby", "perl", "php", "jq") else None


def cluster_codes(args, k, spec):
    """Read the option cluster at args[k]: (program texts it names, next index)."""
    code_flags, attached, separate, digits = spec
    body, i = args[k].value[1:], 0
    while i < len(body):
        ch, rest = body[i], body[i + 1:]
        if ch in code_flags:
            if rest:
                return [rest], k + 1
            return ([args[k + 1].value] if k + 1 < len(args) else []), k + 2
        if ch in separate:
            return [], (k + 1 if rest else k + 2)
        if ch in attached:
            return [], k + 1
        i += 1
        if ch in digits:
            while i < len(body) and body[i].isdigit():
                i += 1
    return [], k + 1


def program_texts(fam, args, cmd):
    """The program texts an interpreter call runs; None when it runs a file the guard does not read."""
    codes, k = [], 0
    if fam == "deno":
        while k < len(args) and args[k].value.startswith("-"):
            k += 1
        if k >= len(args) or args[k].value != "eval":
            return None
        k = opt_skip(args, k + 1, "", ("--ext",))
        return [args[k].value] if k < len(args) else None
    if fam in ("awk", "jq"):
        while k < len(args):
            v = args[k].value
            if v == "--":
                k += 1
                break
            if SENT in v or not v.startswith("-") or v == "-":
                break
            if fam == "jq" and v in ("--arg", "--argjson", "--slurpfile", "--rawfile"):
                k += 3
            elif fam == "awk" and v in ("-e", "--source"):
                codes.append(args[k + 1].value if k + 1 < len(args) else "")
                k += 2
            elif fam == "awk" and v.startswith("--source="):
                codes.append(v.split("=", 1)[1])
                k += 1
            elif v in ("-f", "--file", "--from-file") or v.startswith(("--file=", "--from-file=")):
                return codes or None
            elif v in ("-F", "-v", "--field-separator", "--assign", "--indent", "-L"):
                k += 2
            else:
                k += 1
        if k < len(args):
            codes.append(args[k].value)
        return codes or None
    spec = {"python": ("c", "", "WX", ""), "node": ("ep", "", "r", ""), "bun": ("ep", "", "r", ""),
            "ruby": ("e", "xTWK", "rICEF", "0"), "perl": ("eE", "MmdDCxi", "I", "l0"),
            "php": ("rRBE", "", "dcz", "")}[fam]
    while k < len(args):
        v = args[k].value
        if SENT in v or not v.startswith("-"):
            break
        if v == "--":
            k += 1
            break
        if v == "-":
            t = stdin_text(cmd)
            return [t] if t is not None else None
        if fam == "python" and re.match(r"-[A-Za-z]*m", v) and "c" not in v.split("m")[0]:
            return codes or None
        if fam == "php" and v == "-f":
            return codes or None
        if v.startswith("--"):
            name, eq, val = v.partition("=")
            if fam in ("node", "bun") and name in ("--eval", "--print"):
                if eq:
                    codes.append(val)
                    k += 1
                else:
                    codes.append(args[k + 1].value if k + 1 < len(args) else "")
                    k += 2
                continue
            k += 2 if (fam in ("node", "bun") and not eq and name in ("--require", "--import", "--loader",
                                                                       "--experimental-loader")) else 1
            continue
        if fam in ("node", "bun") and re.match(r"-[ep]+\Z", v):
            codes.append(args[k + 1].value if k + 1 < len(args) else "")
            k += 2
            continue
        found, k = cluster_codes(args, k, spec)
        codes.extend(found)
        if found and fam == "python":
            return codes
    if codes:
        return codes
    if k >= len(args):
        t = stdin_text(cmd)
        return [t] if t is not None else None
    return None


def judge_interp(cmd, fam, args):
    codes = program_texts(fam, args, cmd)
    if not codes:
        return
    text = "\n".join(codes)
    if SENT in text and not text.replace(SENT, "").strip():
        refuse(cmd, "the program text comes from an expansion, so the guard cannot read it.",
               "write the program text literally")
    for p in WHOLE_ENV[fam]:
        m = p.search(text)
        if m:
            raise Refuse("Secretless: blocked script command that reads environment variables. Matched " + BTK +
                         shown(cmd.text()) + BTK + ": a " + fam + " program that names the whole environment (" +
                         shown(m.group(0).strip()) + "), so what it prints can hold every variable, credentials "
                         "included. Safe path: read one variable that holds no secret by name (os.environ.get(" +
                         DQ + "NAME" + DQ + "), process.env.NAME), or " + SAFE_TEST + ".")


RUN_FLAGS = set("ditPT")
RUN_LONG_FLAGS = {"--rm", "--init", "--privileged", "--read-only", "--tty", "--interactive", "--detach",
                  "--publish-all", "--sig-proxy", "--no-healthcheck", "--oom-kill-disable", "--no-deps",
                  "--service-ports", "--use-aliases", "--build", "--quiet-pull", "--no-TTY", "--remove-orphans"}


def skip_run_opts(args, k):
    while k < len(args):
        v = args[k].value
        if v == "--":
            return k + 1
        if not v.startswith("-") or SENT in v:
            return k
        if v.startswith("--"):
            k += 1 if ("=" in v or v in RUN_LONG_FLAGS) else 2
        else:
            k += 1 if all(ch in RUN_FLAGS for ch in v[1:]) else 2
    return k


def judge_docker(cmd, args, depth):
    k = opt_skip(args, 0, "Hcl", ("--host", "--context", "--config", "--log-level", "--tlscacert", "--tlscert",
                                  "--tlskey"))
    if k >= len(args):
        return
    sub = args[k].value
    if sub in ("container", "image", "service") and k + 1 < len(args):
        k, sub = k + 1, args[k + 1].value
    if sub == "compose":
        return judge_compose(cmd, args[k + 1:], depth)
    if sub in ("exec", "run", "create"):
        return judge(cmd, args[skip_run_opts(args, k + 1) + 1:], depth)
    if sub != "inspect":
        return
    rest, fmt, j = args[k + 1:], None, 0
    while j < len(rest):
        v = rest[j].value
        if v in ("-f", "--format"):
            fmt = rest[j + 1].value if j + 1 < len(rest) else ""
            j += 2
            continue
        if v.startswith("--format="):
            fmt = v.split("=", 1)[1]
        elif v.startswith("-f") and not v.startswith("--"):
            fmt = v[2:]
        j += 1
    if fmt is None:
        refuse(cmd, "docker inspect with no --format prints the whole configuration, Env included.",
               "name the fields you need, docker inspect --format " + SQ + "{{.State.Status}}" + SQ + " NAME")
    if SENT in fmt or re.search(r"env", fmt, re.I) or \
            re.search(r"(^|[^A-Za-z0-9_.])\.(Config|ContainerConfig|Spec|TaskTemplate|ContainerSpec)?(?![A-Za-z0-9_.])", fmt):
        refuse(cmd, "the docker inspect template names the Env field or a field that holds it.",
               "name fields that hold no environment, --format " + SQ + "{{.State.Status}}" + SQ)


def judge_compose(cmd, args, depth):
    k = opt_skip(args, 0, "fp", ("--file", "--project-name", "--project-directory", "--env-file", "--profile",
                                 "--ansi", "--progress", "--parallel"))
    if k < len(args) and args[k].value in ("exec", "run"):
        judge(cmd, args[skip_run_opts(args, k + 1) + 1:], depth)


def judge_kubectl(cmd, args, depth):
    vals = [a.value for a in args]
    if "exec" not in vals:
        return
    k = vals.index("exec")
    if "--" in vals[k:]:
        return judge(cmd, args[vals.index("--", k) + 1:], depth)
    j = k + 1
    while j < len(args) and vals[j].startswith("-"):
        j += 1 if ("=" in vals[j] or re.match(r"-[itq]+\Z", vals[j]) or
                   vals[j] in ("--stdin", "--tty", "--quiet")) else 2
    judge(cmd, args[j + 1:], depth)


def env_print_verdict(text):
    """A deny reason when the command can print the environment or cannot be parsed, else None."""
    try:
        for c in parse_all(text, 0):
            judge(c, c.words, 0)
    except Refuse as r:
        return r.reason
    except Unparsed as u:
        return ("Secretless: blocked a command the guard cannot parse. Unparsed at " + BTK +
                shown(u.src[u.pos:u.pos + 60]) + BTK + ": " + u.why + ". A command the guard cannot read may print "
                "the environment, so it is refused. Safe path: " + u.fix + ", or split it into simpler commands.")
    except RecursionError:
        return ("Secretless: blocked a command the guard cannot parse: it nests more deeply than the guard reads. "
                "Safe path: split it into simpler commands.")
    return None


# The first line of output is the verdict: ENV-PRINT: and a JSON string, the
# deny reason; OK: and the reduced command; or PASS: when the command prints no
# environment and nothing in it can be reduced.
def main():
    try:
        cmd = sys.stdin.buffer.read().decode("utf-8")
    except Exception:
        sys.stdout.write("ENV-PRINT:" + json.dumps("Secretless: blocked a command that is not UTF-8 text, which "
                                                   "the guard cannot parse. Safe path: write the command in UTF-8."))
        return
    try:
        verdict = env_print_verdict(cmd)
    except Exception:
        verdict = ("Secretless: blocked a command the guard failed to parse. A command the guard cannot read may "
                   "print the environment, so it is refused. Safe path: split it into simpler commands.")
    if verdict:
        sys.stdout.write("ENV-PRINT:" + json.dumps(verdict))
        return
    try:
        spans = sorted(reducible_spans(cmd))
    except Exception:
        sys.stdout.write("PASS:")
        return
    out, last = [], 0
    for start, end, repl in spans:
        out.append(cmd[last:start])
        out.append(repl)
        last = end
    out.append(cmd[last:])
    sys.stdout.buffer.write(("OK:" + "".join(out)).encode("utf-8"))


main()
`;

// The two secret-file-read rules match command TEXT, so a command that only
// WRITES text naming a secret file was refused as a read: a heredoc writing
// code that uses `process.env` to a scratch file, or `printf` of a note saying
// "the head of process.env.PATH", trips the reader-verb rule on its words.
// This program, run on the command, prints the text those two rules should
// see instead when the command is one write the shell can neither expand nor
// run, and prints nothing otherwise, which leaves the whole command scanned.
//
// The admitted shapes are named by what consumes the text, never by how the
// text is spelled, so an unknown program is never taken for a sink:
//   cat > FILE <<'DELIM' ... DELIM   the heredoc body is dropped
//   printf 'text' ... > FILE         the single-quoted text is dropped
//   echo 'text' ... >> FILE          the single-quoted text is dropped
// `cat` takes no operand here: an operand is a file it reads. printf and echo
// read no file. The delimiter must be single-quoted, so the body is not
// expanded. There is exactly one `>` or `>>`, its target is a plain path the
// file-path guard does not protect (no secret-file suffix, .tfstate or
// .tfvars, no .envrc, .npmrc, .pypirc, .netrc or .git-credentials, nothing
// under .ssh/, secrets/ or another credential directory), and every other character outside single quotes is
// one the shell gives no meaning to: no pipe, no `;` or `&&`, no `$`, no
// double quote, no second redirect. The heredoc ends at the FIRST line equal
// to the delimiter, as in the shell, and nothing but blank lines may follow
// it: a command after the terminator runs and stays scanned.
//
// It runs under the python3 extraction only; the grep fallback scans the whole
// command as before. It is written for `python3 -c '...'`, so it holds no
// single quote; \x27 stands for one inside its regular expressions.
const INERT_WRITE_SCAN_PY = String.raw`import re,sys
WORD = r"(?:\x27[^\x27]*\x27|[A-Za-z0-9_%+,./:=@~-])+"
TOKEN = re.compile(r"[ \t]+|>>?|" + WORD)
PLAIN = re.compile(r"[A-Za-z0-9_%+,./:=@~-]+\Z")
SECRET = re.compile(r"\.(env|key|pem|p12|pfx|crt)([^A-Za-z0-9]|\Z)|\.(tfstate|tfvars)\Z"
    r"|(\A|/)\.(envrc|npmrc|pypirc|git-credentials|netrc)\Z"
    r"|credentials/|\.aws/credentials|\.ssh/|\.docker/config\.json|secrets/"
    r"|\.opena2a/secretless-ai/|\.secretless-ai/", re.I)
HEREDOC = re.compile(r"([^<]*)<<[ \t]*\x27([A-Za-z0-9_.-]+)\x27([^<]*)\Z")
def words(s):
    out, i = [], 0
    while i < len(s):
        m = TOKEN.match(s, i)
        if not m:
            return None
        if m.group().strip(" \t"):
            out.append(m.group())
        i = m.end()
    return out
def sink(ws):
    ops = [i for i, w in enumerate(ws) if w in (">", ">>")]
    if len(ops) != 1 or ops[0] + 1 >= len(ws):
        return False
    t = ws[ops[0] + 1]
    return PLAIN.match(t) is not None and SECRET.search(t) is None
def scan_text(cmd):
    lines = cmd.split("\n")
    m = HEREDOC.match(lines[0])
    if m:
        ws = words(m.group(1) + " " + m.group(3))
        if ws is None or len(ws) != 3 or ws[0] != "cat" or not sink(ws):
            return None
        delim = m.group(2)
        if delim not in lines[1:]:
            return None
        end = lines.index(delim, 1)
        if "".join(lines[end + 1:]).strip():
            return None
        return lines[0] + "\n" + delim
    ws = words(cmd.strip(" \t\n"))
    if not ws or ws[0] not in ("printf", "echo") or not sink(ws):
        return None
    return re.sub(r"\x27[^\x27]*\x27", chr(39) * 2, cmd)
try:
    out = scan_text(sys.stdin.buffer.read().decode("utf-8", "surrogateescape"))
    if out:
        sys.stdout.buffer.write(out.encode("utf-8", "surrogateescape"))
except Exception:
    pass`;

// The two expressions of the guard's accessor exemption (NOTE ON ENVIRONMENT
// ACCESSORS): the characters that withhold it, and the shape of a plain grep
// whose pattern word it may rewrite.
const SEARCH_WITHHELD_ERE = '[;&<>$`[:cntrl:]]';
const SEARCH_SHAPE_ERE = String.raw`^([[:blank:]]*(grep|egrep|fgrep|git[[:blank:]]+grep)([[:blank:]]+-[a-cg-ln-zE-Z0-9]+)*[[:blank:]]+(-e[[:blank:]]+)?)("([^"\]|[\][^"])*"|'[^']*'|([A-Za-z0-9_./]|[\][A-Za-z0-9_./])+)(([[:blank:]]+(--|[A-Za-z0-9_./*?@%+=:,][A-Za-z0-9_./*?@%+=:,-]*))*[[:blank:]]*([|][[:blank:]]*(head|wc|sort|uniq)([[:blank:]]+-[A-Za-z0-9]+)*[[:blank:]]*)*)$`;

// src/guard-verdict-snapshot.test.ts runs the script this returns over every
// command in src/fixtures/guard-corpus.txt, with and without python3, and fails
// when a verdict differs from src/fixtures/guard-verdicts.txt. A change to the
// script updates that snapshot, and the snapshot diff shows the verdicts the
// change moves.
function generateClaudeHookScript(customRules?: CustomRules | null): string {
  // Three categories of secret-file signals. Each matches differently:
  //  - extensions: suffix match on basename, e.g. `server.key`, `prod.env`, `id_rsa.pem`.
  //    The previous `^\.key` anchored form only caught literal dotfiles (`.key`) and
  //    silently allowed the far more common `name.key`/`prod.env` suffix form.
  //  - dotfileNames: exact basename match for credential dotfiles with no suffix form.
  //  - pathFragments: case-insensitive substring match anywhere in the path.
  // All three come from SECRET_FILE_PATTERNS (secretFileRuleParts), the list
  // the Bash rule's names come from too. The dotenv names of the list are left
  // to the `.env|.env.*|.envrc` case of classify_path.
  const secretExtensions = [...SECRET_FILE_RULE_PARTS.extensions];
  const dotfileNames = SECRET_FILE_RULE_PARTS.dotfileNames.filter((n) => n !== '.env' && !n.startsWith('.env.'));
  // Key the credentials rule on the STORE (`credentials/`), never on the bare
  // topic word. A bare `credentials` becomes the case glob `*credentials*` below
  // and matches ANY path merely NAMING the subject: the only tracked file in this
  // repository it caught was `docs/use-cases/protect-my-credentials.md`, our own
  // use-case page, which holds no credential and cannot reach the template-suffix
  // exemption because it is a `.md`. The canonical list has the store form:
  // SECRET_FILE_PATTERNS in patterns.ts spells it `credentials/`. The store
  // itself loses nothing:
  // `credentials/prod.json` still matches here, `~/.aws/credentials` matches the
  // next fragment, and `.git-credentials` is an exact basename in dotfileNames.
  const pathFragments = [...SECRET_FILE_RULE_PARTS.pathFragments, ...SECRET_FILE_RULE_PARTS.storeFragments];

  // Merge custom file patterns from .secretless-rules.yaml into the right
  // bucket. Each bucket below becomes a glob matched against the path the tool
  // was given, so a pattern an operator wrote in the deny-rule grammar's
  // absolute `//` form is reduced to the single slash a real path carries
  // first: `*//srv/app/creds/*.json*` matches no path that exists, which left
  // the guard hook — the layer that actually refuses the read — inert for
  // exactly the pattern the operator wrote to be protected.
  if (customRules?.files) {
    for (const raw of customRules.files) {
      const p = filesystemPathForm(raw.trim());
      if (!p) continue;
      const extMatch = p.match(/^\*?\.([A-Za-z0-9]+)$/); // `*.foo` or `.foo`
      if (extMatch && !p.includes('/')) {
        const ext = extMatch[1].toLowerCase();
        if (!secretExtensions.includes(ext)) secretExtensions.push(ext);
      } else if (p.startsWith('.') && !p.includes('/') && !p.includes('*')) {
        if (!dotfileNames.includes(p)) dotfileNames.push(p);
      } else if (!pathFragments.includes(p)) {
        pathFragments.push(p);
      }
    }
  }

  const extAlternation = secretExtensions.join('|');
  const dotfileCases = dotfileNames.map(n => n.toLowerCase()).join('|');
  // Emit fragments as UNQUOTED case globs so a custom rule's `*` keeps glob semantics
  // (`private*` must still match `private_key.txt`). Single-quoting made the `*` literal,
  // silently neutering wildcard custom rules. Custom rules are restricted upstream by
  // validateRules' SAFE_PATTERN (alphanumerics + `_ * . - / [ ] { } ?` only — no quotes,
  // `)`, `;`, `|`, backtick or `$`), so an unquoted glob cannot break out of the `case`.
  const fragmentCases = pathFragments.map(f => `*${f.toLowerCase()}*`).join('|');

  return `#!/bin/bash
# Secretless Guard — PreToolUse hook for Claude Code
# Blocks file access to secrets before they enter AI context.
# Managed by secretless-ai. Do not edit manually.
# Written by secretless-ai ${VERSION}

set -euo pipefail

# Match bytewise, not by the ambient locale.
#
# In a UTF-8 locale grep decodes each line as characters, and a line carrying an
# invalid byte sequence cannot be decoded, so any pattern using a bracket
# expression stops matching on that line while a plain literal pattern still
# does. That is an evasion: appending one invalid byte to a secret-reading
# command made the bracket-expression guards below fall silent. LC_ALL=C removes
# the decoding step, so a command cannot change how it is matched by carrying
# undecodable bytes, and matching no longer varies with the developer's locale.
export LC_ALL=C

# NOTE ON TEMPORARY FILES. bash 3.2, the /bin/bash of macOS, writes the text of
# every here-document and here-string to a temporary file, and bash 5 does so
# for a long one. When that file cannot be written (a full disk, a sandbox that
# refuses the write), the command it feeds does not run, and set -e does not
# stop the script. So this script feeds no command that way, and its verdict
# does not depend on a temporary file: the text it carries is assigned in
# single quotes, the candidate paths are split at line breaks, and grep reads a
# text through a pipe (text_matches below), whose failure makes the script exit
# 2, the code the hook protocol reads as a refusal.

INPUT=$(cat)
NL='
'
# Each field is optional depending on the tool (a Bash call has no file_path; a
# Read call has no command), so a non-matching grep is normal, not an error. The
# trailing \`|| true\` keeps a no-match from returning non-zero and tripping
# \`set -euo pipefail\` — without it the whole Bash-command branch below was dead:
# every Bash call died at the FILE_PATH line (grep found no file_path) before any
# command guard ran. Regression: release-test 2026-07-16.
# Parse tool_name with a real JSON parser when one is available, for the same
# reason the command extraction below does. The grep is the fallback for hosts
# without python3, and it takes spaces or tabs on each side of the colon. It
# matched only '"tool_name":"…"', so a payload with a space after the colon, as
# a pretty-printer writes it, gave an empty TOOL_NAME there, the Bash branch
# below was skipped, and every command guard failed OPEN. That is the same
# dead-branch class as the 2026-07-16 FILE_PATH regression, reached through
# formatting rather than through \`set -euo pipefail\`. A line break between a
# key and its colon is still not read without python3.
TOOL_NAME=""
# python3 is looked for once per call, here, and every later step reads the
# answer.
HAVE_PYTHON3=0
if command -v python3 >/dev/null 2>&1; then
  HAVE_PYTHON3=1
fi
if [ "$HAVE_PYTHON3" -eq 1 ]; then
  # Emit ONLY a non-empty string. str() of a number, bool or dict would produce
  # a non-empty WRONG value ('123', 'True', "{'a': 1}"), which suppresses the
  # grep fallback below and leaves the guard reading a field that isn't there.
  TOOL_NAME=$(printf '%s' "$INPUT" | python3 -c 'import json,sys
try:
    v = json.load(sys.stdin).get("tool_name")
    sys.stdout.write(v if isinstance(v, str) else "")
except Exception:
    pass' 2>/dev/null || true)
fi
if [ -z "$TOOL_NAME" ]; then
  # The first match is the text up to the first line break, as head -1 gave
  # it, and its value is the text between the third double quote and the
  # fourth, as cut -d'"' -f4 gave it: the match holds four, and a line of
  # grep's own with no double quote in it is kept whole, as cut kept it. A
  # payload without the key cannot match, so grep is not started for it.
  case "$INPUT" in
    *'"tool_name"'*)
      TOOL_NAME=$(echo "$INPUT" | grep -oE '"tool_name"[[:space:]]*:[[:space:]]*"[^"]*"' || true)
      TOOL_NAME=\${TOOL_NAME%%"$NL"*}
      case "$TOOL_NAME" in
        *'"'*'"'*'"'*)
          TOOL_NAME=\${TOOL_NAME#*'"'}
          TOOL_NAME=\${TOOL_NAME#*'"'}
          TOOL_NAME=\${TOOL_NAME#*'"'}
          TOOL_NAME=\${TOOL_NAME%%'"'*}
          ;;
        *'"'*) TOOL_NAME="" ;;
      esac
      ;;
  esac
fi

# Extract file path from tool input (handles Read, Grep, Glob, Edit, Write).
# Same compact-JSON brittleness as TOOL_NAME above: a pretty-printed payload
# left FILE_PATH empty and the file guard never ran. Parse properly when
# python3 is available, keep the greps as the fallback, and let them take
# spaces or tabs on each side of the colon as the TOOL_NAME grep does.
# Collect EVERY candidate path, not just the first. The structured parse reads
# the documented top-level fields; the greps additionally sweep the whole
# payload, so a nested shape (MultiEdit-style edit lists, MCP tool payloads)
# whose secret path is not at the top level is still seen. Checking the union
# is what keeps the structured parse from NARROWING the older grep behaviour.
# Only non-empty strings are emitted, for the same reason as TOOL_NAME above.
FILE_PATH_CANDIDATES=""
if [ "$HAVE_PYTHON3" -eq 1 ]; then
  FILE_PATH_CANDIDATES=$(printf '%s' "$INPUT" | python3 -c 'import json,sys
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("file_path", "path") and isinstance(v, str) and v:
                yield v
            else:
                yield from walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from walk(v)
try:
    sys.stdout.write("\\n".join(walk(json.load(sys.stdin))))
except Exception:
    pass' 2>/dev/null || true)
fi
# A payload that does not hold the text "file_path", or "path", with its
# quotes cannot match the grep for that key, so that grep and its cut are not
# started. When all three lists are empty there is no line to keep or sort, and
# the result is empty as before. Otherwise the three are joined, emptied of
# blank lines and sorted as before.
SWEPT_FILE_PATHS=""
case "$INPUT" in
  *'"file_path"'*)
    SWEPT_FILE_PATHS=$(echo "$INPUT" | grep -oE '"file_path"[[:space:]]*:[[:space:]]*"[^"]*"' | cut -d'"' -f4 || true)
    ;;
esac
SWEPT_PATHS=""
case "$INPUT" in
  *'"path"'*)
    SWEPT_PATHS=$(echo "$INPUT" | grep -oE '"path"[[:space:]]*:[[:space:]]*"[^"]*"' | cut -d'"' -f4 || true)
    ;;
esac
if [ -n "$FILE_PATH_CANDIDATES$SWEPT_FILE_PATHS$SWEPT_PATHS" ]; then
  FILE_PATH_CANDIDATES=$(printf '%s\\n%s\\n%s\\n' \\
    "$FILE_PATH_CANDIDATES" \\
    "$SWEPT_FILE_PATHS" \\
    "$SWEPT_PATHS" \\
    | grep -v '^$' | sort -u || true)
fi
# The first candidate: the text up to the first line break.
FILE_PATH=\${FILE_PATH_CANDIDATES%%"$NL"*}

# For Bash tool, check the command for secret access patterns
if [ "$TOOL_NAME" = "Bash" ]; then
  # Extract the command with a real JSON parser when one is available. The old
  # grep 'command":"[^"]*"' stopped at the FIRST double quote, so any command
  # containing a quote (\`x="" ; cat .env\`, \`eval "$(secretless-ai env)"\`) was
  # truncated before the dangerous part and slipped past every guard below.
  # python3's json module handles the escaping correctly; the grep is only a
  # fallback for hosts without python3 (there the native permissions.deny rules
  # remain the enforcing layer). Regression: adressed 2026-07-16 (issue #99).
  COMMAND=""
  FILE_READ_SCAN=""
  if [ "$HAVE_PYTHON3" -eq 1 ]; then
    # surrogatepass so a lone surrogate in the command can't raise mid-write and
    # leave us empty; write bytes so no encoding step can fail.
    COMMAND=$(printf '%s' "$INPUT" | python3 -c 'import json,sys
try:
    ti = (json.load(sys.stdin).get("tool_input") or {})
    sys.stdout.buffer.write((ti.get("command") or "").encode("utf-8","surrogatepass"))
except Exception:
    pass' 2>/dev/null || true)
    # The text the two secret-file-read rules below match: the command with the
    # text of one inert write left out (cat > FILE <<'DELIM', or printf or echo
    # of single-quoted text into a file), so a note that names a secret file is
    # not refused as a read of one. Empty for every other command, and on any
    # error, and then the whole command is scanned. -I keeps a module in the
    # working directory from standing in for the standard library.
    if [ -n "$COMMAND" ]; then
      FILE_READ_SCAN=$(printf '%s' "$COMMAND" | python3 -I -c '${INERT_WRITE_SCAN_PY}' 2>/dev/null || true)
    fi
  fi
  # Fail CLOSED: if python is absent OR its extraction produced nothing (parse
  # error, odd input), fall back to the grep extraction rather than leaving
  # COMMAND empty — an empty COMMAND would skip every guard below. The grep
  # reads the JSON string up to its closing quote, stepping over each escape, so
  # an escaped quote inside the command does not end it. It used to stop at the
  # first \`\\"\`, and \`echo "$GITHUB_TOKEN"\` or \`x=""; cat .env\` reached the
  # rules below as \`echo \\\` and \`x=\\\`. The escapes stay as the payload writes
  # them: a quote is \`\\"\`, a line break \`\\n\`, a tab \`\\t\`, a backslash \`\\\\\`.
  # Spaces or tabs may stand on each side of the colon, as for TOOL_NAME. The
  # key, the colon and the quotes are cut off by parameter expansion: through
  # the first colon, which the key and the blanks before it do not hold, then
  # through the next quote, the one that opens the value, and the closing quote
  # last, so this needs no program beyond grep and head.
  COMMAND_FORM=text
  if [ -z "$COMMAND" ]; then
    COMMAND_FORM=json
    # The first match is the text up to the first line break.
    COMMAND=$(echo "$INPUT" | grep -oE '"command"[[:space:]]*:[[:space:]]*"([^"\\\\]|\\\\.)*"' || true)
    COMMAND=\${COMMAND%%"$NL"*}
    COMMAND=\${COMMAND#*:}
    COMMAND=\${COMMAND#*'"'}
    COMMAND=\${COMMAND%'"'}
  fi
  # NOTE ON LINE CONTINUATIONS. bash removes a backslash-newline pair before it
  # splits a command into words, so \`cat \\\` on one line and a secret path on
  # the next is the same read as the one-line form. Every arm below matches a
  # line at a time, and admitted the split form while it refused the one-line
  # form. So before any arm runs, the hook judges the command with every pair
  # removed, by running itself on that text, and a deny there is the verdict.
  # Then it judges the command as written, as before, so the joined text can
  # only add a denial: a continuation that bash would not join, inside single
  # quotes or at the end of a comment, could otherwise hide a read that the
  # text as written shows. Removing the pair inside single quotes, where bash
  # keeps it, can likewise only refuse more, and that over-approximation is
  # meant. With python3 the command is text and the pair is a backslash and a
  # line break. Without it the command is the JSON string, where the pair is
  # the escapes \`\\\\\` and \`\\n\`; an escape is removed whole, after an even run
  # of backslashes only, so an escaped backslash followed by the letter n is not
  # taken for one. Removing a pair can leave a new one, a backslash before it
  # and a line break after it, so pairs are removed until none is left: with
  # python3 in one pass, which drops a line break together with the backslash
  # the text kept so far ends in, and without it by the sed loop. bash's own
  # substitution is not used for this: on bash 3.2, the /bin/bash of macOS, one
  # pass over a few thousand backslashes takes seconds. The run on the joined
  # text gets the argument --joined-run and does not join again, so the hook
  # runs itself at most once, however the pairs nest. If the run on the joined
  # text fails, the command is refused.
  CONTINUATION_NL='
'
  JOINED_INPUT=""
  if [ "\${1:-}" = --joined-run ]; then
    : # this run judges text that is already joined
  elif [ "$COMMAND_FORM" = text ]; then
    case "$COMMAND" in
      *"\\\\$CONTINUATION_NL"*)
        JOINED_INPUT=$(printf '%s' "$COMMAND" | python3 -I -c 'import json,sys
joined = bytearray()
for byte in sys.stdin.buffer.read():
    if byte == 10 and joined and joined[-1] == 92:
        joined.pop()
    else:
        joined.append(byte)
sys.stdout.write(json.dumps({"tool_name": "Bash", "tool_input": {"command": joined.decode("utf-8", "surrogateescape")}}))' 2>/dev/null) || JOINED_INPUT="failed"
        ;;
    esac
  else
    # sed changes nothing in a command that does not hold the three backslashes
    # and the n of the two escapes, so it is started only for one that does.
    JOINED="$COMMAND"
    case "$COMMAND" in
      *'\\\\\\n'*)
        JOINED=$(printf '%s\\n' "$COMMAND" \\
          | sed -E -e ':join' -e 's/(^|[^\\\\])((\\\\\\\\)*)\\\\\\\\\\\\n/\\1\\2/' -e 't join' 2>/dev/null) || JOINED="$COMMAND"
        ;;
    esac
    if [ "$JOINED" != "$COMMAND" ]; then
      JOINED_INPUT=$(printf '{"tool_name":"Bash","tool_input":{"command":"%s"}}' "$JOINED")
    fi
  fi
  if [ -n "$JOINED_INPUT" ]; then
    JOINED_VERDICT=""
    if [ "$JOINED_INPUT" = failed ] \\
      || ! JOINED_VERDICT=$(printf '%s' "$JOINED_INPUT" | "$BASH" "$0" --joined-run 2>/dev/null); then
      JOINED_VERDICT='{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked command the guard could not judge with its line continuations joined. Safe path: write the command on one line."}}'
    fi
    if [ -n "$JOINED_VERDICT" ]; then
      printf '%s\\n' "$JOINED_VERDICT"
      exit 0
    fi
  fi
  if [ -z "$FILE_READ_SCAN" ]; then
    FILE_READ_SCAN="$COMMAND"
  fi
  # NOTE ON WORD CHECKS. Each rule below that starts grep names a fixed word
  # that every match of it holds: python or node, printenv, secretless-ai. A
  # text without the word cannot match the rule, so grep is not started for it;
  # a text with the word goes to the same grep as before. holds is true when
  # the text $1 holds one of the globs that follow it. A glob names both cases
  # of each letter where the rule ignores case. A text over 8192 bytes is not
  # searched here: holds is true for it, so grep reads it as before, because a
  # case match over a few MB is slow on bash 3.2. text_matches below is left
  # as it was, without a word check: when grep cannot run it refuses the call,
  # and it must do so for every command.
  holds() {
    local text=$1 word
    shift
    [ "\${#text}" -le 8192 ] || return 0
    for word in "$@"; do
      case "$text" in *$word*) return 0 ;; esac
    done
    return 1
  }
  # The text a command rule matched, for its deny reason, so the reason names
  # what tripped it: the first span of $3 that the boundary $1 followed by the
  # rule $2 matches, run on to the end of its word, cut to 160 characters, and
  # starting where $2 starts. The boundary is up to two characters (a \`\\n\`
  # escape), and the fewest are dropped, so \`\\tail .env\` keeps its verb. A
  # \`\\n\` escape is dropped first, since ncat is a verb too and \`\\ncat .env\`
  # is a line break, then \`cat .env\`. Every
  # character JSON cannot carry raw becomes ?, and quotes and backslashes are
  # escaped, so the reason stays one JSON document whatever the command holds.
  matched_text() {
    local m c first
    m=$(printf '%s\\n' "$3" | grep -oiE "$1$2[^[:space:]]*" || true)
    m=\${m%%"$NL"*}
    first=$m
    case "$m" in '\\n'*) first=\${m:2} ;; esac
    for c in "$first" "$m" "\${m:1}" "\${m:2}"; do
      if printf '%s\\n' "$c" | grep -qiE "^$2"; then m=$c; break; fi
    done
    printf '%s\\n' "$m" \\
      | tr -c '[:print:]\\n' '?' | cut -c1-160 | sed -e 's/\\\\/\\\\\\\\/g' -e 's/"/\\\\"/g' || true
  }
  # Whether grep with the options $1 finds the pattern $2 in the text $3, read
  # as grep -q reads its input. The text goes through a pipe, not a here-string
  # (NOTE ON TEMPORARY FILES). grep -q stops at its first match and the writer
  # can die of SIGPIPE, so pipefail is off in the subshell and its status is
  # grep's own: 0 for a match, 1 for none. Any other status means the rule was
  # not checked, and the guard exits 2, which the hook protocol reads as a
  # refusal.
  text_matches() {
    local rc=0
    (set +o pipefail; printf '%s\\n' "$3" | grep -q "$1" -- "$2") || rc=$?
    if [ "$rc" -le 1 ]; then
      return "$rc"
    fi
    echo "Secretless: blocked a call the guard could not check: grep exited $rc." >&2
    exit 2
  }
  # NOTE ON TEMPLATE FILES. The file-path guard below allows template files
  # (.example, .sample, .template, .dist), but the command guard matches text,
  # and a textual exemption for a template name is a bypass. Outside the
  # commands the analyzer reads in full it refuses \`cat <name>.env.example\`,
  # a known, deliberate over-block, NOT an oversight.
  #
  # The obvious fix — subtract template-suffixed tokens from the command before
  # matching — was implemented, tested against a 50-command corpus, and then
  # REVERTED, because it is a credential bypass. This guard is a denylist over
  # command TEXT, and its only evidence is the literal secret path appearing
  # after a verb. Removing that literal hands the attacker the deletion:
  #
  #     cat "$(basename <name>.env.example .example)"
  #
  # reconstructs the real path from the very token the scrub erased, needs no
  # preconditions (basename is pure string manipulation, the template need not
  # exist), and was measured reading a real secret. Requiring the extension
  # match at the end of the token fails the same way, because the template token
  # still never matches. Any textual exemption for the template NAME permits
  # deriving the real name from it.
  #
  # The exemption is therefore granted only where no derivation can happen:
  # the analyzer below (OPERATION BEFORE TEXT) removes a template file operand
  # only from a command it understands in full, one with no expansion at all
  # and no program that runs a command or reads file names from its input, so
  # the template word is the literal name of the file opened. \`cat
  # .env.example\` passes with python3; the basename form above, a pipe into
  # xargs, any command the analyzer does not read, and every command without
  # python3 are still judged on their full text, where over-blocking a
  # placeholder file is the correct trade against leaking a real one.
  #
  # NOTE ON ENVIRONMENT ACCESSORS. \`process.env\`, \`import.meta.env\` and
  # \`Deno.env\` contain the \`.env\` token, so \`grep -c "process\\.env" app.ts\`,
  # the first command of any audit of how a codebase reads its configuration,
  # was refused as a secret-file read (#119). An accessor is rewritten to a
  # neutral form before the file-read arm below ONLY inside the pattern argument
  # of grep, egrep, fgrep or git grep: the first word after option groups that
  # take no argument (none of e f A B C m d D), or the word after a lone -e.
  # Everywhere else the text is untouched, because a file called process.env
  # is a name.env file, which this guard treats as a secret file: a file
  # argument (\`grep API_KEY process.env\`), the word after -f, and every other
  # command (\`cat process.env\`) still block.
  #
  # The shape below is strict, so that the word it exempts is the one argument
  # grep reads as its pattern. The pattern word is quoted in one piece or made
  # of plain characters, so brace or glob expansion cannot split it into a
  # pattern plus a file. After it come only plain words and \`--\`: grep
  # permutes its options, and a later -e or -f, quoted or not, turns the first
  # word into a file argument. The exemption is also withheld from any command
  # carrying ; & > < $, a backtick or a control character, and from a pipe
  # into anything but head, wc, sort or uniq with options only, because grep
  # PRINTS the accessor: \`grep -o "process.env" README.md | cut -c8- | xargs
  # cat\` rebuilds \`.env\` from its output, the derivation NOTE ON TEMPLATE
  # FILES describes. The interpreter one-liner arm keeps the original text.
  FILE_READ_COMMAND="$COMMAND"
  SEARCH_WITHHELD=${shellQuote(SEARCH_WITHHELD_ERE)}
  SEARCH_SHAPE=${shellQuote(SEARCH_SHAPE_ERE)}
  if [ -n "$SEARCH_WITHHELD" ] && [ -n "$SEARCH_SHAPE" ] \\
    && ! [[ $COMMAND =~ $SEARCH_WITHHELD ]] && [[ $COMMAND =~ $SEARCH_SHAPE ]]; then
    SEARCH_HEAD=\${BASH_REMATCH[1]-}
    SEARCH_PATTERN=\${BASH_REMATCH[5]-}
    SEARCH_TAIL=\${BASH_REMATCH[8]-}
    # The three parts must rebuild the command exactly, or nothing is exempt.
    if [ -n "$SEARCH_PATTERN" ] && [ "$SEARCH_HEAD$SEARCH_PATTERN$SEARCH_TAIL" = "$COMMAND" ]; then
      SEARCH_PATTERN=$(printf '%s\\n' "$SEARCH_PATTERN" | sed -E 's#(^|[^A-Za-z0-9_$./])(process|import\\\\?\\.meta|Deno)\\\\?\\.env#\\1\\2_env#g' 2>/dev/null) || SEARCH_PATTERN=""
      [ -z "$SEARCH_PATTERN" ] || FILE_READ_COMMAND="$SEARCH_HEAD$SEARCH_PATTERN$SEARCH_TAIL"
    fi
  fi
  # OPERATION BEFORE TEXT. What the guard CAN remove is text that names no file
  # the command opens: a plain grep's pattern, a heredoc's body, the text echo
  # and printf print, a git commit or gh message, and a template file operand
  # (NOTE ON TEMPLATE FILES). The analyzer prints the command without them, and
  # only when it understands the whole command; otherwise SCAN_TEXT stays the
  # full command. No other file operand is removed. The arms below that
  # read SCAN_TEXT match the reduced text; the data-directory arm, the arms for
  # process listings, a bare env and git credentials, and custom rules read the
  # full command.
  #
  # NOTE ON ENVIRONMENT PRINTS. The same program first parses the whole command
  # into its simple commands, across ; && || | & and line breaks, subshells,
  # command and process substitution, backquotes, brace groups, if/for/while/case
  # bodies, here-documents, wrappers (sudo, env, xargs, nice, nohup, time,
  # command, builtin, exec, watch, timeout, find -exec) and nested shells (bash,
  # sh, zsh or dash -c, eval, a shell reading a here-document or a pipe from
  # echo), and refuses, with ENV-PRINT and a reason, every one that prints the
  # environment:
  #   - set, unless its first word is a literal option and no option turns on
  #     tracing or allexport (x, v, a, k, -o xtrace and the like); set -e,
  #     set -euo pipefail and set +e pass, a bare set or set "$X" does not;
  #     zsh setopt and unsetopt naming xtrace, verbose or allexport;
  #   - env with no program after its options and assignments; printenv in
  #     every form; compgen;
  #   - export, readonly, declare, typeset and local unless every argument is
  #     NAME=value or NAME and no option is -p, -f, -F or -m. declare, typeset
  #     and local with a bare NAME and no option print that variable in zsh, so
  #     they need an assignment or an option;
  #   - a python, node, bun, deno, ruby, perl, php, awk or jq program that names
  #     the whole environment (os.environ with no subscript or .get, process.env
  #     with no property, ENV, %ENV, getenv(), ENVIRON, Deno.env.toObject());
  #   - docker inspect unless --format names no Env field, docker/kubectl exec
  #     and run of any of the above, tmux show-environment, launchctl getenv,
  #     print and export, systemctl show-environment, npm run env.
  # A command it cannot parse is refused too (an unclosed quote, a construct
  # outside the grammar, a program name or nested-shell string that comes from
  # an expansion), because a command the guard cannot read is the one it cannot
  # vouch for. ps, pgrep and /proc/*/environ keep their own arm below. Run with
  # -I so a module in the working directory cannot stand in for re or json.
  SCAN_TEXT="$COMMAND"
  ENV_VERDICT=""
  if [ "$HAVE_PYTHON3" -eq 1 ]; then
    # Assigned, not read from a here-document (NOTE ON TEMPORARY FILES), so the
    # analyzer that runs is always this text, never a value from the environment.
    GUARD_ANALYZER=${shellQuote(GUARD_COMMAND_ANALYZER + '\n')}
    REDUCED=$(printf '%s' "$COMMAND" | python3 -I -c "$GUARD_ANALYZER" 2>/dev/null || true)
    case "$REDUCED" in
      ENV-PRINT:*)
        printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":%s}}\\n' "\${REDUCED#ENV-PRINT:}"
        exit 0
        ;;
      OK:*) ENV_VERDICT=parsed; SCAN_TEXT="\${REDUCED#OK:}" ;;
      PASS:*) ENV_VERDICT=parsed ;;
    esac
  fi
  # Block commands that dump secret files (expanded to cover grep, awk, sed, strings, xxd).
  # A match is refused only when it survives all three exemptions above: the
  # accessor rewrite, the analyzer's reduction and the inert-write scan each
  # remove only text that names no file the command opens, so a match any one
  # of them removes was never a file read. The reason quotes the match in the
  # command as written, not in the analyzer's reduced text.
  #
  # The reader-verb pattern is the slow part of this rule: over one line of a
  # few MB, macOS grep takes seconds per pass, while a grep for the secret-file
  # name alone takes a small part of that. secret_read_lines prints the lines of
  # $1 this rule matches. Its first grep keeps the lines that name a secret
  # file, which every line the rule matches does, so the reader verb is matched
  # on those lines only, and the reason is quoted from them. A text the same as
  # one already matched is not matched again. Neither grep takes -q: each reads
  # its input to the end, so echo is never cut off by a grep that stopped early.
  # With grep -q, a long command whose secret read came on an early line was
  # admitted: grep matched and exited, echo was killed writing the rest, and
  # under pipefail the test failed.
  secret_read_lines() {
    # No line of a text without one of the secret-file names is kept by
    # the first grep, so neither grep is started (NOTE ON WORD CHECKS).
    holds "$1" ${SECRET_FILE_WORD_GLOBS} || return 0
    # Every match also holds the word of a reader verb, so a text that names a
    # secret file and no reader (cp, rm, touch, ls) starts no grep either.
    holds "$1" ${wordGlobs(...FILE_READER_WORDS)} || return 0
    echo "$1" | grep -iE '${SECRET_FILE_EXT}' \\
      | grep -iE '${READER_VERB_START}(${FILE_READERS}|type)${VERB_GAP}.*${SECRET_FILE_EXT}' || true
  }
  FILE_READ_MATCH=$(secret_read_lines "$FILE_READ_SCAN")
  COMMAND_READ_MATCH=$FILE_READ_MATCH
  SCAN_READ_MATCH=$FILE_READ_MATCH
  if [ -n "$FILE_READ_MATCH" ] \\
    && { [ "$FILE_READ_COMMAND" = "$FILE_READ_SCAN" ] \\
      || { COMMAND_READ_MATCH=$(secret_read_lines "$FILE_READ_COMMAND"); [ -n "$COMMAND_READ_MATCH" ]; }; } \\
    && { [ "$SCAN_TEXT" = "$FILE_READ_SCAN" ] \\
      || { [ "$SCAN_TEXT" = "$FILE_READ_COMMAND" ] && SCAN_READ_MATCH=$COMMAND_READ_MATCH; } \\
      || { SCAN_READ_MATCH=$(secret_read_lines "$SCAN_TEXT"); [ -n "$SCAN_READ_MATCH" ]; }; }; then
    # The reason names the secret-file word that tripped the rule: the last
    # word of the match in the reduced text, so in \`cat .env.example .env\` it
    # is .env, the file the analyzer left in place, not the template. When the
    # reduced text matched the same lines, the quote already taken is reused,
    # so a long command is not read again.
    FILE_READ_QUOTE=$(matched_text '${READER_VERB_START}' '(${FILE_READERS}|type)${VERB_GAP}.*${SECRET_FILE_EXT}' "$FILE_READ_MATCH")
    FILE_READ_TOKEN=$FILE_READ_QUOTE
    if [ "$SCAN_READ_MATCH" != "$FILE_READ_MATCH" ]; then
      FILE_READ_TOKEN=$(matched_text '${READER_VERB_START}' '(${FILE_READERS}|type)${VERB_GAP}.*${SECRET_FILE_EXT}' "$SCAN_READ_MATCH")
    fi
    FILE_READ_TOKEN=$(printf '%s\\n' "$FILE_READ_TOKEN" | grep -oE '[^[:space:]]+' | grep -iE '${SECRET_FILE_EXT}' | sed -n '$p' || true)
    FILE_READ_TOKEN=\${FILE_READ_TOKEN:-?}
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked command that reads secret files. Matched \`%s\`: a reader verb, then the secret-file name \`%s\`. This guard matches command text and cannot tell a filename from a search pattern, so a committed template (like .env.example) or a pattern that merely contains a secret-file token is blocked too. Safe path: open committed template files with the Read tool and search with the Grep tool instead of Bash. To write a note that names a secret file, use cat > FILE with a single-quoted heredoc delimiter, or printf or echo of single-quoted text into a file."}}\\n' \\
      "$FILE_READ_QUOTE" "$FILE_READ_TOKEN"
    exit 0
  fi
  # Block python/node one-liners that read secret files. Same dead-end as the arm
  # above had: a one-liner that only COMPILES a regex naming a secret-file token
  # (node -e with new RegExp, python3 -c with re.compile) opens nothing and is
  # refused all the same, because this is a denylist over command TEXT. The
  # decision has to stand — see NOTE ON TEMPLATE FILES — so the reason carries the
  # ambiguity and the route out.
  if holds "$SCAN_TEXT" ${wordGlobs('python', 'node')} \\
    && echo "$SCAN_TEXT" | grep -qiE '(python3?|node)${VERB_GAP}-(c|e).*${SECRET_FILE_EXT}' \\
    && echo "$FILE_READ_SCAN" | grep -qiE '(python3?|node)${VERB_GAP}-(c|e).*${SECRET_FILE_EXT}'; then
    # Node names the environment process.env, which ends in \`.env\`, so a
    # one-liner reading a variable was refused here as a secret-file read, and
    # \`node -e\` reading GITHUB_TOKEN was told it named a secret file. The
    # decision stands, since process.env holds every variable; the reason names
    # what matched. With each process.env set aside, a secret-file name still
    # left is a file; otherwise the one-liner reads the environment. If sed is
    # missing, nothing matches and an environment reason is given: still a deny.
    #
    # When the analyzer parsed the command (NOTE ON ENVIRONMENT PRINTS), it has
    # already refused a one-liner that names the whole environment, so a
    # process.env read here that names a property in every place, such as
    # process.env.HOME, is let through. A process.env with no property after it
    # is still refused here, which also covers one the analyzer did not reach
    # (a one-liner inside an ssh argument). Without python3 the deny stands.
    if echo "$FILE_READ_SCAN" | sed -E 's/process(\\??)\\.env/process\\1_env/g' \\
      | grep -qiE '(python3?|node)${VERB_GAP}-(c|e).*${SECRET_FILE_EXT}'; then
      printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked script command that reads secret files. Matched \`%s\`: a python or node one-liner that names a secret file. This guard matches command text and cannot tell a filename from a search pattern, so a one-liner that merely names a secret-file token inside a regex is blocked too. Safe path: open committed template files with the Read tool and search with the Grep tool instead of Bash."}}\\n' \\
        "$(matched_text '' '(python3?|node)${VERB_GAP}-(c|e).*${SECRET_FILE_EXT}' "$FILE_READ_SCAN")"
      exit 0
    elif echo "$FILE_READ_SCAN" | grep -qiE '(python3?|node)${VERB_GAP}-(c|e).*(os\\.environ|process\\.env).*(${SECRET_VAR_WORDS})'; then
      printf '${SECRET_ENV_SCRIPT_DENY}' \\
        "$(matched_text '' '(python3?|node)${VERB_GAP}-(c|e).*(os\\.environ|process\\.env).*(${SECRET_VAR_WORDS})' "$FILE_READ_SCAN")"
      exit 0
    elif [ -z "$ENV_VERDICT" ] || text_matches -E 'process\\??\\.env([^.?A-Za-z0-9_$[]|$)' "$FILE_READ_SCAN"; then
      printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked script command that reads environment variables. Matched \`%s\`: a python or node one-liner that names process.env, the Node environment, which holds every variable, credentials included. This guard cannot tell which variable this one-liner reads or whether it prints them all, so a variable that holds no secret is blocked too. Safe path: read one variable that holds no secret by property name, process.env.NAME, in a one-liner run directly by node; to check a secret, test it with the shell test -n instead of printing it."}}\\n' \\
        "$(matched_text '' '(python3?|node)${VERB_GAP}-(c|e).*process\\??\\.env' "$FILE_READ_SCAN")"
      exit 0
    fi
  fi
  # Block python/node one-liners that read env vars containing secrets
  if holds "$SCAN_TEXT" ${wordGlobs('python', 'node')} \\
    && echo "$SCAN_TEXT" | grep -qiE '(python3?|node)${VERB_GAP}-(c|e).*(os\\.environ|process\\.env).*(${SECRET_VAR_WORDS})'; then
    printf '${SECRET_ENV_SCRIPT_DENY}' \\
      "$(matched_text '' '(python3?|node)${VERB_GAP}-(c|e).*(os\\.environ|process\\.env).*(${SECRET_VAR_WORDS})' "$SCAN_TEXT")"
    exit 0
  fi
  # Block eval-based env var extraction
  if holds "$SCAN_TEXT" ${wordGlobs('eval')} '\${!' \\
    && echo "$SCAN_TEXT" | grep -qiE '(eval${VERB_GAP}echo|\\$\\{!).*${SECRET_VAR_REF}'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked eval-based secret extraction"}}'
    exit 0
  fi
  # Block commands that echo secret env vars. The variable name may carry any
  # prefix: $ANTHROPIC_API_KEY and \${GITHUB_TOKEN} count, not just $API_KEY.
  if holds "$SCAN_TEXT" ${wordGlobs('echo', 'printenv')} \\
    && echo "$SCAN_TEXT" | grep -qiE '(echo|printenv)${VERB_GAP}${SAME_COMMAND}${SECRET_VAR_REF}'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked command that exposes secret environment variables"}}'
    exit 0
  fi
  # printenv takes a bare NAME with no \`$\`, so the arm above never sees it. The
  # name may be quoted, \`printenv "GITHUB_TOKEN"\`, and without python3 a double
  # quote reaches this rule as \`\\"\`.
  if holds "$SCAN_TEXT" ${wordGlobs('printenv')} \\
    && echo "$SCAN_TEXT" | grep -qiE 'printenv${VERB_GAP}(-[A-Za-z0]+${VERB_GAP})*(\\\\*["'"'"'])?${SECRET_VAR_NAME}'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked command that exposes secret environment variables"}}'
    exit 0
  fi
  # Bare \`printenv\` prints the whole environment, which is the same disclosure as
  # naming every secret variable at once. \`env\` is NOT matched here: it is
  # overwhelmingly used as a prefix (\`env -u VAR cmd\`), so its dump form has its
  # own arm below that tells the two apart. printenv may also start after a \`\\n\`
  # escape and end at \`;\`, \`&\` or a \`\\n\` escape: without python3 a line break
  # reaches this rule as \`\\n\`, and a command after printenv does not change
  # what it prints, so \`printenv; echo done\` dumps the environment too. A pipe
  # after it is not matched: what \`printenv | wc -l\` shows is the output of
  # the next program. A quote right after the word also ends it, after any
  # backslashes: in \`printf 'x\\nprintenv' | sh\` the shell runs the line printf
  # writes, and without python3 a double quote reaches this rule as \`\\"\`. A
  # quote after a space opens an argument (\`printenv "PATH"\`), so it does not
  # count, and only the end takes a quote, so \`grep -n 'printenv' src\` passes.
  if holds "$SCAN_TEXT" ${wordGlobs('printenv')} \\
    && echo "$SCAN_TEXT" | grep -qiE '(^|[;&|]|\\\\+n)${OPTIONAL_GAP}printenv(${OPTIONAL_GAP}(-0${OPTIONAL_GAP})?($|[;&]|\\\\+n)|\\\\*["'"'"'])'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked full environment dump via printenv"}}'
    exit 0
  fi
  # Process listings that print environments or full command lines (#187).
  # Refusing printenv alone left the other routes open: \`ps -E\` (and the BSD \`e\`
  # modifier) prints a process environment outright, \`/proc/<pid>/environ\` holds
  # it, and a full command line carries it for a process that rewrites its title
  # (\`npm exec\` does), so \`pgrep -l\`/\`-a\`, \`ps ... ww\` and \`ps -o command\`
  # print it too. The patterns are matched case-sensitively, because \`ps -e\`
  # (every process, on macOS and Linux) and \`ps -E\` (the environment) differ only
  # in case; command names are bracketed instead, so \`PS\` on a case-insensitive
  # disk is still caught. \`ps\` and \`pgrep\` are matched in command position (line
  # start, after a separator, \`(\` or a backtick, after sudo/xargs/watch-style
  # prefixes, or as a path like /bin/ps), so \`docker compose ps web\` and a commit
  # message that mentions ps are not refused.
  #
  # A plain listing (\`ps aux\`, \`ps -ef\`) prints the command column too and is
  # NOT matched: it is the everyday process listing, and refusing it is how a
  # guard gets switched off. Matched are the forms that ask for the environment,
  # for unlimited width or for the command column by name. When output is not a
  # terminal, macOS ps already uses unlimited width, so there \`ps aux\` prints
  # the same lines as \`ps auxww\`; that gap is known, not closed.
  #   1. pgrep with -l/-a in a flag cluster, or --list-name/--list-full. The
  #      cluster is restricted to pgrep's own flag letters, so a pattern such as
  #      \`pgrep -f "java -jar"\` is not mistaken for one.
  #   2. ps with E or ww in a dashed cluster, or e or ww in a dashless (BSD
  #      style) first argument: \`ps -E\`, \`ps -axww\`, \`ps eww <pid>\`, \`ps auxww\`.
  #   3. ps -o/-O/--format (or BSD \`o\`) naming command, args or cmd; comm,
  #      ucomm and ucmd print the program name without its arguments.
  #   4. Any reference to a /proc environ file.
  if holds "$COMMAND" ${wordGlobs('pgrep', 'ps')} '/proc/*environ' \\
    && echo "$COMMAND" | grep -qE \\
      -e '${CMD_POSITION}[Pp][Gg][Rr][Ee][Pp](\\s[^;&|]*)?\\s(-[acfilnoqvwxAIS]*[la][acfilnoqvwxAIS]*([^A-Za-z0-9_-]|$)|--list-(name|full))' \\
      -e '${CMD_POSITION}[Pp][Ss]((\\s[^;&|]*)?\\s-[A-Za-z]*(E|ww)|\\s+[A-Za-z]*(e|ww)[A-Za-z]*([^A-Za-z0-9_-]|$))' \\
      -e '${CMD_POSITION}[Pp][Ss]((\\s[^;&|]*)?\\s(-[A-Za-z]*[oO]|--format)|\\s+[A-Za-z]*[oO])([^;&|]*[^A-Za-z0-9_])?(command|args|cmd)([^A-Za-z0-9_]|$)' \\
      -e '/proc/.*environ([^A-Za-z0-9_]|$)'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked process listing that can print environment variables or full command lines, which can hold the credentials of other processes. Safe path: pgrep -f <pattern> prints process IDs only, and ps -p <pid> -o pid,comm prints the program name without its arguments."}}'
    exit 0
  fi
  # A bare \`env\` prints the whole environment, the same disclosure as a bare
  # printenv. \`env\` followed only by its own options and NAME=value assignments
  # runs no command and so prints the environment (\`env -u X\`, \`env FOO=1\`,
  # \`env | grep KEY\`); once a command word follows (\`env -u X git push\`,
  # \`/usr/bin/env node\`) it is a prefix and is allowed.
  if holds "$COMMAND" ${wordGlobs('env')} \\
    && echo "$COMMAND" | grep -qE '${CMD_POSITION}[Ee][Nn][Vv](\\s+(-[iv0]+|-|--(ignore-environment|null|debug)|-u\\s*[A-Za-z_][A-Za-z0-9_]*|--unset[=[:space:]]\\s*[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*=[^[:space:];&|]*))*\\s*($|[;&|)}\`<>]|[0-9]+>)'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked full environment dump via env. Safe path: env as a prefix that runs a command (env -u NAME cmd) is not blocked; to check that a variable is set without printing its value, use [ -n \\"$NAME\\" ] && echo set."}}'
    exit 0
  fi
  # Block secretless-ai secret extraction with --force
  if holds "$SCAN_TEXT" ${wordGlobs('secretless-ai')} \\
    && echo "$SCAN_TEXT" | grep -qiE 'secretless-ai${VERB_GAP}secret${VERB_GAP}get.*--force'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked forced secret extraction"}}'
    exit 0
  fi
  # Block reading a git hosting token through a credential helper. The
  # git-credential helper's get action prints the stored token for git to read,
  # and git credential fill asks every configured helper and prints what they
  # answer. Git runs the helper itself when it needs the token, so no agent
  # call of either is needed. Matched under any command prefix (npx, a host
  # CLI's), and get only as a whole word, so --host get.example.com is not.
  if holds "$COMMAND" ${wordGlobs('credential')} \\
    && echo "$COMMAND" | grep -qiE '(^|[^a-zA-Z0-9_-])git-credential\\s+(.*\\s)?get([^a-zA-Z0-9_.-]|$)|(^|[^a-zA-Z0-9_-])git(-|\\s+(.*\\s)?)credential\\s+fill([^a-zA-Z0-9_-]|$)'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked reading a git credential. git-credential get and git credential fill print the stored token; git asks the helper itself when it needs one. Safe path: run the git command that needs the token (git fetch, git clone) directly."}}'
    exit 0
  fi
  # Block secretless-ai run with env/printenv to dump injected secrets. The
  # trailing boundary keeps env/printenv a whole word so "-- envsubst" (a legit
  # templating program) is not caught.
  if holds "$SCAN_TEXT" ${wordGlobs('secretless-ai')} \\
    && echo "$SCAN_TEXT" | grep -qiE 'secretless-ai${VERB_GAP}run.*--${OPTIONAL_GAP}(env|printenv)([^a-zA-Z0-9_]|$)'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked secret dump via secretless-ai run"}}'
    exit 0
  fi
  # Block secretless-ai vault exec with env/printenv (same shape as run -- env,
  # for the identity vault's injected namespace credential).
  if holds "$SCAN_TEXT" ${wordGlobs('secretless-ai')} \\
    && echo "$SCAN_TEXT" | grep -qiE 'secretless-ai${VERB_GAP}vault${VERB_GAP}exec.*--${OPTIONAL_GAP}(env|printenv)([^a-zA-Z0-9_]|$)'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked secret dump via secretless-ai vault exec"}}'
    exit 0
  fi
  # Block the full-store plaintext dump: secretless-ai env prints every stored
  # secret as export statements. The shell-profile eval hook never runs through
  # the agent, so no agent invocation of it is legitimate.
  # \`env\` as a whole subcommand: followed by any non-identifier char (space,
  # \`)\` in \`$(secretless-ai env)\`, \`;\`, \`|\`, a quote) or end of string — but
  # NOT a word char, so \`environment\` does not match.
  if holds "$SCAN_TEXT" ${wordGlobs('secretless-ai')} \\
    && echo "$SCAN_TEXT" | grep -qiE 'secretless-ai${VERB_GAP}env([^a-zA-Z0-9_]|$)'; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked full secret-store dump via secretless-ai env"}}'
    exit 0
  fi
  # Block every reader of the secretless data directory except secretless-ai
  # itself. This arm used to list reading verbs (cat, head, awk, ...) and so
  # allowed every reader it did not name: python3, node, ruby and perl
  # one-liners and a plain shell redirect (\`< ~/.secretless-ai/config.json\`)
  # all read the store through it, and no list of verbs can name every program
  # that opens a file. The rule is now an allowlist: a command naming the
  # directory is refused unless the WHOLE command is one plain secretless-ai
  # invocation.
  #
  # "Plain" is what keeps the allowlist from being a prefix test. The command
  # must be one line holding the program name and words made only of letters,
  # digits and \`_ . / ~ : = @ + , -\`. That leaves out every shell operator that
  # can start a second program (\`; & | < > ( )\`, a backquote, \`$\`, a line
  # break) and every quote and backslash, so the words the shell runs are the
  # words matched here and \`"run"\` or \`r\\un\` cannot hide a subcommand. \`run\` and
  # \`vault exec\` start a program of the caller's choice, so a command carrying
  # either word is refused too. A copy reached by another name
  # (\`./secretless-ai\`, \`node dist/cli.js\`) is not on the list.
  #
  # The search-pattern over-block is kept: a source search FOR the directory
  # name (grep -rn for the literal string) reads no store and is refused anyway,
  # so the reason names it and points at the tools whose path guard can tell the
  # difference.
  # This arm reads the full command, not SCAN_TEXT, so the analyzer's reduction
  # (OPERATION BEFORE TEXT) does not lift that over-block or let a heredoc body
  # name the directory.
  if holds "$COMMAND" ${wordGlobs('secretless-ai')} \\
    && echo "$COMMAND" | grep -qiE '${STORE_FOLDER_ERE}'; then
    SECRETLESS_ONLY=0
    case "$COMMAND" in
      *$'\\n'*) ;;
      *)
        if printf '%s' "$COMMAND" | grep -qE '^[[:blank:]]*(npx[[:blank:]]+(-y[[:blank:]]+|--yes[[:blank:]]+)?)?secretless-ai(@[A-Za-z0-9._-]+)?([[:blank:]]+[A-Za-z0-9_./~:=@+,-]+)*[[:blank:]]*$'; then
          # The words are plain here, so a case match finds them. It is not a
          # negated grep on purpose: under pipefail, a writer killed by SIGPIPE
          # after grep -q exits early would turn that negation into an allow.
          case " $COMMAND " in
            *[[:blank:]][Rr][Uu][Nn][[:blank:]]*|*[[:blank:]][Ee][Xx][Ee][Cc][[:blank:]]*) ;;
            *) SECRETLESS_ONLY=1 ;;
          esac
        fi
        ;;
    esac
    if [ "$SECRETLESS_ONLY" -eq 0 ]; then
      echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked access to secretless data directory. Only one plain secretless-ai command may name it; any other program, a shell redirect, or a command that chains, substitutes or starts another program is refused. This guard matches command text and cannot tell a filename from a search pattern, so a command that merely searches source for the directory name is blocked too. Safe path: open files with the Read tool and search with the Grep tool instead of Bash."}}'
      exit 0
    fi
  fi
  # Without python3, or when the analyzer printed no verdict, nothing parsed the
  # command (NOTE ON ENVIRONMENT PRINTS), so a command that runs one of the
  # programs that can print the environment is refused on its name alone: set,
  # env, printenv, export, declare, typeset, local, readonly, compgen, ps, pgrep,
  # tmux and docker inspect, in command position (line start, after a separator,
  # \`(\`, a backquote or \`!\`, after a \`\\n\` or \`\\t\` escape, after eval or a
  # shell's -c, behind a wrapper or a directory). The arms above keep their own
  # reasons; this one names the missing parse and its fix. The command reaches
  # grep through text_matches, so a writer that dies of SIGPIPE does not hide a
  # match, and no temporary file is needed (NOTE ON TEMPORARY FILES).
  if [ -z "$ENV_VERDICT" ] && text_matches -iE '${ENV_CLASS_POSITION}${ENV_CLASS_WORDS}' "$COMMAND"; then
    echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked a command that may print the environment. python3 is missing or did not run, so the guard cannot parse this command, and without a parse a command that runs set, env, printenv, export, declare, typeset, local, readonly, compgen, ps, pgrep, tmux or docker inspect is refused. Fix: install python3 (macOS: xcode-select --install; Debian or Ubuntu: sudo apt-get install python3), then run the command again."}}'
    exit 0
  fi
${customRules ? customRulesToHookBlocks(customRules) : ''}  exit 0
fi

# Skip if no file path found
if [ -z "$FILE_PATH_CANDIDATES" ]; then
  exit 0
fi

# Classify one path against the file rules: CLASS becomes template, blocked or
# clear, and REASON names the matching rule when blocked.
classify_path() {
  # Normalize path for matching (case-insensitive: server.KEY and prod.ENV must match too)
  #
  # A plain path needs no program for this: one that is not empty, holds no
  # line break and no capital letter, does not start with a dash and does not
  # end in a slash. For such a path tr changes nothing, basename prints the
  # text after the last slash, and the one line grep reads is the whole name,
  # so the extension rule is a case match on it. Every other path, a resolved
  # link target whose name holds a line break among them, goes through
  # basename, tr and grep as before.
  local LOWER_BASENAME LOWER_PATH PLAIN_PATH=0
  case "$1" in
    ''|-*|*/|*"$NL"*|*[ABCDEFGHIJKLMNOPQRSTUVWXYZ]*) ;;
    *) PLAIN_PATH=1 ;;
  esac
  if [ "$PLAIN_PATH" -eq 1 ]; then
    LOWER_BASENAME=\${1##*/}
    LOWER_PATH=$1
  else
    LOWER_BASENAME=$(basename "$1" | tr '[:upper:]' '[:lower:]')
    LOWER_PATH=$(echo "$1" | tr '[:upper:]' '[:lower:]')
  fi
  CLASS=clear

  # Allow committed template/example files (.env.example, config.sample, etc.) — these
  # hold placeholders, not real secrets, and are meant to be read/edited/committed.
  # Checked BEFORE any block logic so it wins over the .env extension/dotfile rules below.
  case "$LOWER_BASENAME" in
    *.example|*.sample|*.template|*.dist) CLASS=template; return 0 ;;
  esac

  # Block by secret file extension as a suffix: server.key, prod.env, id_rsa.pem, terraform.tfstate
  if [ "$PLAIN_PATH" -eq 1 ]; then
    case "$LOWER_BASENAME" in
      ${secretExtensions.map((e) => '*.' + e).join('|')}) CLASS=blocked; REASON="secret file extension" ;;
    esac
  elif echo "$LOWER_BASENAME" | grep -qE '\\.(${extAlternation})$'; then CLASS=blocked; REASON="secret file extension"; fi
  # Block .env dotfile families (.env, .env.local, .envrc, .env.production)
  case "$LOWER_BASENAME" in
    .env|.env.*|.envrc) CLASS=blocked; REASON=".env" ;;
    ${dotfileCases}) CLASS=blocked; REASON="$LOWER_BASENAME" ;;
  esac
  # Block by path fragment anywhere in the path (credentials, .ssh/, secrets/, ...)
  case "$LOWER_PATH" in
    ${fragmentCases}) CLASS=blocked; REASON="secret path" ;;
  esac
  return 0
}

deny_file() {
  echo "{\\"hookSpecificOutput\\":{\\"hookEventName\\":\\"PreToolUse\\",\\"permissionDecision\\":\\"deny\\",\\"permissionDecisionReason\\":\\"$1\\"}}"
  exit 0
}

# True when a component of $1, a parent directory or the last one, is a
# symlink. Walks the path as it was given, so a relative path is checked under
# the working directory without the working directory's own components.
path_has_link() {
  local rest="$1" acc="" comp
  case "$rest" in /*) acc=/; rest="\${rest#/}" ;; esac
  while [ -n "$rest" ]; do
    case "$rest" in
      */*) comp="\${rest%%/*}"; rest="\${rest#*/}" ;;
      *) comp="$rest"; rest="" ;;
    esac
    [ -n "$comp" ] || continue
    case "$acc" in
      ''|*/) acc="$acc$comp" ;;
      *) acc="$acc/$comp" ;;
    esac
    [ -L "$acc" ] && return 0
  done
  return 1
}

# Print the physical path a tool opens for $1: every symlink followed, in the
# parent directories and in the last component. Written with cd -P and
# single-step readlink because realpath and readlink -f are missing from older
# macOS. Fails on a symlink loop or a directory that cannot be entered. A last
# component that does not exist yet (a Write of a new file) is kept as named,
# under its resolved parent.
resolve_path() {
  local p="$1" dir base target hops=0
  while [ "$hops" -lt 40 ]; do
    hops=$((hops + 1))
    case "$p" in
      */*) dir="\${p%/*}"; base="\${p##*/}" ;;
      *) dir=.; base="$p" ;;
    esac
    [ -n "$dir" ] || dir=/
    case "$base" in
      ''|.|..) (cd -P -- "$p" 2>/dev/null && pwd -P) || return 1; return 0 ;;
    esac
    dir=$(cd -P -- "$dir" 2>/dev/null && pwd -P) || return 1
    [ "$dir" = / ] && dir=""
    if [ -L "$dir/$base" ]; then
      target=$(readlink -- "$dir/$base") || return 1
      case "$target" in
        /*) p="$target" ;;
        *) p="$dir/$target" ;;
      esac
    else
      printf '%s\\n' "$dir/$base"
      return 0
    fi
  done
  return 1
}

# Check EVERY candidate path. A payload carrying both a benign top-level path
# and a secret one nested deeper must block on the secret one, so the loop only
# skips a template candidate rather than exiting on it. The list is split at its
# line breaks with globbing off, so each candidate is one line as given and a *
# in it stays a character, and no here-document feeds the loop (NOTE ON
# TEMPORARY FILES). The + form of the expansion keeps set -u on bash 3.2 from
# reading an empty list as unset.
split_candidates() {
  local IFS='
'
  set -f
  CANDIDATE_LIST=($1)
  set +f
}
CANDIDATE_LIST=()
split_candidates "$FILE_PATH_CANDIDATES"
for CANDIDATE in \${CANDIDATE_LIST[@]+"\${CANDIDATE_LIST[@]}"}; do
  [ -z "$CANDIDATE" ] && continue

  # The name the tool was given: a secret name is refused whatever it points at.
  classify_path "$CANDIDATE"
  if [ "$CLASS" = blocked ]; then
    deny_file "Secretless: blocked access to secret file matching pattern '$REASON'"
  fi

  # The file the tool would open. The rules above read the NAME, and a symlink
  # carries any name: config.env.example -> .env passed as a template while the
  # Read returned the real .env, and a repository can ship such a link. So the
  # resolved path is classified again, template exemption first, exactly as the
  # name was. A link that exists but cannot be resolved (dangling, a loop, an
  # unreadable directory) is refused, because what it reaches is unknown.
  RESOLVED=""
  if [ -L "$CANDIDATE" ] || [ -e "$CANDIDATE" ]; then
    if ! RESOLVED=$(resolve_path "$CANDIDATE") || [ ! -e "$CANDIDATE" ]; then
      deny_file "Secretless: blocked a symbolic link whose target cannot be resolved"
    fi
  else
    # Not there yet (a Write of a new file), but a parent directory can still
    # be a link into a secret store. Nothing to read if the parent is missing.
    RESOLVED=$(resolve_path "$CANDIDATE") || RESOLVED=""
  fi
  # Only a path that passes through a link is judged by what it reaches. The
  # resolved path is absolute, and the path-fragment rules (secrets/, .ssh/,
  # credentials/) match anywhere in it, so a path with no link in any component
  # is judged by its name alone: a relative path is not judged by the working
  # directory it is joined to, and a project kept under a directory named
  # secrets/ still reads its own src/app.js by relative path. A link in that
  # project is judged by its absolute target, which names secrets/, so it is
  # refused even when it reaches a plain file there.
  if [ -n "$RESOLVED" ] && path_has_link "$CANDIDATE"; then
    classify_path "$RESOLVED"
    if [ "$CLASS" = blocked ]; then
      deny_file "Secretless: blocked access to secret file matching pattern '$REASON' at the path this one resolves to"
    fi
  fi
done

exit 0
`;
}

/**
 * The PostToolUse output check (#129). Every arm of the guard above matches a
 * command's text or a local path before the command runs, so a command that
 * fetches credentials (a provider API, `aws secretsmanager get-secret-value`,
 * `kubectl get secret -o yaml`) passes it with a clean command string and its
 * output lands in context unread. This hook reads that output after the command
 * has run and warns when it matches the credential catalog.
 *
 * It is detection after exposure, not prevention: the value is already in the
 * conversation when the hook sees it, and a format outside the catalog passes
 * unflagged. The messages say so, and they name the pattern, never the value.
 *
 * Node, not bash: the catalog is JavaScript regex (lookahead, `\d`, the `i`
 * flag), and embedding it verbatim keeps one source of truth instead of a
 * hand-translated ERE copy that drifts. `init` itself runs on Node, so it is
 * present. The `.cjs` extension keeps it CommonJS under a `"type": "module"`
 * package.json.
 */
function generateClaudeOutputCheckScript(): string {
  const patterns = CREDENTIAL_PATTERNS.map(p => [p.name, p.regex.source, p.regex.flags.replace('g', '')]);
  // Each example key is written in two halves joined at load time. Written
  // whole, the hook's own allowlist matched the catalog, so a scan after
  // `init` reported this file as holding placeholders, and as a credential
  // under --show-placeholders (#443).
  const examples = [...KNOWN_EXAMPLE_KEYS].map(k => [k.slice(0, k.length >> 1), k.slice(k.length >> 1)]);

  return `#!/usr/bin/env node
// Secretless output check — PostToolUse hook for Claude Code
// Warns when a command's output matches a credential pattern. The command has
// already run, so this cannot keep the value out of the conversation.
// Managed by secretless-ai. Do not edit manually.
// Written by secretless-ai ${VERSION}
'use strict';

const PATTERNS = ${JSON.stringify(patterns)};
// Each key is written in two halves so this file does not match the patterns above.
const KNOWN_EXAMPLE_KEYS = new Set(${JSON.stringify(examples)}.map(parts => parts.join('')));
const PLACEHOLDER_INDICATORS = ${JSON.stringify(PLACEHOLDER_INDICATORS)};

// Scan long output in overlapping windows. Some catalog patterns have an
// unbounded run before a separator, which is quadratic over one long run of
// matching characters (a base64 blob, a minified response body). Windowing
// keeps the cost linear in output size. Windows overlap by more than the
// shortest text any catalog pattern needs to match, so a credential that starts
// too close to one window's end to match there still matches in the next.
const WINDOW = 16384;
const OVERLAP = 2048;

function collect(value, out, depth) {
  if (typeof value === 'string') { if (value) out.push(value); return; }
  if (!value || typeof value !== 'object' || depth > 8) return;
  for (const v of Array.isArray(value) ? value : Object.values(value)) collect(v, out, depth + 1);
}

// The value half of the scanner's allowlist (isKnownExample in scan.ts); its
// line-context rules need a source line, which command output does not have.
function isPlaceholder(value) {
  if (KNOWN_EXAMPLE_KEYS.has(value)) return true;
  const lower = value.toLowerCase();
  if (PLACEHOLDER_INDICATORS.some(p => lower.includes(p))) return true;
  return value.length >= 20 && new Set(value).size <= 6;
}

function matches(re, text) {
  for (let start = 0; start < text.length; start += WINDOW - OVERLAP) {
    const chunk = text.slice(start, start + WINDOW);
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(chunk)) !== null) {
      if (!isPlaceholder(m[1] ?? m[0])) return true;
      if (m[0].length === 0) re.lastIndex++;
    }
    if (start + WINDOW >= text.length) break;
  }
  return false;
}

let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', chunk => { input += chunk; });
process.stdin.on('end', () => {
  let payload;
  try { payload = JSON.parse(input); } catch { return; }
  const texts = [];
  collect(payload && payload.tool_response, texts, 0);
  if (texts.length === 0) return;

  const names = [];
  for (const [name, source, flags] of PATTERNS) {
    const re = new RegExp(source, flags + 'g');
    if (!names.includes(name) && texts.some(t => matches(re, t))) names.push(name);
  }
  if (names.length === 0) return;

  const matched = (names.length === 1 ? 'a credential pattern' : names.length + ' credential patterns') +
    ' (' + names.join(', ') + ')';
  process.stdout.write(JSON.stringify({
    systemMessage: 'Secretless: the output of this command matched ' + matched + '. ' +
      'The matched text is now in the conversation and the session transcript. This check runs after the ' +
      'command, so it warns but cannot keep the value out. If it is a live credential, rotate it; ' +
      'npx secretless-ai clean redacts saved transcripts.',
    hookSpecificOutput: {
      hookEventName: 'PostToolUse',
      additionalContext: 'Secretless: the output of the command that just ran matched ' + matched + '. ' +
        'Treat the matched text as an exposed credential. Do not repeat it, copy it into files or commands, or use it. ' +
        'Tell the user which command printed it so they can rotate it. To read configuration ' +
        'without credentials, select named non-secret fields (--query, jq) instead of printing whole objects.',
    },
  }) + '\\n');
});
`;
}

/**
 * The number `init` prints is the number the `secretless-ai scan` it points to
 * prints, so it is counted by that scan: the same walk over config, source and
 * key files, the same `.secretlessignore`, the same placeholder check and the
 * same default file cap. A scanner of its own read only the config-file list
 * and matched without the placeholder check, so on a tree of FAKE-marked values
 * it warned of 21 credentials over a scan that found none, and missed a key in
 * a source file that the scan reported.
 *
 * Project files only, as `status` counts them: the home-directory config files
 * a bare `scan` also reads are not part of this project.
 */
function countProjectCredentials(projectDir: string): { found: number; incomplete: boolean } {
  const stats = newScanStats();
  try {
    const findings = scan(projectDir, { scanGlobal: false }, stats);
    return { found: findings.length, incomplete: coverageIncomplete(stats) };
  } catch {
    // A walk that threw read nothing we can stand behind, so zero is not clean.
    return { found: 0, incomplete: true };
  }
}

/**
 * Result of reading a settings file we intend to merge into and write back.
 *
 * The distinction is load-bearing. The old `readJsonFile` collapsed "absent"
 * and "present but unreadable" into `null`, the caller turned that into `{}`,
 * and the write-back then replaced the user's file with a Secretless-only
 * document — every user key gone, no backup, while `init` printed
 * "added 96 deny patterns" (#122).
 *
 * `unusable` therefore means: there is a file here, it holds bytes we did not
 * author, and we cannot merge into it. The only safe action is to leave it
 * alone and say so.
 */
/**
 * Why a settings file could not be merged into. The three kinds need three
 * different remediations, and collapsing them produced a dead end: a file whose
 * top level is `null`, an array or a string parses as perfectly valid JSON, so
 * the `JSON.parse` verify command printed for all of them exits 0 and tells the
 * user the file is fine, under advice to remove comments it does not contain.
 *
 * Carried as a discriminator rather than recovered from `reason` at the point of
 * display: the caller would be re-deriving the kind by matching on prose it does
 * not own, and a rule per spelling never converges.
 */
export type SettingsUnusableKind = 'unreadable' | 'parse-error' | 'not-an-object';

type SettingsRead =
  | { status: 'absent' }
  | { status: 'ok'; data: any }
  | { status: 'unusable'; kind: SettingsUnusableKind; reason: string };

function describeJsonTopLevel(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'an array';
  return `a ${typeof value}`;
}

/**
 * Read a settings file for an additive merge.
 *
 * A file that is empty or entirely whitespace is reported as `absent`: it
 * provably carries no user content, so writing a fresh document over it loses
 * nothing. Anything else that does not parse as a JSON **object** is
 * `unusable` — including a valid-JSON `null`, array, string or number, each of
 * which reached the destructive path before this change:
 *
 *   - `null`   -> `null || {}` -> full overwrite.
 *   - array    -> properties assigned to an array are dropped by
 *                 `JSON.stringify`, so `init` wrote the array back untouched
 *                 while reporting 96 deny patterns added. Nothing was
 *                 destroyed and nothing was configured — a fail-open with a
 *                 success message.
 *   - string   -> `Cannot create property 'hooks' on string` escaped to the
 *                 user as a raw TypeError with no file named and no fix.
 */
function readSettingsFile(filePath: string): SettingsRead {
  if (!fs.existsSync(filePath)) return { status: 'absent' };

  let raw: string;
  try {
    raw = fs.readFileSync(filePath, 'utf-8');
  } catch (err) {
    return { status: 'unusable', kind: 'unreadable', reason: `could not be read (${(err as Error).message})` };
  }

  if (raw.trim() === '') return { status: 'absent' };

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    return { status: 'unusable', kind: 'parse-error', reason: (err as Error).message };
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      status: 'unusable',
      kind: 'not-an-object',
      reason: `its top level is ${describeJsonTopLevel(parsed)}, but Claude Code settings must be a JSON object`,
    };
  }

  return { status: 'ok', data: parsed };
}

function writeJsonFile(filePath: string, data: any): void {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n');
}
