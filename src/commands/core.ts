import * as os from 'os';
import * as path from 'path';
import { init } from '../init';
import { RULES_FILENAME } from '../custom-rules';
import { scan, emptySkips, unreadReason, matchedValueOf, lineValuesOf, scoredPathOf, envFileOperand, SOURCE_SKIP_REASONS, UNREAD_REASONS, MAX_FILES_LIMIT, WORKTREE_DIRS, type ScanFinding } from '../scan';
import { IGNORE_FILENAME } from '../secretlessignore';
import { startsWithIgnoreHeader } from './ignore';
import { scanToSarif } from '../sarif';
import { checkFindings, summarizeValidity, stateLabel, type ProbeDeps, type ValidityResult, type ValidityState } from '../validity';
import { status, protection, USER_SETTINGS_PATH, type HookScript } from '../status';
import { verify, type VerifyResult } from '../verify';
import type { TranscriptNotRead } from '../transcript';
import { toolDisplayName, toolEnforcement, AIDER_IGNORE_FILE, type AITool, type Enforcement } from '../detect';
import { doctor, quickDiagnosis, fixProfiles, noKeysFinding, remoteKeychainFinding, remoteKeychainRefusal, type RemoteKeychainOptions, type StoreCount } from '../doctor';
import { DOCTOR_REMOTE_KEYCHAIN_TITLE, keychainRefusalAdvice } from '../backends/keychain-refusal';
import { SecretStore } from '../secret-store';
import { describeUnsupportedBackend, notReadLine, UnsupportedBackendError, readConfiguredBackend, resolveBackendType, unsupportedBackend, type SelectableBackendType, type UnsupportedBackend } from '../backends/config';
import { effectiveBackendName } from '../backends/factory';
import { GCP_PROJECT_KEY, resolveGcpProject } from '../backends/gcp-project';
import type { GcpProjectResolution } from '../backends/gcp-project';
import { resolveSettings, resolvedSettingsLines } from '../resolved-settings';
import { readManifestDetailed } from '../manifest';
import { getDaemonStatus } from '../broker/daemon';
import { getSessionStatus } from '../session/session-state';
import { isDaemonInstalled } from '../session/install';
import { VERSION, CLI, IS_EMBEDDED, CLI_BARE, formatUptime, formatRemainingTime } from './utils';
import { findGitCredentialExposure, describeExposure } from '../git-credential-files';
import { explainFinding, isEngineAvailable, engineUnavailableReason, type EngineUnavailableReason } from '../nanomind';
import { CREDENTIAL_PATTERNS } from '../patterns';
import { MCP_ENV_SECRET_ID } from '../mcp/env-secrets';
import { CONFIDENCE_WEIGHTS, type PathKind } from '../confidence';
import { escapeForDisplay, escapePathForDisplay, excerptLinesForDisplay, hasDisplayHazard, quotePathForDisplay, shellQuote as quoteForShell, withSlashSeparators } from '../display-safe';
import { c, divider } from './colors';

/**
 * The last line `init` prints after a set-up that succeeded: the one command
 * to run next. `status` reads what this run wrote and exits 0 on it. The
 * command is written with `CLI`, the form that runs where the package is not
 * installed globally: the README's first command is `npx secretless-ai init`,
 * and after it a shell finds no `secretless-ai` of its own.
 */
export function initClosingLine(): string {
  return `  Next: ${CLI} status`;
}

export function runInit(projectDir: string): number {
  // Suppress the standalone brand+version banner when embedded under a host CLI
  // (SECRETLESS_CLI_PREFIX set) — it shows secretless's own version, which is
  // misleading under the host's umbrella. Keep the tagline.
  if (!IS_EMBEDDED) {
    console.log('\n  Secretless v' + VERSION);
  }
  console.log('  Keeping secrets out of AI\n');

  // `init` sets up a directory that exists; it never creates one. A mistyped
  // path reached the top-level catch as a raw `ENOENT: ... mkdir
  // '/does/not/exist/.claude/hooks'`, which named neither the cause nor a next
  // step. Checked before anything is written.
  const notDir = notADirectoryReason(projectDir);
  if (notDir) {
    // The path is the caller's argument and can hold any character a name can.
    // Printed as given, a line feed in it started a line that read like one of
    // these, so a message names it escaped and a command names it only when it
    // prints as itself.
    const named = escapePathForDisplay(projectDir);
    const quoted = pathOperand(projectDir);
    if (notDir.kind === 'underFile') {
      // `mkdir -p` cannot make a directory under a file, so the Fix the
      // "not found" branch prints would fail on this path.
      const file = escapePathForDisplay(notDir.file);
      console.error(`  Not a directory: ${file}`);
      console.error(`  Nothing was written. ${named} is inside ${file}, which is a file, so no directory can be made there.`);
      console.error(`  Verify: ls -ld ${pathOperand(notDir.file)}`);
      console.error(`  Fix:    ${CLI} init ${pathOperand(path.dirname(notDir.file))}\n`);
    } else if (notDir.kind === 'danglingLink') {
      // `mkdir -p` fails on a link whose target is missing, at the link or
      // under it, so this branch does not print that Fix either.
      console.error(`  Directory not found: ${named}`);
      console.error(`  Nothing was written. ${escapePathForDisplay(notDir.link)} is a symbolic link to a path that does not exist.`);
      console.error(`  Verify: ls -ld ${pathOperand(notDir.link)}`);
      // The remark is a line of its own: pasted into a zsh that does not take
      // `#` as a comment, a remark after the command becomes arguments to it.
      console.error(`  Fix:    ${CLI} init`);
      console.error(`          ${c.dim('run from inside your project')}\n`);
    } else if (notDir.kind === 'missing') {
      console.error(`  Directory not found: ${named}`);
      console.error('  Nothing was written. init sets up a project directory that already exists.');
      console.error(`  Verify: ls -ld ${quoted}`);
      // Each remark is a line of its own next to its command, as in the
      // branch above.
      console.error(`  Fix:    ${CLI} init`);
      console.error(`          ${c.dim('run from inside your project')}`);
      console.error(`          ${c.dim('or create this directory first:')}`);
      console.error(`          mkdir -p ${quoted} && ${CLI} init ${quoted}\n`);
    } else {
      console.error(`  Not a directory: ${named}`);
      console.error('  Nothing was written. init sets up a project directory, and this path is a file.');
      console.error(`  Verify: ls -ld ${quoted}`);
      console.error(`  Fix:    ${CLI} init ${pathOperand(path.dirname(withoutTrailingDot(projectDir)))}\n`);
    }
    return 1;
  }

  // The check above reads `..` after a symbolic link as the kernel does. init
  // builds every path it writes with `path.join`, which drops `..` together
  // with the name before it, so `link/../proj` passed as the directory beside
  // the link's target and was then set up as `proj` beside the link, made
  // there when none existed. init is given the directory that was checked.
  const setupDir = checkedDirectory(projectDir);
  const result = init(setupDir);

  // Configured line: collapse Detected + Configured into one row that tells
  // the user what's now active and how it compares to what we found.
  const configuredCount = result.toolsConfigured.length;
  const detectedCount = result.toolsDetected.length;
  if (configuredCount > 0) {
    const names = result.toolsConfigured.map(toolDisplayName).join(', ');
    if (detectedCount === 0) {
      console.log(`  Configured: ${names} (no AI tools detected — defaulted to Claude Code)`);
    } else {
      console.log(`  Configured: ${names} (${configuredCount} of ${detectedCount} detected)`);
    }
  } else {
    console.log('  Configured: none');
  }

  // State the mode where the belief forms. `Configured: Cursor` reads as
  // protection in place, and for every tool but Claude Code what was written
  // is a file the tool is asked to follow.
  for (const line of modeLines(result.toolsConfigured)) {
    console.log(`    ${line}`);
  }

  // Files: keep the breakdown but with a specific deny-rule count when
  // settings.json was modified. The count is the load-bearing fact (not just
  // "modified") — users want to know what changed, not that it changed.
  const settingsModified = result.filesModified.includes('.claude/settings.json');
  const otherModified = result.filesModified.filter(f => f !== '.claude/settings.json');

  if (result.filesCreated.length > 0) {
    console.log();
    console.log('  Created:');
    for (const f of result.filesCreated) {
      // A settings file this run created carries the same count, in the words
      // `status` prints for it: nothing was there to add the patterns to.
      const suffix = (f === '.claude/settings.json' && result.denyRulesAdded > 0)
        ? ` (${result.denyRulesAdded} deny pattern${result.denyRulesAdded === 1 ? '' : 's'})`
        : '';
      console.log(`    + ${f}${suffix}`);
    }
  }

  if (settingsModified || otherModified.length > 0) {
    console.log();
    console.log('  Modified:');
    if (settingsModified) {
      const changes: string[] = [];
      if (result.denyRulesAdded > 0) {
        changes.push(`added ${result.denyRulesAdded} deny pattern${result.denyRulesAdded === 1 ? '' : 's'}`);
      }
      if (result.denyRulesRemoved > 0) {
        changes.push(`removed ${result.denyRulesRemoved} deprecated pattern${result.denyRulesRemoved === 1 ? '' : 's'}`);
      }
      // An install made before the prompt check existed gains it on re-run
      // (#237). Named when it is the only change: with deny patterns added the
      // row already says why the file changed, and keeps its wording.
      if (result.promptCheckAdded && changes.length === 0) {
        changes.push('added the prompt check hook');
      }
      if (changes.length > 0) {
        console.log(`    ~ .claude/settings.json (${changes.join(', ')})`);
      } else {
        console.log(`    ~ .claude/settings.json`);
      }
    }
    for (const f of otherModified) {
      // A generated hook that differed is not called refreshed: an edit and an
      // older version look the same from here. The replaced bytes are named
      // by digest and kept, so the edit is not erased with the file.
      const replaced = result.hooksReplaced.find(h => h.file === f);
      if (!replaced) {
        console.log(`    ~ ${f}`);
        continue;
      }
      const digest = `(sha256 ${replaced.sha256.slice(0, 12)})`;
      console.log(`    ~ ${f} (replaced: it differed from the ${replaced.kind === 'guard' ? 'guard' : 'output check'} secretless-ai ${VERSION} writes)`);
      console.log(replaced.copy
        ? `      previous copy: ${escapePathForDisplay(homeForm(replaced.copy))} ${digest}`
        : `      previous copy not kept: ${escapeForDisplay(replaced.copyError ?? 'unknown error')} ${digest}`);
      console.log(`      if you did not change this file: git log -p -- ${f}`);
    }
  }

  // A refused path leaves its tool unconfigured. Without this block the tool
  // just dropped off the Configured line and the run read as a clean no-op.
  if (result.pathsRefused.length > 0) {
    printRefusedPaths(setupDir, result.pathsRefused);
  }

  // No-op case: nothing created, nothing modified — already up to date.
  // Not reachable when settings.json or an instruction path was refused: that
  // is work not done, not a no-op.
  if (!result.settingsUnusable && result.pathsRefused.length === 0
      && result.filesCreated.length === 0 && !settingsModified && otherModified.length === 0) {
    console.log();
    console.log('  Already up to date. No files changed.');
  }

  // The Stop hook names the copy that wrote it, except a copy in the npx
  // cache: the line says which form went in its place, and why.
  if (result.hookPrefixFromNpxCache) {
    console.log();
    console.log(`  Hook command: ${result.hookPrefixFromNpxCache} (this copy runs from the npm cache, which npm may remove)`);
  }

  // Surface inline observations: secrets found + shell profile fix. Each
  // observation ends in a runnable verb (no dead ends).
  //
  // The count is the one `scan` prints for this project. Zero with placeholders
  // hidden prints nothing: `scan` discloses the hidden count itself. A walk
  // that did not read the whole tree makes the count a lower bound, so that is
  // said rather than left to read as clean.
  if (result.secretsFound > 0) {
    console.log();
    console.log(`  Warning: ${result.secretsFound} hardcoded credential${result.secretsFound === 1 ? '' : 's'} in this project  → secretless-ai scan`);
  }
  if (result.secretsScanIncomplete) {
    if (result.secretsFound === 0) console.log();
    console.log('  Credential scan incomplete: part of this project was not read  → secretless-ai scan');
  }

  const fix = fixProfiles();
  if (fix) {
    console.log();
    console.log(`  Shell profile fix: copied ${fix.fixed.length} export${fix.fixed.length === 1 ? '' : 's'} from ~/${fix.sourceProfile} to ~/${fix.targetProfile}`);
    for (const v of fix.fixed) {
      console.log(`    + ${v}`);
    }
    if (fix.created) {
      console.log(`    Created ~/${fix.targetProfile}`);
    }
    console.log('    Restart your terminal for changes to take effect.');
  }

  // Suggest warm for backends that trigger OS auth prompts.
  const configured = readConfiguredBackend();
  const configuredBackend = configured.kind === 'supported' ? configured.type : undefined;
  if (configuredBackend === '1password' || configuredBackend === 'keychain') {
    const backendName = configuredBackend === '1password' ? '1Password' : 'keychain';
    console.log();
    console.log(`  Tip: Run \`secretless-ai warm\` before starting an AI session to avoid`);
    console.log(`  repeated ${backendName} auth prompts.`);
  }

  // A settings file we could not merge into means no deny rules and no hook
  // wiring: the guard script on disk never runs. Say that plainly, name the
  // parse error, and end on a runnable verb. Exiting 0 here would repeat the
  // defect this path exists to fix — reporting success for work not done.
  if (result.settingsUnusable) {
    const { path: rel, kind, reason } = result.settingsUnusable;
    console.log();
    console.log(`  ${c.yellow('Could not update')} ${rel}`);
    console.log();
    console.log(`    Secretless did not modify the file, so nothing was lost:`);
    console.log(`      ${reason}`);
    console.log();

    // The three failure kinds need three remediations. A file whose top level is
    // `null`, an array or a string is VALID JSON, so the JSON.parse check below
    // exits 0 on it — printing that as the verify step for every kind told the
    // user their file was fine, under advice to remove comments it did not have.
    if (kind === 'parse-error') {
      console.log(`    Claude Code settings must be strict JSON. Comments (${'//'}) and`);
      console.log(`    trailing commas are not valid, though some editors write them.`);
    } else if (kind === 'not-an-object') {
      console.log(`    The file is valid JSON, so a syntax check will pass. Claude Code`);
      console.log(`    settings must be a JSON object — a mapping wrapped in { }.`);
    } else {
      console.log(`    Secretless could not open the file at all, so its contents are`);
      console.log(`    unknown. This is usually permissions or a broken symlink.`);
    }
    console.log();
    console.log(`    No deny patterns and no hook wiring were installed, so Claude Code`);
    console.log(`    is not protected in this project yet.`);
    console.log();

    if (kind === 'parse-error') {
      console.log(`  ${c.cyan('Verify:')} node -e 'JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"))' ${rel}`);
      console.log(`  ${c.cyan('Fix:')}    remove the comments and trailing commas, then re-run: secretless-ai init`);
    } else if (kind === 'not-an-object') {
      console.log(`  ${c.cyan('Verify:')} node -e 'const v=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"));if(Object.prototype.toString.call(v)!=="[object Object]"){console.error("top level is "+(v===null?"null":Array.isArray(v)?"an array":typeof v));process.exit(1)}' ${rel}`);
      console.log(`  ${c.cyan('Fix:')}    replace the contents with a JSON object (\`{}\` if you have no settings of your own), then re-run: secretless-ai init`);
    } else {
      console.log(`  ${c.cyan('Verify:')} ls -l ${rel}`);
      console.log(`  ${c.cyan('Fix:')}    restore read permission on the file, then re-run: secretless-ai init`);
    }
    console.log();
    return 1;
  }

  // Next steps block — every action ends in a runnable verb.
  console.log();
  console.log('  Next steps:');
  console.log('    Verify: secretless-ai verify');
  console.log('    Scan:   secretless-ai scan');
  console.log('    Status: secretless-ai status');
  console.log();

  // A rules file the operator wrote that is not fully in force fails the run:
  // part of what they asked for was not installed, and exiting 0 over that is
  // the accepted-but-narrower defect this block exists to close. Rendered last
  // so the problem and its fix are the bottom lines of the output.
  if (result.rulesFileProblem) {
    if (result.rulesFileProblem.kind === 'unrecognised-content') {
      const { issues } = result.rulesFileProblem;
      console.log(`  ${c.yellow('Warning:')} ${RULES_FILENAME} has ${issues.length} line${issues.length === 1 ? '' : 's'} this build does not read`);
      console.log();
      for (const issue of issues) {
        console.log(`    line ${issue.line}: ${issue.text}`);
        console.log(`      ${issue.message}`);
      }
      console.log();
      console.log('    The flagged lines generated no deny rules, so the protections they');
      console.log('    describe are not installed.');
      // "were applied" is only true when a Claude Code configuration was
      // actually written this run — custom rules generate Claude Code deny
      // rules and nothing for the other tools.
      if (result.toolsConfigured.includes('claude-code')) {
        console.log('    Lines that were read were applied.');
      } else {
        console.log('    Custom rules generate Claude Code deny rules, and Claude Code was');
        console.log('    not configured in this run, so none of this file is in force here.');
      }
    } else {
      console.log(`  ${c.yellow('Warning:')} ${RULES_FILENAME} was refused — none of its patterns were applied`);
      console.log();
      for (const l of result.rulesFileProblem.reason.split('\n')) {
        console.log(`    ${l}`);
      }
    }
    console.log();
    console.log(`  ${c.cyan('Verify:')} secretless-ai rules list`);
    console.log(`  ${c.cyan('Fix:')}    edit ${RULES_FILENAME}, then re-run: secretless-ai init`);
    console.log();
    return 1;
  }

  // A refused path left its tool not configured: work not done, as the two
  // cases above are, and exiting 0 over the "Not configured" block reported
  // success for it.
  return result.pathsRefused.length > 0 ? 1 : 0;
}

/** `p` with the home directory written as `~`, the way the reports name a path under it. */
function homeForm(p: string): string {
  const home = os.homedir();
  return p === home || p.startsWith(home + path.sep) ? `~${p.slice(home.length)}` : p;
}

/**
 * One line per mode among the tools `init` configured, strongest first: what
 * Claude Code enforces, what a tool is given as an ignore file, and what is an
 * instruction file that nothing enforces.
 */
function modeLines(tools: AITool[]): string[] {
  const named = (mode: Enforcement): string[] =>
    tools.filter(t => toolEnforcement(t) === mode).map(toolDisplayName);
  const lines: string[] = [];

  const hook = named('hook');
  if (hook.length > 0) {
    lines.push(`Enforced: ${hook.join(', ')} (guard hook and deny patterns)`);
  }
  const ignoreFile = named('ignore-file');
  if (ignoreFile.length > 0) {
    lines.push(`Ignore file: ${ignoreFile.join(', ')} (${AIDER_IGNORE_FILE.path}, no hook enforces it)`);
  }
  const advisory = named('advisory');
  if (advisory.length > 0) {
    const detail = advisory.length === 1
      ? 'instruction file, nothing enforces it'
      : 'instruction files, nothing enforces them';
    lines.push(`Advisory: ${advisory.join(', ')} (${detail})`);
  }
  return lines;
}

/**
 * One line per path `init` refused to write through, with its reason, then a
 * Verify and a Fix line. Paths are shown relative to the working directory so
 * the printed commands run as pasted, including under `init <dir>`.
 *
 * The directory part is the caller's argument, so the list names each path
 * escaped and a command names it only when it prints as itself, as the
 * "Directory not found" message does. The Fix ends by re-running `init` on
 * the same directory, named the same way.
 */
function printRefusedPaths(projectDir: string, refused: Array<{ tool: AITool; path: string; reason: string }>): void {
  const shown = refused.map(r => ({
    ...r,
    shown: path.relative(process.cwd(), path.join(projectDir, r.path)) || '.',
  }));
  const tools = [...new Set(refused.map(r => r.tool))].map(toolDisplayName);

  console.log();
  console.log(`  ${c.yellow('Not configured:')} ${tools.join(', ')}`);
  for (const r of shown) {
    console.log(`    ${escapePathForDisplay(r.shown)} ${r.reason} (${toolDisplayName(r.tool)})`);
  }
  console.log('    Nothing was written for these tools: init does not write through a');
  console.log('    symbolic or hard link, into an entry of the wrong kind, or outside the');
  console.log('    project.');
  console.log();
  // `--` because a path relative to the working directory can start with `-`.
  console.log(`  ${c.cyan('Verify:')} ls -ld -- ${shown.map(r => pathOperand(r.shown)).join(' ')}`);
  const fixes = shown.map(r => refusedPathFix(pathOperand(r.shown), r.reason));
  // The re-run names the directory: a bare `init` sets up the working
  // directory, not the one this run was given. `./` keeps a name that starts
  // with `-` from reading as an option, which `init` refuses.
  const dir = path.relative(process.cwd(), projectDir) || '.';
  fixes[fixes.length - 1] += `, then re-run: ${CLI} init ${pathOperand(dir.startsWith('-') ? `.${path.sep}${dir}` : dir)}`;
  fixes.forEach((f, i) => console.log(i === 0 ? `  ${c.cyan('Fix:')}    ${f}` : `          ${f}`));
}

/** What the user changes so `init` accepts a path it refused for `reason`. */
function refusedPathFix(quoted: string, reason: string): string {
  if (reason === 'is a symbolic link') {
    return `replace the link ${quoted} with a copy of what it points to, or remove the link`;
  }
  if (reason === 'has more than one hard link') {
    // The copy goes to a new file mktemp creates, never to a fixed name such
    // as `.tmp`: `cp` writes through a link the project already has there.
    // `init` refuses on the link count without reading the file, so this is
    // printed for an unreadable file too; a failed `cp` or `mv` removes the
    // file mktemp created and still exits non-zero.
    return `replace ${quoted} with a copy of itself (t=$(mktemp -- ${quoted}.XXXXXX) && { cp -p -- ${quoted} "$t" && mv -- "$t" ${quoted} || { rm -f -- "$t"; false; }; }), or remove it`;
  }
  if (reason === 'is not a regular file') return `move ${quoted} aside, or replace it with a regular file`;
  if (reason === 'is not a directory') return `move ${quoted} aside, or replace it with a directory`;
  return `make ${quoted} a regular file or directory inside the project`;
}

/**
 * Quote a path for a shell command we PRINT for the user to copy: every byte
 * literal, so an attacker-controlled filename cannot close the quote. The
 * quoting is defined beside the display helpers, where `scan` uses it for the
 * path in a fix; this module keeps declaring it for the code that imports it
 * from here.
 */
export function shellQuote(p: string): string {
  return quoteForShell(p);
}

/**
 * @internal A path as the operand of a `Verify:` or `Fix:` command we print:
 * quoted for pasting, or `<path>` when the name cannot be printed as itself.
 * Quoting keeps such a name one shell word, but a line feed inside the quotes
 * still starts a new line on the screen, and the escaped form names a
 * different path.
 *
 * On Windows the message above the command names the path with `/` between its
 * parts (`escapePathForDisplay`), so the command spells it the same way; Node
 * takes either separator there. `sep` is a parameter so both platforms can be
 * tested on either.
 */
export function pathOperand(p: string, sep: string = path.sep): string {
  return hasDisplayHazard(p) ? '<path>' : shellQuote(withSlashSeparators(p, sep));
}

/**
 * @internal A path as a name in a list of paths `scan` did not read. Quoted so
 * it can be copied, unless it holds a character that would reach the terminal
 * as a control (a line feed in a config file's name printed a forged
 * `Scan one:` line): then it is shown escaped inside `$'...'`. The escaped
 * form describes the name rather than quoting it for pasting, and the quotes
 * mark where it ends, so a `: ` inside it cannot pass for the one before the
 * reason.
 *
 * On Windows both forms name the path with `/` between its parts, as the
 * command under the list does (`pathOperand`). The quoted form kept `\`, so
 * a list that held an escaped name printed two separators. `sep` as in
 * `pathOperand`.
 */
export function listedPath(p: string, sep: string = path.sep): string {
  return hasDisplayHazard(p) ? quotePathForDisplay(p, sep) : pathOperand(p, sep);
}

/**
 * `p` without a trailing `/.` or `/`: `notes.txt/.` names `notes.txt` itself,
 * and `path.dirname` of the longer spelling is the file, not the directory
 * that holds it. A trailing `..` names another directory and is kept.
 */
function withoutTrailingDot(p: string): string {
  const isSep = (ch: string): boolean => ch === '/' || (process.platform === 'win32' && ch === '\\');
  let end = p.length;
  for (;;) {
    if (end > 0 && isSep(p[end - 1])) end -= 1;
    else if (end > 1 && p[end - 1] === '.' && isSep(p[end - 2])) end -= 2;
    else break;
  }
  return end > 0 ? p.slice(0, end) : p;
}

type NotADirectory =
  | { kind: 'missing' }
  | { kind: 'file' }
  | { kind: 'underFile'; file: string }
  | { kind: 'danglingLink'; link: string };

/**
 * The directory `..` names from `dir`, as the kernel resolves it: the parent of
 * the directory a symbolic link points at, not of the link. `path.dirname`
 * takes the link's own parent, and the two can hold different files. The
 * caller's spelling is kept when both name the same directory.
 */
function parentAsResolved(dir: string): string | null {
  const nodeFs = require('fs') as typeof import('fs');
  const bySpelling = path.dirname(dir);
  try {
    const real = path.dirname(nodeFs.realpathSync(dir));
    return nodeFs.realpathSync(bySpelling) === real ? bySpelling : real;
  } catch {
    return null;
  }
}

/**
 * The directory `init` sets up for `dir`, which `notADirectoryReason` found to
 * be one. That check reads `..` after a symbolic link as the kernel does, and
 * `path.join` drops `..` with the name before it, so for such a path the two
 * can name different directories. Then this is the one the check read, by its
 * real path; otherwise the caller's spelling is kept.
 */
function checkedDirectory(dir: string): string {
  if (!dir.split(/[\\/]/).includes('..')) return dir;
  const nodeFs = require('fs') as typeof import('fs');
  // `realpathSync` drops `..` by spelling before it looks; the native call
  // walks the path as the kernel does.
  let checked: string;
  try {
    checked = nodeFs.realpathSync.native(dir);
  } catch {
    return dir;
  }
  let joined: string | null = null;
  try { joined = nodeFs.realpathSync.native(path.resolve(dir)); } catch { /* absent */ }
  return joined === checked ? dir : checked;
}

/** Why `dir` cannot be set up by `init`, or null when it is a directory. */
function notADirectoryReason(dir: string): NotADirectory | null {
  const nodeFs = require('fs') as typeof import('fs');
  let code: string | undefined;
  try {
    return nodeFs.statSync(dir).isDirectory() ? null : { kind: 'file' };
  } catch (err) {
    code = (err as NodeJS.ErrnoException)?.code;
  }
  // Only an absent path is "not found". Anything else (EACCES, ELOOP) is
  // left to init, whose own error names it, rather than misreported here.
  if (code !== 'ENOENT' && code !== 'ENOTDIR') return null;
  const undetermined: NotADirectory | null = code === 'ENOENT' ? { kind: 'missing' } : null;

  // Find the component the lookup stopped at. ENOTDIR: it is a file, and was
  // reported as "not found" with a `mkdir -p` that fails on that same file
  // (`notes.txt/sub`). ENOENT: it is absent, or a link to an absent path.
  //
  // The path is walked one name at a time, as the kernel walks it. Collapsing
  // `..` by spelling first (`path.resolve`) named `x/notes.txt` for
  // `x/link/../notes.txt/sub` when `link` pointed into another directory and
  // the file in the way was that directory's sibling. Windows collapses `..`
  // by spelling before it opens anything, so there `path.resolve` is the walk.
  const abs = process.platform === 'win32' ? path.resolve(dir)
    : path.isAbsolute(dir) ? dir : `${process.cwd()}/${dir}`;
  const root = path.parse(abs).root;
  const names = abs.slice(root.length).split(path.sep).filter((n) => n !== '' && n !== '.');
  let current = root;
  for (let i = 0; i < names.length; i++) {
    if (names[i] === '..') {
      const parent = parentAsResolved(current);
      if (parent === null) return undetermined;
      current = parent;
      continue;
    }
    current = path.join(current, names[i]);
    let isDir: boolean;
    try {
      isDir = nodeFs.statSync(current).isDirectory();
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') return undetermined;
      // A name `lstat` finds and `stat` does not is a link to an absent path.
      let isLink = false;
      try { isLink = nodeFs.lstatSync(current).isSymbolicLink(); } catch { /* absent */ }
      return isLink ? { kind: 'danglingLink', link: current } : { kind: 'missing' };
    }
    if (!isDir) return i === names.length - 1 ? { kind: 'file' } : { kind: 'underFile', file: current };
  }
  return undetermined;
}

/**
 * More links than a kernel follows in one lookup (Linux 40, macOS 32), so the
 * walk through links in `lookupStop` ends even if they change while it runs.
 */
const MAX_LINKS_FOLLOWED = 40;

/**
 * Where the lookup of `dir` stopped when the path is there and cannot be
 * reached: the error code, and the leading part of the path it stopped at. A
 * directory this user cannot search stops it at the name under that directory
 * (EACCES), and a symbolic link loop stops it at the link (ELOOP). Null when
 * the path can be looked up, or is absent.
 *
 * Each leading part is looked up as it is spelled, so the kernel resolves any
 * `..` in it and the part named is one the caller typed.
 *
 * A symbolic link whose target lies under a directory this user cannot search
 * stops the walk at the link, and the directory that holds the link can be
 * searched. So the walk goes on through the link's target to the name under
 * the directory that refuses the search, and `link` names the link in the
 * caller's path.
 */
function lookupStop(dir: string, linksFollowed = 0): { code: string; at: string; link?: string } | null {
  const nodeFs = require('fs') as typeof import('fs');
  const codeAt = (p: string): string | undefined => {
    try {
      nodeFs.statSync(p);
      return undefined;
    } catch (err) {
      return (err as NodeJS.ErrnoException)?.code ?? 'UNKNOWN';
    }
  };
  const code = codeAt(dir);
  if (code === undefined || code === 'ENOENT' || code === 'ENOTDIR') return null;
  const root = path.parse(dir).root;
  let current = root;
  for (const name of dir.slice(root.length).split(path.sep)) {
    if (name === '') continue;
    current = current === root ? root + name : current + path.sep + name;
    if (codeAt(current) !== code) continue;
    const target = code === 'EACCES' && linksFollowed < MAX_LINKS_FOLLOWED ? linkTarget(current) : null;
    if (target === null) return { code, at: current };
    const beyond = lookupStop(target, linksFollowed + 1);
    return { code, at: beyond?.code === code ? beyond.at : target, link: current };
  }
  return { code, at: dir };
}

/**
 * The target of `p` when it is a symbolic link, spelled as the link holds it.
 * A relative target is joined to the directory that holds `p` without
 * resolving its `..`, which the kernel reads from that directory. Null when
 * `p` is not a symbolic link, or cannot be read.
 */
function linkTarget(p: string): string | null {
  const nodeFs = require('fs') as typeof import('fs');
  try {
    if (!nodeFs.lstatSync(p).isSymbolicLink()) return null;
    const target = nodeFs.readlinkSync(p);
    if (path.isAbsolute(target)) return target;
    const base = path.dirname(p);
    return base.endsWith(path.sep) ? base + target : base + path.sep + target;
  } catch {
    return null;
  }
}

/**
 * The refusal for a `scan`, `status` or `verify` target that is there and
 * cannot be reached: the cause, the part of the path that has it, and a
 * `Verify:` command on that part.
 */
function unreachableTargetLines(projectDir: string, verb: string, stop: { code: string; at: string; link?: string }): string[] {
  const named = escapePathForDisplay(projectDir);
  const rerun = `then re-run: ${CLI} ${verb} ${pathOperand(projectDir)}`;
  if (stop.code === 'EACCES') {
    // The lookup reached this name and was refused, so the directory that
    // holds the name is the one without search permission. `-L` shows that
    // directory's own mode when the path names it through a symbolic link.
    const holder = path.dirname(stop.at);
    // Reached through a link, that directory is not on the path as typed, so
    // the link that leads into it is named first.
    const through = stop.link === undefined
      ? []
      : [`${escapePathForDisplay(stop.link)} is a symbolic link into ${escapePathForDisplay(holder)}.`];
    return [
      `Permission denied: ${named}`,
      ...through,
      `${escapePathForDisplay(holder)} cannot be searched by this user, so nothing inside it can be reached.`,
      `Verify: ls -ldL ${pathOperand(holder)}`,
      `Fix:    restore search (x) permission on ${pathOperand(holder)}, ${rerun}`,
    ];
  }
  if (stop.code === 'ELOOP') {
    return [
      `Too many levels of symbolic links: ${named}`,
      `${escapePathForDisplay(stop.at)} is a symbolic link in a loop, or in a chain of links too long to follow.`,
      `Verify: ls -ld ${pathOperand(stop.at)}`,
      `Fix:    remove ${pathOperand(stop.at)} or point it at a directory, ${rerun}`,
    ];
  }
  return [
    `Cannot open: ${named}`,
    `The lookup stopped at ${escapePathForDisplay(stop.at)} with the error ${stop.code}.`,
    `Verify: ls -ld ${pathOperand(stop.at)}`,
  ];
}

/**
 * Refuse a `scan`, `status` or `verify` target that is not there, on stderr.
 * Returns true when it refused.
 *
 * A path under a file (`notes.txt/sub`) is a different mistake from a mistyped
 * directory: "Directory not found" and "Check the path" sent the reader looking
 * for a directory that cannot exist. It names the file instead, as `init` does.
 * `scan` reads a named file, so its Fix names the file; `status` and `verify`
 * take a directory, so theirs names the one that holds it.
 *
 * A path that is there and cannot be reached is a third mistake: `existsSync`
 * is false for it too, and "Directory not found" denied a directory the reader
 * can see. It names what stopped the lookup instead (`unreachableTargetLines`).
 *
 * A path with nothing at it is "File or directory not found" for `scan`,
 * which takes either, and "Directory not found" for `status` and `verify`.
 * `scan nope.js` was told `Directory not found: .../nope.js` (#127).
 *
 * `bare` is the `--json` form: no indent and no trailing blank line.
 */
function refuseMissingTarget(projectDir: string, verb: 'scan' | 'status' | 'verify', bare = false): boolean {
  const nodeFs = require('fs') as typeof import('fs');
  if (nodeFs.existsSync(projectDir)) return false;
  const named = escapePathForDisplay(projectDir);
  const stop = lookupStop(projectDir);
  const reason = stop ? null : notADirectoryReason(projectDir);
  const notFound = `${verb === 'scan' ? 'File or directory' : 'Directory'} not found: ${named}`;
  const lines = stop
    ? unreachableTargetLines(projectDir, verb, stop)
    : reason?.kind === 'underFile'
      ? [
        `Not a directory: ${escapePathForDisplay(reason.file)}`,
        `${named} is inside ${escapePathForDisplay(reason.file)}, which is a file, so nothing can be at that path.`,
        `Verify: ls -ld ${pathOperand(reason.file)}`,
        `Fix:    ${CLI} ${verb} ${pathOperand(verb === 'scan' ? reason.file : path.dirname(reason.file))}`,
      ]
      : bare
        ? [notFound]
        : [notFound, 'Check the path and try again.'];
  lines.forEach((line, i) => {
    console.error(bare ? line : `  ${line}${i === lines.length - 1 ? '\n' : ''}`);
  });
  return true;
}

/**
 * Human-readable byte size for coverage warnings ("11 MB", "1.0 MB"), with the
 * byte count the rounded figure stands for.
 */
function roundBytes(bytes: number): { text: string; shown: number } {
  if (bytes >= 1024 * 1024) {
    const mb = (bytes / (1024 * 1024)).toFixed(bytes >= 10 * 1024 * 1024 ? 0 : 1);
    return { text: `${mb} MB`, shown: Number(mb) * 1024 * 1024 };
  }
  if (bytes >= 1024) {
    const kb = (bytes / 1024).toFixed(0);
    return { text: `${kb} KB`, shown: Number(kb) * 1024 };
  }
  return { text: `${bytes} B`, shown: bytes };
}

/**
 * Size and cap of a file skipped for size ("11 MB, cap 10 MB").
 *
 * Rounding alone printed "1.0 MB, cap 1.0 MB" for a file 4 KB over the 1 MB
 * source cap, which reads as a file at the cap rather than over it. When the
 * rounded figures do not show the file as larger, both are printed as exact
 * byte counts.
 */
export function formatSizeOverCap(bytes: number, capBytes: number): string {
  const size = roundBytes(bytes);
  const cap = roundBytes(capBytes);
  if (size.shown > cap.shown) return `${size.text}, cap ${cap.text}`;
  return `${bytes.toLocaleString('en-US')} bytes, cap ${capBytes.toLocaleString('en-US')} bytes`;
}

/**
 * Parse a `--max-file-size` value into bytes. Accepts a bare byte count or a
 * `kb`/`mb`/`gb` suffix (case-insensitive, `k`/`m`/`g` also accepted).
 *
 * Returns null for anything unparseable or non-positive so the caller can
 * refuse rather than silently fall back to the default cap — a size flag that
 * is ignored without saying so is the same class of defect as the silent skip
 * it exists to fix.
 */
export function parseFileSize(input: string): number | null {
  const m = /^\s*(\d+(?:\.\d+)?)\s*(b|kb|mb|gb|k|m|g)?\s*$/i.exec(input);
  if (!m) return null;
  const value = parseFloat(m[1]);
  if (!isFinite(value) || value <= 0) return null;
  const unit = (m[2] ?? 'b').toLowerCase();
  const mult = unit.startsWith('g') ? 1024 ** 3
    : unit.startsWith('m') ? 1024 ** 2
      : unit.startsWith('k') ? 1024
        : 1;
  return Math.floor(value * mult);
}

/**
 * The `--max-files` value a Fix line offers for a scan stopped at the file
 * cap: the count of eligible files, or one more than the cap when that count
 * is lower. Null when that value is above MAX_FILES_LIMIT, which `scan` would
 * refuse, so no cap it takes clears the stop.
 */
export function capThatClears(eligibleFiles: number, capUsed: number): number | null {
  const needed = Math.max(eligibleFiles, capUsed + 1);
  return needed <= MAX_FILES_LIMIT ? needed : null;
}

/**
 * The reasons a directory listed as not entered for source files can carry
 * and still be offered as the `Scan one:` command: a hidden cache or worktree
 * directory, a test directory, an ignore-rule match. `.git`, dependency and
 * build directories, and a hidden directory whose reason says nothing inside
 * is read are listed without it. The command took the first listed path,
 * which was `.git` on a repository with no hidden cache sorting before it,
 * and scanning `.git` walks git metadata (#399).
 */
const SCAN_ONE_DIR_REASONS: ReadonlySet<string> = new Set<string>([
  SOURCE_SKIP_REASONS.hiddenCache,
  SOURCE_SKIP_REASONS.worktrees,
  SOURCE_SKIP_REASONS.testDir,
  SOURCE_SKIP_REASONS.ignoreRule,
]);

/**
 * The names of git files listed as not read for credentials that are never
 * offered as the `Scan one:` command: `.git`, the file a linked worktree
 * checkout holds in place of the git directory, `.gitattributes` and
 * `.gitkeep`. An ignore file (IGNORE_FILE_NAME) is not offered either. The
 * command took the first listed file, which on a tree holding a `.git` file
 * and `.gitignore` was `.git`, a scan of git metadata (#405), and with those
 * two passed over was `.gitattributes` or `.secretlessignore` (#408).
 * `.gitmodules` is still offered: a submodule URL can carry a credential.
 */
const SCAN_ONE_FILE_NAMES_NOT_OFFERED: ReadonlySet<string> = new Set<string>(['.git', '.gitattributes', '.gitkeep']);

/**
 * An ignore file: `.`, an optional tool name and `ignore`, such as
 * `.gitignore`, `.npmignore`, `.dockerignore` or `.secretlessignore`.
 */
const IGNORE_FILE_NAME = /^\.[a-z0-9-]*ignore$/;

function offeredAsScanOneFile(filePath: string): boolean {
  const name = path.basename(filePath);
  return !SCAN_ONE_FILE_NAMES_NOT_OFFERED.has(name) && !IGNORE_FILE_NAME.test(name);
}

/**
 * The main-tree path a path inside a worktree directory is a checkout of:
 * the path with each `.worktrees/<name>` pair taken out, `/`-separated. Null
 * for a path that is not inside one.
 */
function mainTreePathOf(file: string): string | null {
  const parts = file.split(/[\\/]/);
  const kept: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    // A worktree directory, the checkout's name, and a path inside it.
    if (WORKTREE_DIRS.has(parts[i]) && i + 2 < parts.length) i += 1;
    else kept.push(parts[i]);
  }
  return kept.length < parts.length ? kept.join('/') : null;
}

/** Whether two files under the scanned directory hold the same bytes. False when either cannot be read. */
function sameBytes(projectDir: string, a: string, b: string): boolean {
  const nodeFs = require('fs') as typeof import('fs');
  try {
    return nodeFs.readFileSync(path.resolve(projectDir, a)).equals(nodeFs.readFileSync(path.resolve(projectDir, b)));
  } catch {
    return false;
  }
}

/**
 * The `--json` report with each worktree copy of a finding marked (#410). A
 * tree holding linked git worktrees under `.worktrees/` reports a finding in a
 * config or key file once in the main tree and once more in each checkout,
 * and nothing said the later ones were the same file.
 *
 * A finding in `<dir>/.worktrees/<name>/<rest>` gets `duplicateOf`, the path
 * of the main-tree finding, when `<dir>/<rest>` holds the same bytes and the
 * report has a finding there with the same line, pattern and preview. Every
 * finding stays in the report, in its place, and the counts and the exit code
 * are computed without this: a marked finding is still a credential on disk.
 * A finding only in a worktree, or in a file that differs from the main one,
 * is not marked. `summary.distinct` is `total` less the marked ones.
 */
function withWorktreeCopiesMarked<F extends ScanFinding, R extends { findings: F[]; summary: { total: number } }>(
  projectDir: string,
  report: R,
): R & { findings: Array<F & { duplicateOf?: string }>; summary: R['summary'] & { distinct: number } } {
  const key = (file: string, f: ScanFinding) => JSON.stringify([withSlashSeparators(file), f.line, f.patternId, f.preview]);
  const inMainTree = new Map<string, F>();
  for (const f of report.findings) {
    const k = key(f.file, f);
    if (mainTreePathOf(f.file) === null && !inMainTree.has(k)) inMainTree.set(k, f);
  }
  const same = new Map<string, boolean>();
  let copies = 0;
  const findings = report.findings.map((f): F & { duplicateOf?: string } => {
    const mainPath = mainTreePathOf(f.file);
    const original = mainPath === null ? undefined : inMainTree.get(key(mainPath, f));
    if (!original) return f;
    const pair = JSON.stringify([f.file, original.file]);
    if (!same.has(pair)) same.set(pair, sameBytes(projectDir, f.file, original.file));
    if (!same.get(pair)) return f;
    copies += 1;
    return { ...f, duplicateOf: original.file };
  });
  return { ...report, findings, summary: { ...report.summary, distinct: report.summary.total - copies } };
}

export interface RunScanOptions {
  includeTests?: boolean;
  includeConfig?: boolean;
  explain?: boolean;
  noIgnore?: boolean;
  minConfidence?: number;
  json?: boolean;
  format?: 'json' | 'sarif';
  showPlaceholders?: boolean;
  maxFiles?: number;
  maxFileSizeBytes?: number;
  /**
   * `--check-validity`: ask the provider that issued each found credential
   * whether it still accepts it (src/validity.ts). Off by default; then the
   * scanner keeps no matched value and nothing below reaches the network.
   */
  checkValidity?: boolean;
  /** How the validity check reaches the network. The CLI leaves it unset; tests pass a stand-in fetch. */
  validityDeps?: ProbeDeps;
}

export async function runScan(projectDir: string, options?: RunScanOptions): Promise<number> {
  const nodeFs = require('fs') as typeof import('fs');
  // `--json` and `--format sarif` both write one machine-readable document to
  // stdout and nothing else; the human report is for neither.
  const machine = options?.json === true || options?.format === 'sarif';
  const scanOpts = {
    includeTests: options?.includeTests,
    includeConfig: options?.includeConfig,
    // `noIgnore` disables BOTH the user `.secretlessignore` and the
    // default-ignore list. Used when a user wants to see every finding,
    // including known-fixture noise.
    ignore: options?.noIgnore ? false : undefined,
    minConfidence: options?.minConfidence,
    showPlaceholders: options?.showPlaceholders,
    maxSourceFiles: options?.maxFiles,
    maxFileSizeBytes: options?.maxFileSizeBytes,
    // The detailed view prints what the score was made of. Never with --json
    // or --format sarif, whose findings keep their shape.
    confidenceFactors: options?.explain === true && !machine,
    // The matched value is kept only for the validity check, which is the one
    // consumer of it. Without the flag it is not kept at all.
    retainValues: options?.checkValidity === true,
  };
  // Asked only under the flag, and only about the findings of this scan. A
  // scan with nothing found sends nothing.
  const validityOf = async (findings: ScanFinding[]): Promise<Map<ScanFinding, ValidityResult> | null> =>
    options?.checkValidity ? checkFindings(findings, matchedValueOf, options.validityDeps, lineValuesOf) : null;
  const capUsed = options?.maxFiles ?? 5000;

  // --json: emit a single valid JSON document to stdout and nothing else, so the
  // output is machine-parseable (issue #63 — the flag previously printed the human
  // report). Errors go to stderr; exit code still signals findings for CI gating.
  // --format sarif: the same report, written as SARIF 2.1.0 (src/sarif.ts).
  if (machine) {
    if (refuseMissingTarget(projectDir, 'scan', true)) return 1;
    const stats = {
      placeholdersSuppressed: 0, truncated: false, unreadable: [] as string[], outOfRoot: [] as string[],
      outOfRootFiles: [] as Array<{ path: string; realPath: string }>,
      oversize: [] as Array<{ path: string; bytes: number; capBytes: number }>, skips: emptySkips(),
      confidenceSuppressed: 0,
      unscannedConfig: { count: 0, files: [] as string[] },
      eligibleFiles: 0, walkBudgetExceeded: false, ignoreFileExcluded: 0,
    };
    const findings = scan(projectDir, scanOpts, stats);
    const critical = findings.filter(f => f.severity === 'critical').length;
    const validity = await validityOf(findings);
    const report = {
      tool: 'secretless-ai',
      version: require('../../package.json').version,
      // `validity` is on each finding only when --check-validity was given;
      // without the flag the document is the one this command printed before.
      findings: validity ? findings.map(f => ({ ...f, validity: validity.get(f) })) : findings,
      summary: {
        total: findings.length,
        critical,
        high: findings.length - critical,
        placeholdersSuppressed: stats.placeholdersSuppressed,
        // What --min-confidence removed. A filtered finding is not a clean
        // file, so `total: 0` must not be the only thing a consumer sees when
        // the filter hid every match (#125). Like placeholders, the user asked
        // for the filter, so it does not set the exit code.
        minConfidence: options?.minConfidence ?? 0,
        confidenceSuppressed: stats.confidenceSuppressed,
        // A machine consumer must be able to tell "clean" from "unfinished".
        truncated: stats.truncated,
        maxFiles: capUsed,
        // The cap that clears a truncation, as the human report's
        // `--max-files` Fix is sized from it: files that passed every filter,
        // counted past the cap. 0 when no cap dropped a file. A lower bound
        // when walkBudgetExceeded is set, which no file cap clears.
        eligibleFiles: stats.eligibleFiles,
        walkBudgetExceeded: stats.walkBudgetExceeded,
        unreadable: stats.unreadable.length,
        outOfRoot: stats.outOfRoot.length,
        // Symlinked files read whose real path is outside the scanned
        // directory (#127). Read, so like outOfRoot they do not set the exit code.
        outOfRootFiles: stats.outOfRootFiles.length,
        // Files skipped for size were never opened, so they are coverage lost,
        // not content judged clean.
        oversize: stats.oversize.length,
        // Paths the scanned tree's own `.secretlessignore` kept from being
        // read (#414). A gap, unlike the default-ignore list's boundaries: the
        // tree being judged wrote the rule, so a committed `*` hid the tree.
        ignoreFileExcluded: stats.ignoreFileExcluded,
        // DECLARED BOUNDARIES, not broken claims — so, like outOfRoot, these do
        // NOT set the exit code. A count that is non-zero on every repository
        // is not a signal; gating on it would turn every clean scan into a
        // failure. A consumer who wants to gate on a boundary gates on these
        // explicitly.
        skippedUnsupported: stats.skips.fileCount,
        notEntered: stats.skips.dirCount,
        // #124 — config-format files no walk read (`secrets.json`, `.npmrc`,
        // `values.yaml`). The same declared-boundary class, and the field a CI
        // job gates on when it wants them read: `--include-config` scans them.
        unscannedConfig: stats.unscannedConfig.count,
        // Counts per validity state and the hosts asked, under the flag only.
        ...(validity ? { validity: summarizeValidity(validity.values()) } : {}),
      },
      unreadableFiles: stats.unreadable,
      // The cause of each, as `lstat`, `stat` and `access` report it: the same
      // text the human report prints beside the path.
      unreadableReasons: stats.unreadable.map((p) => ({ path: p, reason: unreadReason(projectDir, p) })),
      outOfRootLinks: stats.outOfRoot,
      // Each link and the absolute real path of the file it was read from.
      outOfRootFileLinks: stats.outOfRootFiles,
      oversizeFiles: stats.oversize,
      // Samples, capped. The counts above carry the magnitude; these carry the
      // REASON, because `notEntered: 171` on a repo with dependencies installed
      // is not something a human can act on without knowing which 171. Config
      // files off the built-in list and the other skipped files are capped
      // apart, so a tree full of the one still names some of the other.
      skippedUnsupportedFiles: stats.skips.files,
      notEnteredDirs: stats.skips.dirs,
      unscannedConfigFiles: stats.unscannedConfig.files,
    };
    // Which findings are worktree copies of another, and how many are not.
    const marked = withWorktreeCopiesMarked(projectDir, report);
    // SARIF is built from the same report, so the two formats cannot disagree
    // about a finding, its validity answer included. Its results carry no
    // `duplicateOf`; the summary on its run is the one `--json` prints.
    const document = options?.format === 'sarif'
      ? scanToSarif({ version: marked.version, projectDir, findings: marked.findings, summary: marked.summary })
      : marked;
    console.log(JSON.stringify(document, null, 2));
    // An incomplete scan is not a pass. `total: 0` with `truncated: true`, an
    // unreadable file, a file skipped for size, or a path the tree's own
    // ignore file excluded means part of the tree was never read, so exiting
    // 0 would gate CI on a subset. An out-of-root link is a deliberate,
    // reported boundary rather than a failure, so it does not by itself set
    // exit 1.
    return findings.length > 0 || stats.truncated
      || stats.unreadable.length > 0 || stats.oversize.length > 0 || stats.ignoreFileExcluded > 0 ? 1 : 0;
  }

  console.log('\n  Secretless Scanner\n');

  if (refuseMissingTarget(projectDir, 'scan')) return 1;

  const stats = {
    placeholdersSuppressed: 0, truncated: false, unreadable: [] as string[], outOfRoot: [] as string[],
    outOfRootFiles: [] as Array<{ path: string; realPath: string }>,
    oversize: [] as Array<{ path: string; bytes: number; capBytes: number }>, skips: emptySkips(),
    confidenceSuppressed: 0,
    unscannedConfig: { count: 0, files: [] as string[] },
    eligibleFiles: 0, walkBudgetExceeded: false, ignoreFileExcluded: 0,
  };
  const findings = scan(projectDir, scanOpts, stats);
  const minConfidence = options?.minConfidence ?? 0;

  // Coverage-gap paths are reported relative to the SCAN ROOT, which is not the
  // shell's cwd when a path argument was given. Printing them bare produced a
  // `ls -l config.json` that fails with "No such file or directory" — a fix
  // command that does not run is a dead end, which is exactly what this whole
  // release is about.
  const nodePath = require('path') as typeof import('path');
  const fromCwd = (rel: string) => {
    const abs = nodePath.resolve(projectDir, rel);
    const cwd = process.cwd();
    const relToCwd = nodePath.relative(cwd, abs);
    // From the filesystem root every path is "inside cwd", and the relative
    // form is the absolute path minus its leading slash: `private/tmp/x/a.js`
    // runs there but reads as a path under the current directory anywhere it
    // is pasted (#120).
    const atRoot = nodePath.parse(cwd).root === cwd;
    // A bare relative path is only usable when it stays inside cwd AND does not
    // read as a flag; anything else falls back to the absolute path.
    return relToCwd && !atRoot && !relToCwd.startsWith('..') && !relToCwd.startsWith('-') ? relToCwd : abs;
  };
  // A name in a list, quoted or escaped as `listedPath` renders it.
  const shown = (rel: string) => listedPath(fromCwd(rel));
  // Every listed path prints through this line, in every block: the name as
  // `shown` renders it, then `: <reason>` or ` (<size>)`.
  const listLine = (rel: string, after = '') => console.log(`  ${c.dim(`  ${shown(rel)}${after}`)}`);
  // The first candidate that prints as itself, quoted for pasting as
  // `pathOperand` quotes it, or null. A name that cannot be printed as itself
  // cannot be an operand: the raw form is the hazard and the escaped form
  // names a different file. `toPath` runs only until a candidate is chosen.
  const firstOperand = (candidates: string[], toPath: (rel: string) => string = (rel) => rel) => {
    for (const rel of candidates) {
      const p = fromCwd(toPath(rel));
      if (!hasDisplayHazard(p)) return pathOperand(p);
    }
    return null;
  };
  // The operand of a Fix or Verify command: `<path>` when no candidate prints
  // as itself, which leaves the command's shape and the escaped names above it
  // to go on.
  const operand = (candidates: string[], toPath?: (rel: string) => string) => firstOperand(candidates, toPath) ?? '<path>';

  // A walk that stopped at the file cap left tree unvisited, and a file we could
  // not open was never read at all. Either way the findings are a SUBSET, so
  // rendering them as "No hardcoded credentials found." is the fail-open these
  // warnings close: an answer we never got is not a good answer.
  //
  // Separators match `vault scan`: `: ` after a header that names the state,
  // `, so` before its consequence, `<path>: <reason>` for a listed name.
  const coverageWarnings = () => {
    if (stats.truncated && stats.walkBudgetExceeded) {
      // A directory budget, not the file cap, stopped the walk. A `--max-files`
      // suggestion here would be a fix that cannot work.
      console.log(`  ${c.boldYellow('Scan incomplete')}: the walk reached its directory limit, so part of the tree was left unscanned.`);
      console.log(`  ${c.dim('This is not a clean result. Raising --max-files does not lift this limit; scan one subdirectory at a time:')}`);
      console.log(`  ${c.cyan('Fix:')}    npx secretless-ai scan ${operand(['.'])}/<subdirectory>`);
      console.log(`  ${c.cyan('Verify:')} npx secretless-ai scan ${operand(['.'])}/<subdirectory> --json | jq .summary.truncated\n`);
    } else if (stats.truncated) {
      // Sized from the files the walk counted past the cap, the way the
      // --max-file-size suggestion is sized from the file itself. `cap * 4`
      // left 30 eligible files truncated at a suggested 8, so following the
      // Fix ran the same loop again.
      const needed = capThatClears(stats.eligibleFiles, capUsed);
      console.log(`  ${c.boldYellow('Scan incomplete')}: stopped at the ${capUsed}-file cap, so files were left unscanned.`);
      if (needed === null) {
        // A cap that covers this tree is above the largest `--max-files`
        // takes, so a Fix naming it would be refused.
        console.log(`  ${c.dim(`This is not a clean result. Covering every eligible file needs a cap above ${MAX_FILES_LIMIT}, the largest --max-files takes; scan one subdirectory at a time:`)}`);
        console.log(`  ${c.cyan('Fix:')}    npx secretless-ai scan ${operand(['.'])}/<subdirectory>`);
        console.log(`  ${c.cyan('Verify:')} npx secretless-ai scan ${operand(['.'])}/<subdirectory> --json | jq .summary.truncated\n`);
      } else {
        console.log(`  ${c.dim(`This is not a clean result. Raise the cap to cover every eligible file (${needed}), or scan a subtree at a time:`)}`);
        console.log(`  ${c.cyan('Fix:')}    npx secretless-ai scan ${operand(['.'])} --max-files ${needed}`);
        console.log(`  ${c.cyan('Verify:')} npx secretless-ai scan ${operand(['.'])} --max-files ${needed} --json | jq .summary.truncated\n`);
      }
    }
    if (stats.unreadable.length > 0) {
      const n = stats.unreadable.length;
      console.log(`  ${c.boldYellow(`${n} path${n > 1 ? 's' : ''} could not be read`)}, so not known to be clean.`);
      // Each path carries its own cause, measured from `lstat`, `stat` and
      // `access`. One line of possible causes for the whole list named a
      // broken link, which is never listed, and its `chmod` named the first
      // path whatever its cause: on a link into a directory that cannot be
      // searched, `chmod` fails just as the scan did.
      const shownUnreadable = stats.unreadable.slice(0, 10).map((p) => ({ path: p, reason: unreadReason(projectDir, p) }));
      for (const u of shownUnreadable) listLine(u.path, `: ${u.reason}`);
      if (n > 10) console.log(`  ${c.dim(`  … and ${n - 10} more`)}`);
      // The Fix names the first path a `chmod` can repair, with the mode that
      // repairs it: read on a file, read and search on a directory, search on
      // the directory above. A loop, a link to a path out of reach and an I/O
      // error have no `chmod` that works, so they get the `Verify:` alone.
      const repair = (u: { path: string; reason: string }): { at: string; mode: string } | null => {
        if (u.reason === UNREAD_REASONS.fileNotReadable) return { at: u.path, mode: '+r' };
        if (u.reason === UNREAD_REASONS.dirNotListable) return { at: u.path, mode: '+rx' };
        if (u.reason === UNREAD_REASONS.parentNotSearchable) return { at: nodePath.dirname(u.path), mode: '+x' };
        return null;
      };
      const repairs = shownUnreadable.map(repair).filter((r) => r !== null);
      const fix = repairs.find((r) => firstOperand([r.at]) !== null) ?? repairs[0] ?? null;
      console.log(`  ${c.cyan('Verify:')} ls -ld ${fix ? operand([fix.at]) : operand(stats.unreadable.slice(0, 10))}`);
      if (fix) console.log(`  ${c.cyan('Fix:')}    chmod ${fix.mode} ${operand([fix.at])}`);
      console.log();
    }
    if (stats.outOfRoot.length > 0) {
      const n = stats.outOfRoot.length;
      // The list holds one link per directory it reaches, so the count is of
      // directories: "1 symlink points outside" over two links to one
      // directory counted the list, not the links.
      console.log(`  ${c.boldYellow(`${n} director${n > 1 ? 'ies' : 'y'} outside the scan root`)} ${n > 1 ? 'are' : 'is'} linked from inside it, so not followed. One link to each:`);
      for (const f of stats.outOfRoot.slice(0, 10)) listLine(f);
      if (n > 10) console.log(`  ${c.dim(`  … and ${n - 10} more`)}`);
      console.log(`  ${c.dim('Following them would let a link to $HOME pull the whole home directory into the scan.')}`);
      // No `$(...)` here: the path is attacker-controlled (it is a filename in a
      // scanned repo), and a command substitution around it hands a
      // copy-pasting user an execution primitive.
      console.log(`  ${c.cyan('Fix:')}    npx secretless-ai scan ${operand(stats.outOfRoot.slice(0, 10), (f) => nodeFs.realpathSync(nodePath.resolve(projectDir, f)))}\n`);
    }
    if (stats.outOfRootFiles.length > 0) {
      // A file link is followed out of the root, so these were read. Nothing
      // said so, and a finding in one named only the link (#127).
      const n = stats.outOfRootFiles.length;
      console.log(`  ${c.boldYellow(`${n} file${n > 1 ? 's' : ''} read through a link out of the scan root`)}:`);
      for (const f of stats.outOfRootFiles.slice(0, 10)) listLine(f.path, ` -> ${listedPath(f.realPath)}`);
      if (n > 10) console.log(`  ${c.dim(`  … and ${n - 10} more`)}`);
      console.log(`  ${c.dim('A finding in one is reported under the link, with the real path on a Links to: line.')}`);
      console.log(`  ${c.cyan('Verify:')} ls -l ${operand(stats.outOfRootFiles.slice(0, 10).map((f) => f.path))}\n`);
    }
    if (stats.oversize.length > 0) {
      const n = stats.oversize.length;
      console.log(`  ${c.boldYellow(`${n} file${n > 1 ? 's' : ''} skipped for size`)}, so not known to be clean.`);
      for (const f of stats.oversize.slice(0, 10)) listLine(f.path, ` (${formatSizeOverCap(f.bytes, f.capBytes)})`);
      if (n > 10) console.log(`  ${c.dim(`  … and ${n - 10} more`)}`);
      // The cap is a resource guard, not a judgement — the same bytes under it
      // produce a finding, so an 11 MB config with a key on line 1 scanned to
      // zero and exited 0 before this was reported (#120).
      console.log(`  ${c.dim('The cap bounds memory use; it says nothing about the contents.')}`);
      console.log(`  ${c.cyan('Verify:')} head -c 4096 ${operand(stats.oversize.slice(0, 10).map((f) => f.path))}`);
      console.log(`  ${c.cyan('Fix:')}    npx secretless-ai scan ${operand(['.'])} --max-file-size ${Math.ceil(stats.oversize[0].bytes / (1024 * 1024)) + 1}mb\n`);
    }
    // #414 — the scanned tree's own ignore file decides what this scan reads
    // of that tree, so a committed `.secretlessignore` holding `*` printed
    // "No hardcoded credentials found." with every path listed only as a
    // declared boundary below. Named, with how many paths it kept out.
    if (stats.ignoreFileExcluded > 0) {
      const n = stats.ignoreFileExcluded;
      console.log(`  ${c.boldYellow(`${n} path${n > 1 ? 's' : ''} excluded by ${shown(IGNORE_FILENAME)}`)}, so not known to be clean.`);
      // Named when the file starts with the header `ignore` writes, so a user
      // who ran it to silence a finding reads why the scan still exits 1.
      const writer = startsWithIgnoreHeader(projectDir) ? ' (written by secretless-ai ignore)' : '';
      console.log(`  ${c.dim(`Its rules come from the tree being scanned${writer}, not from this scanner.`)}`);
      console.log(`  ${c.cyan('Verify:')} cat -v ${operand([IGNORE_FILENAME])}`);
      console.log(`  ${c.cyan('Fix:')}    npx secretless-ai scan ${operand(['.'])} --no-ignore\n`);
    }

    // #124 — a config-format file whose name is not on the built-in list was
    // read by no walk, and a clean scan said nothing: `secrets.json` beside a
    // scanned `config.json`. Named, with the flag that reads them and the
    // command that reads one. A boundary, so it does not change the exit code.
    if (stats.unscannedConfig.count > 0) {
      const n = stats.unscannedConfig.count;
      console.log(`  ${c.boldYellow(`${n} config file${n > 1 ? 's' : ''} not scanned`)}: ${n > 1 ? 'their names are' : 'its name is'} not on the built-in config list, so not known to be clean.`);
      for (const f of stats.unscannedConfig.files.slice(0, 10)) listLine(f);
      if (n > 10) console.log(`  ${c.dim(`  … and ${n - 10} more`)}`);
      console.log(`  ${c.cyan('Fix:')}      npx secretless-ai scan ${operand(['.'])} --include-config`);
      // As in the boundary blocks below: a name that cannot be printed as
      // itself is listed but never offered as the command.
      const one = firstOperand(stats.unscannedConfig.files);
      if (one) console.log(`  ${c.cyan('Scan one:')} npx secretless-ai scan ${one}`);
      console.log();
    }

    // Declared boundaries. Reported in the same place as the gaps above and
    // deliberately NOT in the same class: these do not change the exit code and
    // do not stop the scan reading as clean, because the scanner never claimed
    // to open a `.png` or to walk `node_modules`.
    //
    // A directory is named rather than counted because the count alone is not
    // actionable — an entry a user does not expect skipped is invisible inside
    // a single total. The list is followed by the command that scans one of
    // them, when one is listed whose reason a user can act on (see
    // SCAN_ONE_DIR_REASONS). These are the source walk's
    // boundaries: the key and config walks can still enter a hidden cache or
    // worktree directory listed here, so a finding can come from one, and the
    // reason beside it says whether they do.
    if (stats.skips.dirCount > 0) {
      const n = stats.skips.dirCount;
      console.log(`  ${c.dim(`${n} director${n > 1 ? 'ies' : 'y'} not entered for source files`)}: declared boundaries, not findings.`);
      for (const d of stats.skips.dirs.slice(0, 8)) listLine(d.path, `: ${d.reason}`);
      if (n > 8) console.log(`  ${c.dim(`  … and ${n - 8} more`)}`);
      // The command names the first listed directory whose reason is in
      // SCAN_ONE_DIR_REASONS, and is left out when none is. As for files
      // below: a name that cannot be printed as itself is listed in visible
      // form but never offered as the command.
      const first = firstOperand(stats.skips.dirs.filter(d => SCAN_ONE_DIR_REASONS.has(d.reason)).map(d => d.path));
      if (first) {
        console.log(`  ${c.cyan('Scan one:')} npx secretless-ai scan ${first}`);
      }
      console.log();
    }
    // Files are their own block, not a line inside the directory block. Nested
    // there, a tree with no pruned directory printed nothing about a file it
    // never opened, so a planted AWS key in `notes.txt` read as "No hardcoded
    // credentials found." with no qualification. Naming a file scans it
    // whatever its type, so `Scan one:` names a file, not a flag. A key file
    // the key walk reads is not listed here; one that an ignore or
    // test-file rule keeps from the key walk too is listed with that rule.
    // The heading says "not read for credentials", not "not opened": the scan
    // opens `.secretlessignore`, listed here as an unsupported file type, for
    // its rules.
    //
    // A config file off the built-in list is left out here: the block above
    // names it under a heading that says it is not known to be clean, and
    // listing it again under "declared boundaries" put one file under two
    // headings that disagree. The `--json` lists still carry it in both.
    const notOpened = stats.skips.files.filter(f => f.reason !== SOURCE_SKIP_REASONS.configNotListed);
    const notOpenedCount = stats.skips.fileCount - stats.unscannedConfig.count;
    if (notOpenedCount > 0) {
      const n = notOpenedCount;
      console.log(`  ${c.dim(`${n} file${n > 1 ? 's' : ''} not read for credentials`)}: declared boundaries, not findings.`);
      // These are sampled apart from the config files left out above, so the
      // sample names the first eight of them however many config files sort
      // ahead. With one sample for both, twenty config files filled it and
      // this heading printed with no name under it and no `Scan one:` line.
      const listed = notOpened.slice(0, 8);
      for (const f of listed) listLine(f.path, `: ${f.reason}`);
      if (n > listed.length) console.log(`  ${c.dim(`  … and ${n - listed.length} more`)}`);
      // The command names the first listed file that is neither in
      // SCAN_ONE_FILE_NAMES_NOT_OFFERED nor an ignore file, and is left out
      // when none is. A name that cannot be printed as itself cannot be
      // copied as it reads, so it is listed but never offered as the command.
      const first = firstOperand(notOpened.filter(f => offeredAsScanOneFile(f.path)).map(f => f.path));
      if (first) {
        console.log(`  ${c.cyan('Scan one:')} npx secretless-ai scan ${first}`);
      }
      console.log();
    }
  };
  // An out-of-root link is a reported boundary, not a gap in what we claimed to
  // cover, so it does not make the result non-clean. A file skipped for size
  // IS such a gap: we said we scan config files, and did not scan that one.
  // So is a path the scanned tree's own ignore file excluded (#414).
  const anyCoverageGap = () => stats.truncated || stats.unreadable.length > 0 || stats.oversize.length > 0
    || stats.ignoreFileExcluded > 0;

  // When everything (or a real subset) was hidden as a placeholder, say so and
  // point at the flag that reveals them. A silent "No credentials found" makes a
  // user who tested with obvious placeholder values think the scanner is broken,
  // and silently dropping a real-looking value whose host is `example.com` is the
  // over-suppression the audit flagged. The hint is suppressed once the user is
  // already showing placeholders.
  const placeholderHint = () => {
    if (stats.placeholdersSuppressed > 0 && !options?.showPlaceholders) {
      const n = stats.placeholdersSuppressed;
      console.log(`  ${c.dim(`${n} value${n > 1 ? 's' : ''} looked like a placeholder and ${n > 1 ? 'were' : 'was'} hidden.`)}`);
      console.log(`  ${c.dim('See them: npx secretless-ai scan --show-placeholders')}\n`);
    }
  };

  // Same disclosure for the --min-confidence filter. Without it, a threshold
  // that hid every match printed "No hardcoded credentials found." over a repo
  // holding a credential (#125).
  const confidenceHint = () => {
    if (stats.confidenceSuppressed > 0) {
      const n = stats.confidenceSuppressed;
      console.log(`  ${c.dim(`${n} match${n > 1 ? 'es' : ''} scored below --min-confidence ${minConfidence} and ${n > 1 ? 'were' : 'was'} hidden.`)}`);
      console.log(`  ${c.dim(`See ${n > 1 ? 'them' : 'it'}: npx secretless-ai scan ${operand(['.'])}`)}\n`);
    }
  };

  if (findings.length === 0) {
    if (anyCoverageGap()) {
      // Deliberately NOT "No hardcoded credentials found" — nothing was found in
      // the part we reached, which is a different claim.
      console.log('  No credentials found in the files scanned.\n');
      coverageWarnings();
      placeholderHint();
      confidenceHint();
      return 1;
    }
    // With matches filtered out, "no credentials" is not the claim we can make;
    // "none at or above the threshold you set" is.
    console.log(stats.confidenceSuppressed > 0
      ? `  No credentials found at or above confidence ${minConfidence}.\n`
      : '  No hardcoded credentials found.\n');
    // Still report a boundary we chose not to cross. The result IS clean for the
    // tree we claimed to scan, so this stays exit 0 — but a link we declined to
    // follow must be visible, or declining becomes its own silent gap.
    coverageWarnings();
    placeholderHint();
    confidenceHint();
    console.log('  Verify keys are working: npx secretless-ai verify\n');
    return 0;
  }

  const initNext = await initIsNextStep(projectDir);
  const validity = await validityOf(findings);

  // The path a `Verify:` command re-scans, runnable from the shell's cwd.
  // A file target's findings are all in that file, and a home-directory
  // config file is reported by its `~/` label, which the shell expands.
  const targetIsFile = (() => {
    try { return nodeFs.statSync(projectDir).isFile(); } catch { return false; }
  })();
  const verifyOperand = (file: string): string => {
    if (targetIsFile) return operand(['.']);
    if (file.startsWith('~/')) {
      const rest = file.slice(2);
      return hasDisplayHazard(rest) ? '<path>' : `~/${shellQuote(rest)}`;
    }
    return operand([file]);
  };
  // The path a finding is listed under, from the shell's cwd: the scan reports
  // it from the scan root, so `scan test` listed `fixtures.ts:1` for a file at
  // `test/fixtures.ts`. A file target's path is already from cwd, and a
  // home-directory config file keeps its `~/` label.
  const findingPath = (file: string): string => (
    targetIsFile || file.startsWith('~/') ? file : withSlashSeparators(fromCwd(file))
  );

  // --explain: the detailed per-finding view. Built from the scan alone, so it
  // does not depend on the NanoMind engine or its model.
  if (options?.explain) {
    const code = await runScanWithExplanations(findings, verifyOperand, initNext, validity, findingPath);
    coverageWarnings();
    placeholderHint();
    confidenceHint();
    return code;
  }

  printFindings(findings, initNext, verifyOperand, validity, findingPath);
  coverageWarnings();
  placeholderHint();
  confidenceHint();
  return 1;
}

/**
 * The colour of a validity state follows what it means for triage: a live
 * credential is the one to act on first, a rejected one is the least urgent,
 * and an unknown answer is a question still open.
 */
function validityColor(state: ValidityState): (s: string) => string {
  if (state === 'live') return c.brightRed;
  if (state === 'rejected') return c.green;
  if (state === 'unknown') return c.yellow;
  return c.dim;
}

/** `Validity: 1 live, 2 not checked (asked api.github.com)` for the findings header. */
function validitySummaryLine(validity: Map<ScanFinding, ValidityResult>): string {
  const s = summarizeValidity(validity.values());
  const parts = (['live', 'rejected', 'unknown', 'unchecked'] as const)
    .filter((state) => s[state] > 0)
    .map((state) => validityColor(state)(`${s[state]} ${stateLabel(state)}`));
  const asked = s.hosts.length > 0 ? c.dim(` (asked ${s.hosts.join(', ')})`) : '';
  return `  ${c.cyan('Validity:')} ${parts.join(', ')}${asked}`;
}

/**
 * The command that shows a finding is gone once fixed: the finding is gone
 * when the value is. A file flagged for existing is checked by listing it,
 * under the path reported: its severity and confidence do not depend on the
 * path. Otherwise the path re-scanned is the one the finding was scored for.
 */
function verifyCommand(finding: ScanFinding, verifyOperand: (file: string) => string): string {
  return PRESENCE_FINDINGS.has(finding.patternId)
    ? `ls -l ${verifyOperand(finding.file)}`
    : `npx secretless-ai scan ${verifyOperand(scoredPathOf(finding) ?? finding.file)}`;
}

/**
 * The line above the findings. It counts every finding, so it agrees with the
 * total the findings list and summary give: with 3 critical of 7 it said
 * `3 critical credentials exposed` over 7 findings (#410). When only some are
 * critical, the critical count follows the total and is labelled as such.
 */
export function headlineText(total: number, critical: number): string {
  const credentials = `credential${total === 1 ? '' : 's'}`;
  if (critical > 0 && critical === total) return `${total} critical ${credentials} exposed`;
  if (critical > 0) return `${total} ${credentials} found, ${critical} critical`;
  return `${total} ${credentials} found`;
}

function printFindings(
  findings: ReturnType<typeof scan>,
  initNext: boolean,
  verifyOperand: (file: string) => string,
  validity: Map<ScanFinding, ValidityResult> | null = null,
  findingPath: (file: string) => string = (file) => file,
): void {
  const critCount = findings.filter(f => f.severity === 'critical').length;
  const highCount = findings.length - critCount;

  const headline = headlineText(findings.length, critCount);
  console.log(`  ${critCount > 0 ? c.boldRed(headline) : c.boldYellow(headline)}`);

  console.log(divider('Findings'));

  const summaryParts: string[] = [];
  if (critCount > 0) summaryParts.push(c.brightRed(`${critCount} critical`));
  if (highCount > 0) summaryParts.push(c.yellow(`${highCount} high`));
  console.log(`  ${summaryParts.join('  ')}`);
  if (validity) console.log(validitySummaryLine(validity));

  for (const finding of findings) {
    const sevColor = finding.severity === 'critical' ? c.brightRed : c.yellow;
    const sevLabel = finding.severity === 'critical' ? 'CRITICAL' : 'HIGH';
    // Confidence rendering: `confidence: high (0.92)`. Tier colour mirrors the
    // severity colour ramp \u2014 high green, medium yellow, low dim \u2014 so a low-
    // confidence high-severity finding still looks lower than a high-
    // confidence one without the user squinting at the number.
    const tierColor = finding.confidenceTier === 'high'
      ? c.green
      : finding.confidenceTier === 'medium'
        ? c.yellow
        : c.dim;
    const fixtureSuffix = finding.looksLikeFixture
      ? c.dim(' (looks like a test fixture)')
      : '';
    console.log();
    console.log(`  ${sevColor('\u2502')} ${c.bold(sevLabel)}  ${c.boldWhite(finding.patternName)}`);
    // The name and the excerpt come from the scanned repository. Escaped at
    // the print, after detection and redaction, so neither can split the line
    // or send the terminal a control sequence.
    console.log(`  ${sevColor('\u2502')} ${c.dim(`${escapePathForDisplay(findingPath(finding.file))}:${finding.line}`)}${fixtureSuffix}`);
    if (finding.aliases?.length) {
      console.log(`  ${sevColor('\u2502')} ${c.dim(`Also linked as: ${aliasesText(finding.aliases)}`)}`);
    }
    if (finding.realPath) {
      console.log(`  ${sevColor('\u2502')} ${c.dim(`Links to: ${escapePathForDisplay(finding.realPath)} (outside the scan root)`)}`);
    }
    console.log(`  ${sevColor('\u2502')} ${escapeForDisplay(finding.preview)}`);
    console.log(`  ${sevColor('\u2502')} ${c.cyan('Confidence:')} ${tierColor(`${finding.confidenceTier} (${finding.confidence.toFixed(2)})`)}`);
    // What the issuing host answered, under --check-validity only. The detail
    // is built from the host name and the status, never from the value.
    const answer = validity?.get(finding);
    if (answer) {
      console.log(`  ${sevColor('\u2502')} ${c.cyan('Validity:')} ${validityColor(answer.state)(stateLabel(answer.state))} ${c.dim(`(${answer.detail})`)}`);
    }
    if (finding.fix) {
      console.log(`  ${sevColor('\u2502')} ${c.cyan('Fix:')} ${finding.fix}`);
    }
    console.log(`  ${sevColor('\u2502')} ${c.cyan('Verify:')} ${verifyCommand(finding, verifyOperand)}`);
  }

  console.log(divider('Next Steps'));
  // A literal secret in an MCP server's env: `init` leaves an MCP config as it
  // is, so its step is the fix `mcp-status` gives, once per distinct fix.
  mcpEnvSteps(findings).forEach((step, i) => {
    console.log(`  ${i === 0 ? c.cyan('MCP env secrets:') : '                '}    ${step}`);
  });
  // Only where running `init` would change something (`initIsNextStep`), and
  // for a finding other than those.
  if (initNext && initIsStepFor(findings)) console.log(`  ${c.cyan('Protect now:')}        npx secretless-ai init`);
  console.log(`  ${c.cyan('Full security scan:')} npx hackmyagent secure`);
  console.log();
}

/** The distinct fixes of the `mcp-env-secret` findings, in the order the findings are listed. */
function mcpEnvSteps(findings: readonly ScanFinding[]): string[] {
  return [...new Set(findings.filter(f => f.patternId === MCP_ENV_SECRET_ID).map(f => f.fix))];
}

/** Whether any finding is one `init` is a step for: any but a literal secret in an MCP server's env. */
function initIsStepFor(findings: readonly ScanFinding[]): boolean {
  return findings.some(f => f.patternId !== MCP_ENV_SECRET_ID);
}

/** How many of a finding's `aliases` the text report names. */
const ALIASES_SHOWN = 3;

/**
 * The other paths a finding was found under, each through a symbolic link, as
 * the text report gives them: the first ALIASES_SHOWN, then how many more,
 * which `--json` lists in full under `aliases`.
 */
function aliasesText(aliases: readonly string[]): string {
  const named = aliases.slice(0, ALIASES_SHOWN).map(p => escapePathForDisplay(p)).join(', ');
  const more = aliases.length - ALIASES_SHOWN;
  return more > 0 ? `${named} and ${more} more` : named;
}

/** Findings whose file's presence is the finding: no pattern, no score inputs. */
const PRESENCE_FINDINGS = new Set(['secretless-bundle', 'pkcs12-keystore']);

/** Why a path scored what it did, by the rule `classifyPath` matched. */
const PATH_KIND_REASONS: Record<PathKind, { label: string; reason: string }> = {
  fixture: { label: 'test, fixture or example path', reason: 'a credential here is usually a demo value' },
  docs: { label: 'documentation file', reason: 'a credential here is usually an example' },
  config: { label: 'env or config file', reason: 'live credentials are usually kept here' },
  source: { label: 'source file', reason: 'no test, fixture, docs or config marker in its path' },
};

const REGEX_DISPLAY_MAX = 72;

function explainPattern(finding: ScanFinding): string {
  if (PRESENCE_FINDINGS.has(finding.patternId)) {
    return `${finding.patternId}, matched by file type, not content`;
  }
  if (finding.patternId === MCP_ENV_SECRET_ID) {
    return `${finding.patternId}, a literal value under a secret's name in an MCP server's env, not a value format`;
  }
  const pattern = CREDENTIAL_PATTERNS.find(p => p.id === finding.patternId);
  if (!pattern) return finding.patternId;
  const src = pattern.regex.source;
  const shown = src.length > REGEX_DISPLAY_MAX ? `/${src.slice(0, REGEX_DISPLAY_MAX)}…` : `/${src}/`;
  return `${pattern.id}, matching ${shown}`;
}

function explainConfidence(finding: ScanFinding): string {
  const head = `${finding.confidenceTier} (${finding.confidence.toFixed(2)})`;
  const f = finding.confidenceFactors;
  if (!f) {
    return PRESENCE_FINDINGS.has(finding.patternId)
      ? `${head}, fixed: the file's presence is the finding`
      : head;
  }
  const parts = `pattern ${f.patternScore.toFixed(2)}, entropy ${f.entropyScore.toFixed(2)}, length ${f.lengthScore.toFixed(2)}, path ${f.pathScore.toFixed(2)}`;
  return f.raisedToHigh
    ? `${head} from ${parts}; raised to high: the pattern's fixed structure is conclusive`
    : `${head} from ${parts}`;
}

/** The engine notice for `SECRETLESS_NANOMIND_EXPLAIN=1`, naming what is missing. */
function engineUnavailableLines(reason: EngineUnavailableReason | null): string[] {
  const head = '  Generated context (SECRETLESS_NANOMIND_EXPLAIN=1) is not shown:';
  const tail = '  The detailed view below does not use the engine.\n';
  if (reason?.kind === 'not-installed') {
    return [`${head} @nanomind/engine is not installed.`, '  Install: npm install @nanomind/engine', tail];
  }
  const missing = reason?.kind === 'no-model' ? reason.missing : [];
  return [
    `${head} @nanomind/engine is installed, but its local model is missing.`,
    ...missing.map(p => `    Not found: ${escapePathForDisplay(p)}`),
    tail,
  ];
}

async function runScanWithExplanations(
  findings: ReturnType<typeof scan>,
  verifyOperand: (file: string) => string,
  initNext: boolean,
  validity: Map<ScanFinding, ValidityResult> | null = null,
  findingPath: (file: string) => string = (file) => file,
): Promise<number> {
  // Generated context is opt-in (see below), so the engine is consulted only
  // when it was asked for. Not finding it costs that note, never the view.
  const generate = process.env.SECRETLESS_NANOMIND_EXPLAIN === '1';
  const engineReady = generate && await isEngineAvailable();
  if (generate && !engineReady) {
    for (const line of engineUnavailableLines(engineUnavailableReason())) console.log(line);
  }

  console.log(`  Found ${findings.length} credential(s):\n`);
  console.log('  AI coding tools (Claude Code, Cursor, Copilot) can read .env files in their');
  console.log('  context window, exposing credentials to the LLM provider.\n');
  const pct = (w: number) => `${Math.round(w * 100)}%`;
  const w = CONFIDENCE_WEIGHTS;
  console.log(`  Confidence weighs the pattern ${pct(w.pattern)}, the value's entropy ${pct(w.entropy)},`);
  console.log(`  its length ${pct(w.length)} and the file's path ${pct(w.path)}.\n`);

  for (const finding of findings) {
    const severity = finding.severity === 'critical' ? 'CRIT' : 'HIGH';
    const fixtureSuffix = finding.looksLikeFixture ? ' (looks like a test fixture)' : '';
    console.log(`  [${severity}] ${finding.patternName}`);
    console.log(`         ${escapePathForDisplay(findingPath(finding.file))}:${finding.line}${fixtureSuffix}`);
    if (finding.aliases?.length) console.log(`         Also linked as: ${aliasesText(finding.aliases)}`);
    if (finding.realPath) console.log(`         Links to: ${escapePathForDisplay(finding.realPath)} (outside the scan root)`);
    console.log(`         ${escapeForDisplay(finding.preview)}`);
    console.log(`         Pattern: ${explainPattern(finding)}`);
    console.log(`         Confidence: ${explainConfidence(finding)}`);
    // A finding reported under the path with no link in it can carry the
    // score of a link path that ranked above that path (#398): the Path line
    // then names the link path, and Verify scans it (#486).
    const scoredPath = scoredPathOf(finding);
    if (finding.confidenceFactors?.pathKind) {
      const { pathScore, pathKind } = finding.confidenceFactors;
      const { label, reason } = PATH_KIND_REASONS[pathKind];
      const scoredFor = scoredPath === undefined ? '' : ` for ${escapePathForDisplay(scoredPath)}`;
      console.log(`         Path: ${label} (${pathScore.toFixed(2)})${scoredFor}: ${reason}`);
    }
    // What the issuing host answered, under --check-validity only.
    const answer = validity?.get(finding);
    if (answer) {
      console.log(`         Validity: ${stateLabel(answer.state)} (${answer.detail})`);
    }

    // The deterministic fix ALWAYS prints. Generated text may only appear
    // alongside it, explicitly labelled, never in place of it — substituting
    // model output for the verified remediation left findings with no fix at
    // all and presented echoed prompt text as the tool's own guidance.
    if (finding.fix) {
      console.log(`         Fix: ${finding.fix}`);
    }
    console.log(`         Verify: ${verifyCommand(finding, verifyOperand)}`);
    // Generated context is OFF by default. Measured over 30 runs against the
    // local engine (2026-08-06): 30/30 produced text, 0/30 produced a usable
    // explanation. What survived validation was instruction-tuning noise
    // ("Your answer must contain exactly 3 bullet points"); what validation
    // caught included confident and WRONG security claims — a leaked OpenAI key
    // described as "vulnerable to brute-force attacks" and as letting an
    // attacker "inject malicious code into the client".
    //
    // A wrong security claim from a security tool is worse than no claim, and a
    // label does not make it true. Kept behind an opt-in so the path stays
    // exercised and can be re-enabled when a model earns it.
    if (engineReady) {
      const explanation = await explainFinding(finding.patternName, finding.patternId, finding.file);
      // Generated from the finding's file name, so it can carry that name's
      // bytes. Printed line by line under this block's own indent.
      if (explanation) {
        const [head, ...rest] = excerptLinesForDisplay(explanation);
        console.log(`         Context (generated, unverified): ${head}`);
        for (const line of rest) console.log(`         ${line}`);
      }
    }
    console.log();
  }

  for (const step of mcpEnvSteps(findings)) console.log(`  MCP env secrets: ${step}`);
  if (initNext && initIsStepFor(findings)) console.log(`  Run \`npx secretless-ai init\` to add protections.`);
  console.log('  For a full security scan: npx hackmyagent secure\n');
  return findings.length > 0 ? 1 : 0;
}

/**
 * Whether `init` is a next step for the project a scan covered, by the rule
 * `status` uses for its own `init` advice: false where the Claude Code hook
 * enforces protection, true where nothing is set up or only a guard script no
 * settings file runs is on disk. A project set up through instruction or
 * ignore files gets it only where `init` sets up Claude Code, which adds the
 * hook; for the other tools those files are as far as `init` goes. A file
 * target is read as the directory holding it. Read without a second scan.
 * When the check fails, the step is shown.
 */
async function initIsNextStep(scanTarget: string): Promise<boolean> {
  const nodeFs = require('fs') as typeof import('fs');
  try {
    const dir = nodeFs.statSync(scanTarget).isFile() ? path.dirname(scanTarget) : scanTarget;
    const p = await protection(dir);
    if (p.enforcement === 'hook') return false;
    if (p.enforcement === 'none') return true;
    return p.detectedTools.length === 0 || p.detectedTools.includes('claude-code');
  } catch {
    return true;
  }
}

/**
 * @internal The widest `status` row, glyph and label, whose `→ command` is
 * printed on the same line, in a column padded to the widest such row.
 */
export const STATUS_ALIGN_MAX = 100;

// `status` and `verify` refuse a target directory that does not exist, with the
// same message and exit code as `scan` (`refuseMissingTarget`). They used to
// answer anyway: a typo in a CI path produced a clean verdict and exit 0 over a
// directory nobody read (#125). Errors go to stderr, so `status --json` keeps
// stdout empty.

export async function runStatus(projectDir: string, options?: { json?: boolean }): Promise<number> {
  if (refuseMissingTarget(projectDir, 'status')) return 1;
  const s = await status(projectDir);
  const session = getSessionStatus();
  const brokerStatus = getDaemonStatus();
  const brokerInstalled = isDaemonInstalled();
  const tp = s.transcriptProtection;
  const user = s.userSettings;
  // The config can name a backend this version does not implement. It is
  // shown as that, `backend: <name> (unsupported by <version>)`, and never as
  // the default it is not (#182).
  const unsupported = unsupportedBackend();
  const configured = readConfiguredBackend();
  const configuredBackend: SelectableBackendType | undefined = configured.kind === 'supported' ? configured.type : undefined;
  // Session warmth only matters for backends that trigger OS auth prompts, and
  // that is a property of the EFFECTIVE backend: `local` upgrades to the
  // platform keychain, which prompts.
  const effectiveBackend = unsupported ? describeUnsupportedBackend(unsupported) : effectiveBackendName(resolveBackendType());
  const sessionRelevant = !unsupported && (effectiveBackend.startsWith('keychain') || effectiveBackend === '1password');
  // Which GCP project names resolve from in this directory, and why (#177).
  // File reads only: status makes no request to GCP.
  const gcpProject = effectiveBackend === 'gcp-sm' ? resolveGcpProject({ projectDir }) : undefined;
  // The profile, backend, project and identity a command here uses, and the
  // source of each (#181). Names only, never a value.
  const resolved = resolveSettings(projectDir);

  // Build observation rows. Each row: glyph + label + optional → command.
  // Satisfied observations use ✓; needs-action use ⚠. Every ⚠ ends in a
  // runnable verb so the user has no dead end (CISO Rule 11). `detail` is a
  // path the row names, printed on a line of its own under it.
  type Row = { glyph: '✓' | '⚠'; label: string; action?: string; detail?: string };
  const rows: Row[] = [];
  const addRow = (row: Row): void => { rows[rows.length] = row; };

  // `init` sets up Claude Code where it detects it, or where it detects no AI
  // tool at all. In a project set up for another tool only, `init` installs
  // neither hook, so a row naming it as the fix would leave the row as it is.
  const initSetsUpClaudeCode = s.detectedTools.length === 0 || s.detectedTools.includes('claude-code');
  const claudeCodeInit = initSetsUpClaudeCode
    ? 'secretless-ai init'
    : 'for Claude Code: mkdir -p .claude && secretless-ai init';

  // A generated script that a settings file runs, compared with the one this
  // version writes. The guard decides what a tool call may read and one
  // inserted line can make it allow everything, so its ✓ rests on the bytes,
  // not on the file being there. `init` run where the script lives writes it
  // again and keeps a copy of what it replaces.
  const scriptShown = (file: string | undefined): string => {
    if (!file) return '';
    const rel = path.relative(path.resolve(projectDir), file);
    return escapePathForDisplay(rel && !rel.startsWith('..') && !path.isAbsolute(rel) ? rel : homeForm(file));
  };
  const scriptFix = (file: string | undefined): string => {
    const setUpIn = file ? path.resolve(file, '..', '..', '..') : '';
    return setUpIn !== path.resolve(projectDir) && setUpIn === path.resolve(os.homedir())
      ? 'secretless-ai init ~'
      : claudeCodeInit;
  };
  const guardScriptRow = (script: HookScript): Row => (script.state === 'differs'
    ? {
      glyph: '⚠',
      label: `Claude Code guard script differs from the one secretless-ai ${VERSION} writes: ${scriptShown(script.file)}`,
      action: scriptFix(script.file),
    }
    : {
      glyph: '⚠',
      label: `Claude Code guard script could not be compared: ${escapeForDisplay(script.reason ?? 'it could not be read')}`,
      action: scriptFix(script.file),
    });

  // Protection / hook.
  //
  // The guard script on disk is inert until settings.json wires it into
  // PreToolUse. When settings.json does not parse we cannot read that wiring,
  // and `hookInstalled` alone only says the script file exists — so a ✓ here
  // would be a green claim about something never verified.
  if (s.settingsUnreadable) {
    addRow({
      glyph: '⚠',
      label: `${s.settingsUnreadable.path} does not parse — deny patterns and hook wiring cannot be read`,
      action: `node -e 'JSON.parse(require("fs").readFileSync("${s.settingsUnreadable.path}","utf8"))'`,
    });
  } else if (s.settingsAmbiguous) {
    // Ahead of the hookInstalled branch on purpose: the file's authorization
    // content cannot be read as written, so no row about it renders green.
    // Claude Code, not this tool, is what enforces these patterns — the loss is
    // real and it happened there; our defect was reporting fine over it.
    addRow({
      glyph: '⚠',
      label: `${s.settingsAmbiguous.path} ${s.settingsAmbiguous.reason} — the deny patterns cannot be read as configured`,
      // NOT a grep and NOT `node -e JSON.parse`: both exit 0 on a duplicate and
      // print nothing, and an escape-spelled or case-variant collision survives
      // a grep and a diff review. Re-running status is what actually re-checks.
      action: 'delete the repeated key, then re-run: secretless-ai status',
    });
  } else if (s.hookWired && s.guardScript === 'current') {
    const denyText = (s.denyRuleCount ?? 0) > 0 ? ` — ${s.denyRuleCount} deny pattern${s.denyRuleCount === 1 ? '' : 's'}` : '';
    addRow({ glyph: '✓', label: `Claude Code hook installed (.claude/settings.json${denyText})` });
  } else if (s.hookWired) {
    addRow(guardScriptRow(s.hookScripts.guard));
  } else if (user?.coversProject && user.guardReachable && user.guardScript === 'current') {
    const denyText = (user.denyRuleCount ?? 0) > 0 ? ` — ${user.denyRuleCount} deny pattern${user.denyRuleCount === 1 ? '' : 's'}` : '';
    addRow({ glyph: '✓', label: `Claude Code hook installed at user level (${user.path}${denyText})` });
  } else if (user?.coversProject && user.guardReachable && s.hookScripts.userGuard) {
    addRow(guardScriptRow(s.hookScripts.userGuard));
  } else if (s.hookInstalled) {
    // The script is on disk and no settings file runs it, so Claude Code never
    // calls it. `init` adds the PreToolUse entry back to the file it reads.
    const denyText = (s.denyRuleCount ?? 0) > 0 ? `; ${s.denyRuleCount} deny pattern${s.denyRuleCount === 1 ? '' : 's'} apply` : '';
    addRow({
      glyph: '⚠',
      label: `Claude Code guard script not run: .claude/settings.json does not run it${denyText}`,
      action: claudeCodeInit,
    });
  } else if (user?.guardWired && !user.guardReachable) {
    // `init` run from the home directory wires the guard as
    // "$CLAUDE_PROJECT_DIR"/.claude/hooks/secretless-guard.sh, which from the
    // user-level file resolves to THIS project — where there is no script.
    addRow({
      glyph: '⚠',
      label: `Claude Code hook not installed in this project (${user.path} expects it here)`,
      action: claudeCodeInit,
    });
  } else {
    addRow({ glyph: '⚠', label: 'Claude Code hook not installed', action: claudeCodeInit });
  }

  // User-level settings, when this project has no guard of its own. Claude
  // Code applies their deny patterns in every project, so they are what is
  // enforced here; a file that cannot be read as written gets no green row.
  if (user && !s.hookWired && !s.settingsUnreadable) {
    if (user.unreadable) {
      addRow({
        glyph: '⚠',
        label: `${user.path} does not parse — user-level deny patterns and hooks cannot be read`,
        action: `node -e 'JSON.parse(require("fs").readFileSync(require("os").homedir()+"/.claude/settings.json","utf8"))'`,
      });
    } else if (user.ambiguous) {
      addRow({
        glyph: '⚠',
        label: `${user.path} ${user.ambiguous.reason} — the user-level deny patterns cannot be read as configured`,
        action: 'delete the repeated key, then re-run: secretless-ai status',
      });
    } else if (user.coversProject && !user.guardReachable) {
      addRow({ glyph: '✓', label: `User-level deny patterns apply (${user.path} — ${user.denyRuleCount} deny pattern${user.denyRuleCount === 1 ? '' : 's'})` });
    }
  }

  // Output check (PostToolUse). It carries the credential patterns of the
  // version that wrote it, and a later version's patterns reach it only when
  // `init` runs again, so a copy that differs is named, never a ✓.
  const outputCheck = s.hookScripts.outputCheck;
  if (outputCheck.state === 'current') {
    addRow({
      glyph: '✓',
      label: outputCheck.scope === 'user'
        ? `Output check hook installed at user level (${USER_SETTINGS_PATH}, PostToolUse)`
        : 'Output check hook installed (PostToolUse)',
    });
  } else if (outputCheck.state === 'differs') {
    addRow({
      glyph: '⚠',
      label: `Output check hook differs from the one secretless-ai ${VERSION} writes (its credential patterns may be out of date): ${scriptShown(outputCheck.file)}`,
      action: scriptFix(outputCheck.file),
    });
  } else if (outputCheck.state === 'unreadable') {
    addRow({
      glyph: '⚠',
      label: `Output check hook could not be compared: ${escapeForDisplay(outputCheck.reason ?? 'it could not be read')}`,
      action: scriptFix(outputCheck.file),
    });
  } else {
    addRow({ glyph: '⚠', label: 'Output check hook not installed', action: claudeCodeInit });
  }

  // Stop hook (transcript redaction). A hook whose node or CLI file is gone
  // runs nothing, so it is a warning row, never a ✓: re-running `init` where
  // that settings file lives writes it for the copy that runs then.
  if (tp.stopHookInstalled && tp.stopHookTargetMissing !== null) {
    const missing = escapePathForDisplay(tp.stopHookTargetMissing);
    addRow(tp.stopHookScope === 'user'
      ? {
        glyph: '⚠',
        label: `Stop hook installed at user level (${USER_SETTINGS_PATH}), target missing (transcripts unredacted)`,
        detail: missing,
        action: `${CLI} init ~`,
      }
      : { glyph: '⚠', label: 'Stop hook installed, target missing (transcripts unredacted)', detail: missing, action: `${CLI} init` });
  } else if (tp.stopHookInstalled && tp.stopHookScope === 'user') {
    addRow({ glyph: '✓', label: `Stop hook installed at user level (${USER_SETTINGS_PATH}, transcript redaction)` });
  } else if (tp.stopHookInstalled) {
    addRow({ glyph: '✓', label: 'Stop hook installed (transcript redaction)' });
  } else {
    addRow({ glyph: '⚠', label: 'Stop hook not installed (transcripts unredacted)', action: claudeCodeInit });
  }

  // Prompt check (#237): the one control that acts before a value is sent.
  // As for the Stop hook, a check whose node or CLI file is gone refuses
  // nothing, so it is a warning row, never a ✓.
  //
  // What then becomes of a credential in a prompt is said from what runs
  // here: a Stop hook that reaches its target, or the watcher, redacts the
  // transcript it is written to, and with neither nothing does. The row said
  // `then redacted` beside a Stop hook whose target was missing and a
  // watcher that was not running.
  const transcriptRedacted = (tp.stopHookInstalled && tp.stopHookTargetMissing === null) || tp.watcherRunning;
  const unrefused = transcriptRedacted
    ? 'a credential in a prompt is sent, then redacted'
    : 'a credential in a prompt is sent and is not redacted';
  if (tp.promptCheckInstalled && tp.promptCheckTargetMissing !== null) {
    const missing = escapePathForDisplay(tp.promptCheckTargetMissing);
    addRow(tp.promptCheckScope === 'user'
      ? {
        glyph: '⚠',
        label: `Prompt check installed at user level (${USER_SETTINGS_PATH}), target missing (${unrefused})`,
        detail: missing,
        action: `${CLI} init ~`,
      }
      : { glyph: '⚠', label: `Prompt check installed, target missing (${unrefused})`, detail: missing, action: `${CLI} init` });
  } else if (tp.promptCheckInstalled && tp.promptCheckScope === 'user') {
    addRow({ glyph: '✓', label: `Prompt check installed at user level (${USER_SETTINGS_PATH}, a credential in a prompt is refused before it is sent)` });
  } else if (tp.promptCheckInstalled) {
    addRow({ glyph: '✓', label: 'Prompt check installed (a credential in a prompt is refused before it is sent)' });
  } else {
    addRow({ glyph: '⚠', label: `Prompt check not installed (${unrefused})`, action: claudeCodeInit });
  }

  // Configured tools. An ignore file is a list the tool reads and an
  // instruction file is advice; neither is enforced, and each row says so.
  const instructionTools = s.configuredTools.filter(t => !s.ignoreFileTools.includes(t));
  if (s.ignoreFileTools.length > 0) {
    addRow({ glyph: '✓', label: `Ignore file: ${s.ignoreFileTools.map(toolDisplayName).join(', ')} (${AIDER_IGNORE_FILE.path}, no hook enforces it)` });
  }
  if (instructionTools.length > 0) {
    addRow({ glyph: '✓', label: `Tool instructions: ${instructionTools.map(toolDisplayName).join(', ')} (advisory, not enforced)` });
  }

  // Secrets in the project scan. The scan covers the file types it knows, not
  // every config file: a key in values.yaml or main.tf is not read, so a clean
  // result is a statement about the scanned files only.
  if (s.secretsFound > 0) {
    addRow({ glyph: '⚠', label: `${s.secretsFound} credential${s.secretsFound === 1 ? '' : 's'} detected in project files`, action: 'secretless-ai scan' });
  } else {
    addRow({ glyph: '✓', label: 'No credentials detected in scanned files' });
  }

  // A backend this version does not implement. Nothing here needs the store,
  // and the observations above and below are all still read; this row says
  // what the store would have answered and could not.
  if (unsupported) {
    addRow({
      glyph: '⚠',
      label: `backend: ${effectiveBackend}`,
      action: 'secretless-ai backend set local',
      detail: `${notReadLine(unsupported, 'secret store not read')}; every secret command refuses it`,
    });
  }

  // GCP project (gcp-sm only). A repository's .secretless may name its own.
  if (gcpProject?.error) {
    addRow({ glyph: '⚠', label: gcpProject.error, action: 'fix that line, then re-run: secretless-ai status' });
  } else if (gcpProject?.projectId) {
    addRow({ glyph: '✓', label: `GCP project ${gcpProject.projectId} (${describeGcpProjectSource(gcpProject)})` });
  } else if (gcpProject) {
    addRow({
      glyph: '⚠',
      label: 'GCP project not set — gcp-sm cannot resolve any name',
      action: `add "${GCP_PROJECT_KEY}: <project-id>" to .secretless, then re-run: secretless-ai status`,
    });
  }

  // Plaintext git credentials in the home directory. Machine-wide, like the
  // broker rows: one row per file or setting, and `doctor` prints the Verify
  // and Fix lines for each. Counts and line numbers only, never a value.
  const gitCredentials = findGitCredentialExposure();
  const gitCredentialFindings = describeExposure(gitCredentials, CLI);
  for (const finding of gitCredentialFindings) {
    addRow({ glyph: '⚠', label: finding.summary, action: 'secretless-ai doctor' });
  }

  // Session warmth (only relevant when a backend that prompts is configured).
  if (sessionRelevant) {
    if (session.warm) {
      addRow({ glyph: '✓', label: `Biometric session warm (expires ${formatRemainingTime(session.remainingSeconds)})` });
    } else if (session.authenticatedAt) {
      addRow({ glyph: '⚠', label: `Biometric session expired (last auth ${session.authenticatedAt})`, action: 'secretless-ai warm' });
    } else {
      addRow({ glyph: '⚠', label: 'Biometric session not initialized', action: 'secretless-ai warm' });
    }
  }

  // Watcher running (transcript file monitoring), and what it covers (#237).
  if (tp.watcherRunning) {
    const home = os.homedir();
    const dirs = tp.watcherDirs.map(d => (d === home || d.startsWith(home + path.sep) ? '~' + d.slice(home.length) : d));
    addRow({ glyph: '✓', label: `Transcript watcher running${dirs.length > 0 ? ` (watching ${dirs.join(', ')})` : ''}` });
  } else {
    addRow({ glyph: '⚠', label: 'Transcript watcher not running', action: 'secretless-ai watch install' });
  }

  // Transcript files + secrets within them.
  //
  // `transcriptFiles` is a DISCOVERY count; `transcriptFilesScanned` is what was
  // actually read. Rendering the first as "N files scanned" turned a three-file
  // sample into a clean verdict over everything — measured on a real machine,
  // "Transcripts clean (8850 files scanned)" alongside `clean --dry-run` finding
  // 882 credentials in 168 of those files. Say what was read, and say what was
  // not, the same way the scan coverage warnings do.
  //
  // With a path not read, the files that were read are not "the most recent",
  // and "Transcripts clean" would cover the one nobody opened.
  const unreadTranscripts = tp.transcriptsNotRead?.length ?? 0;
  const scannedPlural = tp.transcriptFilesScanned === 1 ? '' : 's';
  const sample = unreadTranscripts > 0
    ? `${tp.transcriptFilesScanned} recent transcript${scannedPlural} that ${tp.transcriptFilesScanned === 1 ? 'was' : 'were'} read`
    : `${tp.transcriptFilesScanned} most recent transcript${scannedPlural}`;
  if (tp.transcriptSecretsFound > 0) {
    addRow({ glyph: '⚠', label: `${tp.transcriptSecretsFound} credential${tp.transcriptSecretsFound === 1 ? '' : 's'} in the ${sample}`, action: 'secretless-ai clean' });
  } else if (tp.transcriptFilesScanned > 0 && tp.transcriptFilesScanned < tp.transcriptFiles) {
    addRow({
      glyph: '✓',
      label: `No credentials in the ${sample} (${tp.transcriptFiles} found; the rest were not read)`,
      action: 'secretless-ai clean --dry-run',
    });
  } else if (unreadTranscripts > 0 && tp.transcriptFilesScanned > 0) {
    addRow({ glyph: '✓', label: `No credentials in the ${sample}` });
  } else if (tp.transcriptFilesScanned > 0) {
    addRow({ glyph: '✓', label: `Transcripts clean (${tp.transcriptFilesScanned} file${tp.transcriptFilesScanned === 1 ? '' : 's'} scanned)` });
  }
  if (unreadTranscripts > 0) {
    addRow({
      glyph: '⚠',
      label: `${describeTranscriptsNotRead(unreadTranscripts)}, so not known to be clean`,
      action: 'secretless-ai clean --dry-run',
    });
  }

  // Exposed stored secrets not yet rotated (#236). A redacted transcript does
  // not end an exposure; only a new value at the provider does.
  if (s.exposuresOpen === null) {
    addRow({ glyph: '⚠', label: 'Exposed-secret records could not be read', action: 'secretless-ai secret list --needs-rotation' });
  } else if (s.exposuresOpen > 0) {
    addRow({
      glyph: '⚠',
      label: `${s.exposuresOpen} exposed secret${s.exposuresOpen === 1 ? '' : 's'} not yet rotated`,
      action: 'secretless-ai secret list --needs-rotation',
    });
  }

  // Broker daemon.
  if (brokerStatus) {
    addRow({ glyph: '✓', label: `Broker running (PID ${brokerStatus.pid}, ${formatUptime(brokerStatus.uptimeSeconds)})` });
  } else if (brokerInstalled) {
    addRow({ glyph: '⚠', label: 'Broker daemon not running', action: 'secretless-ai broker start' });
  } else {
    addRow({ glyph: '⚠', label: 'Broker daemon not installed', action: 'secretless-ai install' });
  }

  // Verdict facts — shared by the JSON and human paths so both always agree.
  const warningCount = rows.filter(r => r.glyph === '⚠').length;
  const verdict = !s.isProtected
    ? 'not-protected'
    : warningCount === 0
      ? 'protected-clean'
      : 'protected-warnings';

  // --json: emit a single valid JSON document to stdout and nothing else, so
  // the output is machine-parseable (issue #63 — same contract as `scan --json`).
  // Exit code stays 0 to match the human view; CI consumers gate on
  // `summary.verdict` / `summary.warnings`.
  if (options?.json) {
    console.log(JSON.stringify({
      tool: 'secretless-ai',
      version: VERSION,
      isProtected: s.isProtected,
      // `project` or `user`: which settings scope `isProtected` rests on.
      protectionScope: s.protectionScope,
      // `hook`, `ignore-file`, `advisory` or `none`: the strongest mechanism
      // in place. `isProtected` is false on an instruction file alone, which
      // this field reports as `advisory`. It is true on a guard script no
      // settings file runs, and only this field says nothing enforces that.
      enforcement: s.enforcement,
      // `hookInstalled`: the guard script is on disk. `hookWired`: this
      // project's settings run it. Claude Code runs only the second.
      hookInstalled: s.hookInstalled,
      hookWired: s.hookWired,
      // `guardScript`: the guard script that runs, compared with the one this
      // version writes. `outputCheck`: the PostToolUse output check a settings
      // file runs, compared the same way. Each is `current`, `differs`,
      // `missing` or `unreadable`; only `current` is the script `init` wrote.
      guardScript: s.guardScript,
      outputCheck: s.outputCheck,
      denyRuleCount: s.denyRuleCount,
      // `detectedTools`: found in the project, configured or not.
      // `configuredTools`: configured, by an instruction file or an ignore
      // file. `ignoreFileTools`: the configured tools whose file is an ignore
      // file, which the text output lists apart as `Ignore file:`.
      detectedTools: s.detectedTools,
      configuredTools: s.configuredTools,
      ignoreFileTools: s.ignoreFileTools,
      secretsFound: s.secretsFound,
      // `secretsFound: 0` is a lower bound, not a verdict, when the scan behind
      // it could not read the whole tree. A CI consumer gating on this needs to
      // tell "found nothing" from "could not look".
      scanIncomplete: s.scanIncomplete,
      // Two distinct unknowns, and `denyRuleCount` is NULL for both — a number
      // implies a measurement. `settingsUnreadable`: the file does not parse as
      // a JSON object. `settingsAmbiguous`: it parses, but a repeated member
      // means only the last copy is in effect, so what it configures cannot be
      // read as written. `denyRuleCount: 0` now means measured, and none.
      settingsUnreadable: s.settingsUnreadable ?? null,
      settingsAmbiguous: s.settingsAmbiguous ?? null,
      userSettings: user
        ? { ...user, unreadable: user.unreadable ?? null, ambiguous: user.ambiguous ?? null }
        : null,
      // `stopHookTargetMissing`: the node or CLI file the installed Stop hook
      // names and that is gone, so the hook cleans nothing; null otherwise.
      // `promptCheckTargetMissing`: the same for the prompt check, which then
      // refuses nothing. `transcriptsNotRead`: each transcript path that was
      // not read, with the reason; absent when there is none.
      transcriptProtection: tp,
      // Null when the metadata file could not be read, never 0 (#236).
      exposuresOpen: s.exposuresOpen,
      // Plaintext git credential files and `store` helper settings: paths,
      // line numbers and hosts, never a user or a value. `findings` carries
      // the Verify and Fix lines `doctor` prints for each.
      gitCredentials: { ...gitCredentials, findings: gitCredentialFindings },
      backend: effectiveBackend,
      configuredBackend: unsupported ? unsupported.name : configuredBackend ?? null,
      // Null unless the config names a backend this version does not
      // implement: its name, this version and the first version that does.
      unsupportedBackend: unsupported ? { name: unsupported.name, installed: unsupported.installed, firstSupportedIn: unsupported.firstSupportedIn ?? null } : null,
      // Null unless the backend is gcp-sm. `source` says which rule applied:
      // explicit, manifest, user-config, service-account-key,
      // adc-quota-project or none; `from` says where it was read.
      gcpProject: gcpProject ?? null,
      // The profile, backend, project and identity a command here uses: each
      // a `value`, a `source` (flag, env, manifest, user-config or default)
      // and, where there is one, `from`. Names only, never a value.
      resolved,
      session: { relevant: sessionRelevant, warm: session.warm },
      broker: {
        installed: brokerInstalled,
        running: !!brokerStatus,
        pid: brokerStatus?.pid ?? null,
        uptimeSeconds: brokerStatus?.uptimeSeconds ?? null,
      },
      summary: { warnings: warningCount, verdict },
    }, null, 2));
    // Everything above is still read and printed; a backend this version does
    // not implement is not a pass (#182).
    return unsupported ? 1 : 0;
  }

  console.log('\n  Secretless Status\n');

  // Render the Observations block. We measure the visible width (glyph +
  // label) so the `→ command` column lines up tidily across rows, up to
  // STATUS_ALIGN_MAX. A wider row neither sets the column nor is padded to
  // it: its command goes on a line of its own under it. A missing hook
  // target's path in a label padded every row to over 200 columns; the path
  // is now a `detail` line under its row.
  const headerLine = '──────────────────────────────────────────────────────────';
  console.log(`  ── Resolved ${headerLine.slice(0, 48)}`);
  for (const line of resolvedSettingsLines(resolved)) console.log(`  ${line}`);
  console.log();
  console.log(`  ── Observations ${headerLine.slice(0, Math.max(0, 44))}`);
  let leftWidth = 0;
  for (const row of rows) {
    const visible = row.glyph + ' ' + row.label;
    if (visible.length > leftWidth && visible.length <= STATUS_ALIGN_MAX) leftWidth = visible.length;
  }
  for (const row of rows) {
    const left = `${row.glyph} ${row.label}`;
    const inline = !!row.action && left.length <= STATUS_ALIGN_MAX;
    if (inline) {
      const padded = left.padEnd(leftWidth, ' ');
      console.log(`  ${padded}  → ${row.action}`);
    } else {
      console.log(`  ${left}`);
    }
    if (row.detail) console.log(`    ${row.detail}`);
    if (row.action && !inline) console.log(`    → ${row.action}`);
  }

  // Verdict — reflects warnings (count of ⚠ rows). "Protected" requires a
  // guard hook or deny patterns Claude Code applies here (`enforcement` is
  // `hook`); "Clean" requires zero warnings.
  console.log();
  console.log(`  ── Verdict ${headerLine.slice(0, Math.max(0, 49))}`);
  const attention = warningCount === 0
    ? ''
    : s.secretsFound > 0
      ? ` (${s.secretsFound} unblocked credential${s.secretsFound === 1 ? '' : 's'} need${s.secretsFound === 1 ? 's' : ''} review)`
      : ` (${warningCount} observation${warningCount === 1 ? '' : 's'} need attention)`;
  if (s.enforcement === 'advisory') {
    // Instruction files alone: `isProtected` is false, and this line used to
    // print the same `Protected` a guard hook earns. Nothing enforces an
    // instruction file, so the line names the mode instead.
    console.log(`  Advisory only: instructions for ${instructionTools.map(toolDisplayName).join(', ')}, which nothing enforces${attention}`);
  } else if (!s.isProtected) {
    if (s.settingsUnreadable) {
      // `init` refuses on this project, so sending the user there is a dead
      // end — the same defect as pointing at a command that no-ops for the
      // very state that printed it. Name the blocking step instead.
      console.log(`  Not protected. Fix the JSON in ${s.settingsUnreadable.path}, then run \`secretless-ai init\`.`);
    } else if (!initSetsUpClaudeCode) {
      // `init` writes an instruction or ignore file for these tools, so
      // "to install hooks" would promise something it does not do here.
      console.log(`  Not protected. Run \`secretless-ai init\` to configure ${s.detectedTools.map(toolDisplayName).join(', ')}. Hooks are installed for Claude Code only.`);
    } else {
      console.log('  Not protected. Run `secretless-ai init` to install hooks.');
    }
  } else {
    if (s.enforcement === 'ignore-file') {
      console.log(`  Ignore file only: ${AIDER_IGNORE_FILE.path} for ${s.ignoreFileTools.map(toolDisplayName).join(', ')}, which no hook enforces${attention}`);
    } else if (s.enforcement === 'none') {
      // `isProtected` rests on the guard script being on disk, and no settings
      // file runs it. This line used to print `Protected` for that.
      console.log(`  Not enforced: the guard script is on disk and no settings file runs it. Run \`${claudeCodeInit}\` to wire it${attention}`);
    } else {
      // Say when the protection comes from the user-level file, so a project
      // covered only by it does not read as having an install of its own.
      const scopeText = s.protectionScope === 'user' && user ? ` by user-level settings in ${user.path}` : '';
      console.log(`  Protected${scopeText}${warningCount === 0 ? ' — Clean' : attention}`);
    }
  }

  console.log();
  return unsupported ? 1 : 0;
}

export interface RunVerifyDeps {
  /** How the login keychain is asked in a remote sign-in. Default: this machine's. For DI/testing. */
  remoteKeychain?: RemoteKeychainOptions;
}

/**
 * What `verify` prints of a remote sign-in whose login keychain does not
 * answer: one line saying so, then the cause and the unlock command every
 * command gives for that refusal (keychain-refusal.ts). `verify` reads no
 * stored secret, so nothing it does is refused; it asks the one question
 * `doctor` asks, only in a remote sign-in, and its verdict and exit code stay
 * what they were. Empty when that is not the case.
 */
function remoteKeychainLines(options: RemoteKeychainOptions = {}): string[] {
  const refusal = remoteKeychainRefusal(options);
  if (!refusal) return [];
  return [
    '',
    `  You are ${DOCTOR_REMOTE_KEYCHAIN_TITLE}, so a stored secret cannot be read or written from this shell.`,
    '',
    keychainRefusalAdvice({ remote: true, defaultKeychain: refusal.defaultKeychain, home: options.home }),
  ];
}

export function runVerify(projectDir: string, showAll = false, deps: RunVerifyDeps = {}): number {
  if (refuseMissingTarget(projectDir, 'verify')) return 1;
  console.log(`\n  ${c.boldWhite('Secretless Verify')}\n`);

  // Scope disclosure: verify spans more than the current project — it reads the
  // current shell's env vars (process-global) and your global AI config under
  // ~/.claude, not just files in this directory. State that so a green PASS is
  // never mistaken for "this project only". It reads a fixed list of files,
  // not the project's source, so the files it read are named under it.
  const result = verify(projectDir);
  // A backend this version does not implement: every finding below is still
  // read and listed, the store part says it was not read, and the verdict is
  // never PASS (#182).
  const unsupported = unsupportedBackend();
  console.log(`  ${c.dim('Scope: this project + global AI config (~/.claude) + current-shell env vars')}`);
  console.log(`  ${c.dim(`       ${describeFilesRead(result)}`)}\n`);

  // The profile, backend, project and identity a command here uses, and the
  // source of each (#181). Names only, never a value.
  for (const line of resolvedSettingsLines(resolveSettings(projectDir))) console.log(`  ${c.dim(line)}`);
  console.log();

  // Show env var availability
  const setVars = Object.entries(result.envVars).filter(([, v]) => v);
  const unsetVars = Object.entries(result.envVars).filter(([, v]) => !v);

  if (setVars.length > 0) {
    for (const [name] of setVars) {
      console.log(`  ${c.green('\u2502')} ${c.green('+')} ${name}`);
    }
  }

  if (showAll && unsetVars.length > 0) {
    for (const [name] of unsetVars) {
      console.log(`  ${c.dim('\u2502')} ${c.dim('-')} ${name}`);
    }
  } else if (unsetVars.length > 0) {
    console.log(`  ${c.dim(`  ${unsetVars.length} known env vars not set (use --all to list)`)}`);
  }

  printGcpProjectPerName(projectDir, unsupported);

  // Show context exposure
  if (result.exposedInContext.length > 0) {
    console.log(divider('Exposed in AI Context'));
    for (const exp of result.exposedInContext) {
      console.log(`  ${c.brightRed('\u2502')} ${c.brightRed('!')} ${c.bold(exp.patternName)} ${c.dim(`${exp.file}:${exp.line}`)}`);
    }
  } else {
    console.log(`\n  ${c.green('AI context: clean')} ${c.dim('(no credentials found)')}`);
  }

  // Show transcript exposure (collapsed by pattern name)
  if (result.exposedInTranscripts.length > 0) {
    console.log(divider('Exposed in Transcripts'));
    const grouped = new Map<string, VerifyResult['exposedInTranscripts']>();
    for (const exp of result.exposedInTranscripts) {
      const group = grouped.get(exp.patternName);
      if (group) group.push(exp);
      else grouped.set(exp.patternName, [exp]);
    }
    for (const [patternName, found] of grouped) {
      console.log(`  ${c.yellow('\u2502')} ${c.yellow('!')} ${c.bold(patternName)} ${c.dim(describeTranscriptExposure(found))}`);
    }
  }

  // List the transcripts that were not read, as `clean` lists them.
  const notRead = result.transcriptsNotRead ?? [];
  if (notRead.length > 0) {
    console.log();
    for (const line of transcriptsNotReadLines(notRead)) console.log(line);
  }

  // Surface suppressed placeholders BEFORE the verdict, so a green pass is never silent
  // over a value verify chose to hide (a real key whose body contains a token like
  // `sample`/`xxx`, or a real key on a `# example` line, is suppressed by the shared
  // detection path — the user must be told to confirm it, not shown a bare PASS).
  if (result.placeholdersSuppressed > 0) {
    const n = result.placeholdersSuppressed;
    console.log();
    console.log(`  ${c.dim(`${n} value${n > 1 ? 's' : ''} in AI context looked like a placeholder and ${n > 1 ? 'were' : 'was'} not counted.`)}`);
    console.log(`  ${c.dim('Confirm none are real: npx secretless-ai scan --show-placeholders')}`);
  }

  // A remote sign-in whose login keychain does not answer, before the
  // verdict: the same text every command gives for that refusal.
  for (const line of remoteKeychainLines(deps.remoteKeychain)) console.log(line);

  // Verdict
  console.log();
  if (notRead.length > 0 && setVars.length > 0
    && result.exposedInContext.length === 0 && result.exposedInTranscripts.length === 0) {
    // Nothing was found, and a transcript was not read: neither PASS nor a
    // finding. The backend that was not read is named here too (#182).
    const backend = unsupported ? ` and backend ${describeUnsupportedBackend(unsupported)} was not read` : '';
    console.log(`  ${c.boldYellow('NOT CHECKED')} ${c.yellow(`No credentials found in what was read, but ${describeTranscriptsNotRead(notRead.length)}${backend}, so this is not a pass.`)}`);
    if (unsupported) {
      console.log(divider('Next Steps'));
      console.log(`  ${c.cyan('Fix:')} npx secretless-ai backend set local`);
    }
    console.log();
    return 1;
  }
  if (result.passed && unsupported) {
    console.log(`  ${c.boldYellow('NOT CHECKED')} ${c.yellow(`No credentials found in AI context or transcripts, but backend ${describeUnsupportedBackend(unsupported)} was not read, so this is not a pass.`)}`);
    console.log(divider('Next Steps'));
    console.log(`  ${c.cyan('Fix:')} npx secretless-ai backend set local`);
    console.log();
    return 1;
  }
  if (result.passed) {
    // PASS covers the files named under Scope: a key in source code is
    // `scan`'s to find.
    console.log(`  ${c.boldGreen('PASS')} ${c.green('Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).')}`);
  } else if (result.exposedInContext.length > 0 || result.exposedInTranscripts.length > 0) {
    console.log(`  ${c.boldRed('FAIL')} ${c.red('Credentials found in AI context or transcripts.')}`);
    console.log(divider('Next Steps'));
    // A key in a `.env` file stays there when `init` runs again, so `init`
    // as the step for it sent the user round the same loop. The step is the
    // one `scan` gives for the line: store it with `import`, delete it, and
    // start the app through `run`.
    const envOperands = new Set<string>();
    // A literal secret in an MCP server's env carries the fix `scan` gives
    // it, `mcp-status`'s own advice: `init` leaves an MCP config as it is.
    const mcpFixes = new Set<string>();
    let otherContext = false;
    for (const exp of result.exposedInContext) {
      if (exp.fix !== undefined) {
        mcpFixes.add(exp.fix);
        continue;
      }
      const operand = exp.file.startsWith('~') ? undefined : envFileOperand(path.join(projectDir, exp.file));
      if (operand === undefined) otherContext = true;
      else envOperands.add(operand);
    }
    [...envOperands].forEach((operand, i) => {
      console.log(`  ${i === 0 ? c.cyan('Store the keys:') : '               '}     npx secretless-ai import ${operand}`);
    });
    if (envOperands.size > 0) {
      console.log('                      then delete those lines, and start the app with npx secretless-ai run -- <command>');
    }
    [...mcpFixes].forEach((fix, i) => {
      console.log(`  ${i === 0 ? c.cyan('MCP env secrets:') : '                '}    ${fix}`);
    });
    if (otherContext) {
      console.log(`  ${c.cyan('Protect context:')}    npx secretless-ai init`);
    }
    if (result.exposedInTranscripts.length > 0) {
      console.log(`  ${c.cyan('Redact transcripts:')} npx secretless-ai clean`);
    }
    console.log();
    return 1;
  } else {
    console.log(`  ${c.boldYellow('WARN')} ${c.yellow('No API keys found in env vars.')}`);

    const diag = quickDiagnosis();
    if (diag.wrongProfile.length > 0) {
      console.log(`  Found ${diag.wrongProfile.length} key(s) in interactive-only shell profile:`);
      for (const v of diag.wrongProfile) {
        console.log(`  ${c.yellow('\u2502')} ${c.dim('-')} ${v}`);
      }
    }
    console.log(divider('Next Steps'));
    console.log(`  ${c.cyan('Diagnose:')} npx secretless-ai doctor`);
    console.log();
    return 1;
  }
  console.log();
  return 0;
}

/**
 * The files `verify` read, for the line under its Scope: the AI-context files
 * by the labels its findings carry, then the number of transcripts. A file it
 * looks for that is not there is not named.
 */
function describeFilesRead(result: VerifyResult): string {
  const read: string[] = [...result.filesRead];
  const n = result.transcriptsRead;
  if (n > 0) read.push(`${n} recent transcript${n === 1 ? '' : 's'}`);
  if (read.length > 0) return `files read: ${read.join(', ')}`;
  // A transcript that could not be read was found, so "none found" is untrue.
  return result.transcriptsNotRead?.length ? 'files read: none' : 'files read: none (no AI context file or transcript found)';
}

/** `1 transcript path was not read`, for a `status` row and a `verify` verdict. */
function describeTranscriptsNotRead(n: number): string {
  return n === 1 ? '1 transcript path was not read' : `${n} transcript paths were not read`;
}

/**
 * @internal The lines `clean` and `verify` print for each transcript file or
 * directory that could not be read and each symbolic link that is not
 * followed, with the reason and a command that shows it. A file that could not
 * be opened was counted as read and the other two were passed over without a
 * word, so a clean verdict covered all three.
 */
export function transcriptsNotReadLines(notRead: readonly TranscriptNotRead[]): string[] {
  const n = notRead.length;
  return [
    `  Not read: ${n} path${n > 1 ? 's' : ''}, so not known to be clean:`,
    ...notRead.flatMap((entry) => [
      `    ${escapePathForDisplay(displayDir(entry.path))}  ${entry.state} (${entry.reason})`,
      `      Verify: ls -ld ${pathOperand(entry.path)}`,
    ]),
  ];
}

/** @internal A directory as the user reads it: the home directory shown as `~`. */
export function displayDir(dir: string): string {
  const home = os.homedir();
  return dir === home || dir.startsWith(home + path.sep) ? '~' + dir.slice(home.length) : dir;
}

/**
 * Where one credential type was found in transcripts. Each finding is one
 * value with its own file and line, so the number of findings is not a number
 * of files: two keys in one transcript printed `in 2 transcript files`, where
 * `status` and `clean --dry-run` count one file. One value prints its
 * `file:line`, several in one file print that file and their line numbers, and
 * values in several files print the number of each.
 */
function describeTranscriptExposure(found: VerifyResult['exposedInTranscripts']): string {
  if (found.length === 1) return `${found[0].file}:${found[0].line}`;
  const files = new Set(found.map(e => e.file));
  if (files.size > 1) return `${found.length} in ${files.size} transcript files`;
  const lines = [...new Set(found.map(e => e.line))].sort((a, b) => a - b);
  return `${found.length} in 1 transcript file (${found[0].file}: line${lines.length === 1 ? '' : 's'} ${lines.join(', ')})`;
}

/** "named by <manifest line>" or "from <file>", for a resolved project. */
function describeGcpProjectSource(project: GcpProjectResolution): string {
  return `${project.source === 'manifest' ? 'named by' : 'from'} ${project.from}`;
}

/**
 * Name the GCP project each manifest name resolves from (#177). A repository's
 * .secretless can name its own project, so verify says which one was used and
 * where that was decided. File reads only: no request is made and no value is
 * read. Informational: it does not change the verdict.
 */
function printGcpProjectPerName(projectDir: string, unsupported?: UnsupportedBackend): void {
  const manifest = readManifestDetailed(projectDir);
  if (unsupported) {
    // The config names a backend this version does not implement, so which
    // project each name resolves from, and from which store, is not read.
    // Said once, with the number of names it skips (#182).
    const entries = manifest && manifest.errors.length === 0 ? manifest.entries.length : undefined;
    console.log(`\n  ${c.yellow('!')} ${notReadLine(unsupported, 'secret store not read', entries)}`);
    return;
  }
  if (effectiveBackendName(resolveBackendType()) !== 'gcp-sm') {
    if (manifest?.gcpProjectId) {
      console.log(`\n  ${c.dim(`.secretless names GCP project ${manifest.gcpProjectId}; it applies only to the gcp-sm backend, and this machine uses another.`)}`);
    }
    return;
  }

  const project = resolveGcpProject({ projectDir });
  console.log(divider('GCP Project (gcp-sm)'));
  if (project.error) {
    console.log(`  ${c.yellow('\u2502')} ${c.yellow('!')} ${project.error}`);
    return;
  }
  if (!project.projectId) {
    console.log(`  ${c.yellow('\u2502')} ${c.yellow('!')} No GCP project set. Add "${GCP_PROJECT_KEY}: <project-id>" to .secretless.`);
    return;
  }
  const entries = manifest?.entries ?? [];
  const width = Math.max(0, ...entries.map((e) => e.name.length));
  for (const entry of entries) {
    console.log(`  ${c.dim('\u2502')} ${entry.name.padEnd(width)}  project ${project.projectId}`);
  }
  console.log(`  ${c.dim(`Project ${project.projectId} ${describeGcpProjectSource(project)}`)}`);
  console.log(`  ${c.dim(`Verify access: gcloud secrets list --project ${project.projectId} --limit 1`)}`);
}

/**
 * The git credentials block of `doctor`: plaintext credential files and a
 * `store` helper, each with Verify and Fix lines (#238). Separate from the
 * shell profile verdict and its exit code, which it does not change, and
 * untouched by `--fix`: deleting a credential file is the user's call, after
 * the token in it is revoked.
 */
function printGitCredentials(): void {
  const exposure = findGitCredentialExposure();
  const findings = describeExposure(exposure, CLI);
  console.log('  Git credentials:');
  if (findings.length === 0) {
    console.log(`    + No plaintext credential in ${exposure.checked.join(', ')}`);
  }
  for (const finding of findings) {
    console.log(`    [WARN] ${finding.message}`);
    console.log(`           Verify: ${finding.verify}`);
    finding.fix.forEach((step, i) => {
      console.log(`           ${i === 0 ? 'Fix:' : '    '}    ${i + 1}. ${step}`);
    });
  }
  if (!exposure.configChecked) {
    console.log('    - credential.helper was not checked: git could not be run');
  } else if (exposure.storeHelpers.length === 0) {
    console.log('    + No credential.helper set to store');
  }
  console.log();
}

/**
 * The count `secret list` shows, or null when the store could not be read. A
 * config naming a backend this version does not implement is its own answer:
 * the store was not asked, and the line says so (#182).
 */
async function countStoredSecrets(): Promise<StoreCount> {
  try {
    const store = new SecretStore();
    return { count: (await store.listSecrets()).length, backend: store.backendName };
  } catch (err) {
    if (err instanceof UnsupportedBackendError) return { unsupported: err.info };
    return null;
  }
}

/**
 * The last line of `doctor` when no known key is in the environment or in a
 * profile that was read. It says nothing is stored only when the store was
 * read and holds no name.
 */
function noKeysVerdict(store: StoreCount, unreadProfiles: boolean): string {
  const where = unreadProfiles ? 'the profiles that were read' : 'shell profiles';
  if (store !== null && 'unsupported' in store) {
    return `No API keys found in the environment or in ${where}. ${notReadLine(store.unsupported, 'Stored secrets not read')}. Fix: ${CLI} backend set local`;
  }
  if (store === null) {
    return `No API keys found in the environment or in ${where}. The secret store could not be read, so what it holds was not checked. See why: ${CLI} secret list`;
  }
  if (store.count > 0) {
    const held = store.count === 1 ? '1 secret' : `${store.count} secrets`;
    return `No API keys found in the environment or in ${where}. The secret store (${store.backend} backend) holds ${held}. List them: ${CLI} secret list`;
  }
  return unreadProfiles
    ? `No keys found in the profiles that were read. Store one: ${CLI} secret set NAME`
    : `No keys stored yet. Store one: ${CLI} secret set NAME`;
}

export async function runDoctor(autoFix: boolean): Promise<number> {
  console.log('\n  Secretless Doctor\n');

  const result = doctor();
  // doctor() reads the environment and the shell profiles, not the store.
  // Before the output says nothing is stored, ask the store what `secret
  // list` would show (#418).
  const store = result.health === 'empty' ? await countStoredSecrets() : undefined;
  const findings = result.findings.map((f) => (f.kind === 'no-keys' ? noKeysFinding(store) : f));
  // A remote sign-in whose login keychain does not answer is reported with
  // the command that unlocks it. It is printed with the findings and changes
  // neither the health value nor the exit code.
  const remoteKeychain = remoteKeychainFinding();
  if (remoteKeychain) findings.push(remoteKeychain);

  // Platform & shell
  console.log(`  Platform: ${result.platform}`);
  console.log(`  Shell:    ${result.shell}`);
  console.log();

  // Profiles
  console.log('  Shell profiles:');
  for (const profile of result.profiles) {
    const tag = profile.recommendation === 'recommended'
      ? ' (RECOMMENDED)'
      : profile.recommendation === 'interactive-only'
        ? ' (interactive-only)'
        : profile.recommendation === 'login-only'
          ? ' (login-only)'
          : '';
    const profileStatus = !profile.exists
      ? 'not found'
      : profile.readError
        ? `could not be read (${profile.readError}), not checked`
        : profile.secretExports.length > 0
          ? `${profile.secretExports.length} key(s)`
          : 'no keys';
    const marker = !profile.exists ? '-' : profile.readError ? '?' : '+';
    console.log(`    ${marker} ~/${require('path').basename(profile.path)}${tag}: ${profileStatus}`);
    // Name and line only: the value never leaves the profile.
    for (const exp of profile.secretExports) {
      console.log(`        ${exp.name} (line ${exp.line})`);
    }
  }
  console.log();

  // Findings
  if (findings.length > 0) {
    console.log('  Findings:');
    for (const finding of findings) {
      const label = finding.severity.toUpperCase();
      console.log(`    [${label}] ${finding.message}`);
      if (finding.verify) {
        console.log(`        Verify: ${finding.verify}`);
      }
      if (finding.fix) {
        console.log(`           Fix: ${finding.fix}`);
      }
    }
    console.log();
  }

  // --fix only moves known keys between profiles; a plain-text secret is
  // moved into the store by the user, so it alone does not trigger it.
  const plainText = result.findings.filter((f) => f.kind === 'plain-text');
  const accessProblem = result.findings.some((f) => f.severity !== 'info' && f.kind !== 'plain-text');

  printGitCredentials();

  // Auto-fix if requested or if there are fixable issues
  if (autoFix && accessProblem) {
    const fix = fixProfiles();
    if (fix) {
      console.log('  Auto-fix applied:');
      console.log(`    Copied ${fix.fixed.length} export(s) from ~/${fix.sourceProfile} to ~/${fix.targetProfile}`);
      for (const v of fix.fixed) {
        console.log(`      + ${v}`);
      }
      if (fix.created) {
        console.log(`    Created ~/${fix.targetProfile}`);
      }
      console.log('    Restart your terminal for changes to take effect.\n');
      return 0;
    }
  }

  // Health verdict
  const verdictMap = {
    healthy: 'HEALTHY: All keys correctly configured for subprocess access.',
    degraded: 'DEGRADED: Keys work in your terminal but may fail in subprocesses.',
    broken: 'BROKEN: Keys are not available to subprocesses.',
  };
  if (!accessProblem && plainText.length > 0) {
    const what = plainText.length === 1
      ? 'A shell profile holds a secret in plain text.'
      : `Shell profiles hold ${plainText.length} secrets in plain text.`;
    console.log(`  DEGRADED: ${what}\n`);
    console.log(`  Store each one with \`${CLI_BARE} secret set NAME\`, then remove its export line.\n`);
    return 1;
  }
  // A profile that could not be read was not checked, so HEALTHY, and the
  // line saying no key is found, cover only the profiles that were read.
  // The health value and exit code are unchanged.
  const unread = result.profiles.filter((p) => p.readError);
  const verdict = result.health === 'empty'
    ? noKeysVerdict(store ?? null, unread.length > 0)
    : unread.length > 0 && result.health === 'healthy'
      ? 'HEALTHY for the profiles that were read: the keys found there are available to subprocesses.'
      : verdictMap[result.health];
  console.log(`  ${verdict}\n`);
  if (unread.length > 0) {
    const names = unread.map((p) => `~/${require('path').basename(p.path)} (${p.readError})`).join(', ');
    console.log(`  Not checked: ${names}. Export lines in these files were not read.`);
    console.log('  Make the file(s) readable, then run `npx secretless-ai doctor` again.\n');
  }

  // A store that was not read is not "no key yet": exit 1, never the pass of
  // an empty machine (#182).
  if (store !== undefined && store !== null && 'unsupported' in store) return 1;

  // No key yet is not a fault: nothing for --fix to move, and exit 0.
  if (result.health === 'degraded' || result.health === 'broken') {
    console.log('  Run `npx secretless-ai doctor --fix` to auto-fix.\n');
    return 1;
  }
  return 0;
}
