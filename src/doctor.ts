/**
 * Shell Profile Doctor
 *
 * Diagnoses why API keys set in shell profiles aren't available in
 * non-interactive subprocesses like Claude Code's Bash tool, CI/CD, or Docker.
 *
 * Cross-platform:
 *   macOS/zsh:  .zshenv (all shells) vs .zshrc (interactive-only)
 *   Linux/bash: .bashrc (before interactive guard) vs .bash_profile (login-only)
 *   Windows:    System env vars (setx) vs PowerShell $PROFILE (session-only)
 *
 * Security: Only reads shell profiles to detect and relocate export lines.
 * Never stores key values in its own files or state.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { CREDENTIAL_PATTERNS } from './patterns';
import { CLI } from './commands/utils';
import type { UnsupportedBackend } from './backends/config';
import { isSettableSecretName, notSettableReason } from './secret-store';
import { readConfiguredBackend } from './backends/config';
import { execFileSyncBounded, OsKeychainRefusedError } from './backends/bounded-child';
import { SECURITY_PROGRAM } from './backends/keychain-macos';
import {
  DOCTOR_KEYCHAIN_PROBE_TIMEOUT_MS,
  DOCTOR_REMOTE_KEYCHAIN_TITLE,
  isInteractionNotAllowed,
  isRemoteSignIn,
  keychainOperand,
  parseDefaultKeychain,
  unlockKeychainCommand,
  type RemoteKeychainProbe,
} from './backends/keychain-refusal';

// ── Types ────────────────────────────────────────────────────────────────────

export interface DoctorOptions {
  homeDir?: string;
  shell?: string;
  platform?: string;
  envOverride?: Record<string, string | undefined>;
  /** If true, don't execute system commands (setx on Windows). For testing. */
  dryRun?: boolean;
}

export type Severity = 'error' | 'warn' | 'info';
/**
 * 'empty': no known API key was found in the environment or in a shell
 * profile, as on a fresh install. Not an error. `doctor()` does not read the
 * secret store, so a key held only there is not counted here; the `doctor`
 * command asks the store before it says nothing is stored (#418).
 */
export type HealthStatus = 'healthy' | 'degraded' | 'broken' | 'empty';

/**
 * What the secret store holds, as `secret list` counts it: the number of
 * stored names and the backend holding them, or null when the store could not
 * be read. `unsupported`: the config names a backend this version does not
 * implement, so the store was not read at all (#182).
 */
export type StoreCount =
  | { count: number; backend: string }
  | { unsupported: UnsupportedBackend }
  | null;

export interface DoctorFinding {
  severity: Severity;
  message: string;
  fix?: string;
  /** A command that confirms the finding without printing a secret value */
  verify?: string;
  /**
   * 'plain-text' marks a secret written into a profile in plain text.
   * 'no-keys' marks the one finding of the 'empty' state. Every other finding
   * is about whether a known key reaches subprocesses.
   */
  kind?: 'plain-text' | 'no-keys';
}

/** One export of a secret-looking name in a profile. Never carries the value. */
export interface SecretExport {
  name: string;
  /** 1-based line number in the profile */
  line: number;
  /** The value is written out literally, not fetched by `$(...)` or `$VAR` */
  plainText: boolean;
}

export interface ProfileInfo {
  path: string;
  exists: boolean;
  /** Which known key names have export lines (not commented out) */
  exportedVars: string[];
  /** Every export of a known key name or a secret-looking name, with its line */
  secretExports: SecretExport[];
  /** Whether this profile is sourced by non-interactive shells */
  nonInteractive: boolean;
  /** Recommendation label for this profile */
  recommendation: 'recommended' | 'interactive-only' | 'login-only' | 'none';
  /** Set when the profile exists but could not be read (e.g. 'EACCES'); its export lines were not checked. */
  readError?: string;
}

export interface DoctorResult {
  platform: string;
  shell: string;
  profiles: ProfileInfo[];
  findings: DoctorFinding[];
  health: HealthStatus;
}

export interface QuickDiagnosisResult {
  /** Env var names found in interactive-only profiles but missing from process.env */
  wrongProfile: string[];
  /** Env var names not found in any profile */
  missingEverywhere: string[];
}

export interface FixResult {
  /** Env var names that were fixed */
  fixed: string[];
  /** Source profile the values were found in */
  sourceProfile: string;
  /** Destination profile or mechanism used for the fix */
  targetProfile: string;
  /** Whether the target profile was created (vs appended to) */
  created: boolean;
  /** For Windows: setx commands that were executed */
  commands?: string[];
}

// ── Shell profile knowledge ──────────────────────────────────────────────────

interface ProfileSpec {
  /** Relative to home directory */
  file: string;
  nonInteractive: boolean;
  recommendation: 'recommended' | 'interactive-only' | 'login-only' | 'none';
  /** Profile syntax: bash/zsh use `export VAR=`, PowerShell uses `$env:VAR =` */
  syntax?: 'posix' | 'powershell';
}

const ZSH_PROFILES: ProfileSpec[] = [
  { file: '.zshenv', nonInteractive: true, recommendation: 'recommended' },
  { file: '.zshrc', nonInteractive: false, recommendation: 'interactive-only' },
  { file: '.zprofile', nonInteractive: false, recommendation: 'login-only' },
];

const BASH_PROFILES: ProfileSpec[] = [
  { file: '.bashrc', nonInteractive: false, recommendation: 'recommended' },
  { file: '.bash_profile', nonInteractive: false, recommendation: 'login-only' },
  { file: '.profile', nonInteractive: false, recommendation: 'login-only' },
];

const POWERSHELL_PROFILES: ProfileSpec[] = [
  { file: 'Documents/PowerShell/Microsoft.PowerShell_profile.ps1', nonInteractive: false, recommendation: 'interactive-only', syntax: 'powershell' },
  { file: 'Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1', nonInteractive: false, recommendation: 'interactive-only', syntax: 'powershell' },
];

// ── Known env var names to look for ──────────────────────────────────────────

function getKnownEnvVarNames(): string[] {
  const names = new Set<string>();
  for (const p of CREDENTIAL_PATTERNS) {
    names.add(p.envPrefix);
  }
  return [...names];
}

/**
 * Names whose last segment says secret: JIRA_TOKEN, DB_PASSWORD, CLIENT_SECRET,
 * STRIPE_KEY. The known list only covers providers matched by value pattern, so
 * without this a profile exporting any other secret reads as "no keys".
 */
const SECRET_NAME_RE = /(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|PASS|KEY|APIKEY|CREDENTIALS?)$/;

// ── Profile scanning ─────────────────────────────────────────────────────────

// POSIX (bash/zsh): export VAR_NAME="value"
const EXPORT_LINE_RE = /^\s*export\s+([A-Z_][A-Z0-9_]*)=/;
const COMMENT_RE = /^\s*#/;

// PowerShell: $env:VAR_NAME = "value"
const PS_ENV_LINE_RE = /^\s*\$env:([A-Z_][A-Z0-9_]*)\s*=/;

function scanProfile(
  filePath: string,
  knownVars: string[],
  syntax: 'posix' | 'powershell' = 'posix',
): { vars: string[]; readError?: string } {
  if (!fs.existsSync(filePath)) return { vars: [] };

  let content: string;
  try {
    content = fs.readFileSync(filePath, 'utf-8');
  } catch (err) {
    return { vars: [], readError: (err as NodeJS.ErrnoException).code ?? 'read error' };
  }

  const lineRe = syntax === 'powershell' ? PS_ENV_LINE_RE : EXPORT_LINE_RE;
  const found: string[] = [];
  for (const line of content.split('\n')) {
    if (COMMENT_RE.test(line)) continue;
    const match = lineRe.exec(line);
    if (match && knownVars.includes(match[1])) {
      found.push(match[1]);
    }
  }
  return { vars: found };
}

/**
 * Whether the right-hand side of an assignment is the secret itself rather
 * than a lookup run at shell start: `$(gh auth token)`, `"$OTHER"`, a
 * backtick command, PowerShell `(Get-Secret X)` or a `~/` path. A path
 * starting with `/`, `./` or `../`, quoted or not, names a file rather than
 * holding the secret. An empty value is not a secret either. Single quotes
 * are literal in POSIX shells and PowerShell alike.
 */
function isLiteralValue(rhs: string): boolean {
  const value = rhs.trim();
  const quote = value.startsWith("'") || value.startsWith('"') ? value.charAt(0) : '';
  if (/^(?:\/|\.\.?\/)/.test(value.slice(quote.length))) return false;
  if (quote === "'") return value.length > 2;
  const first = value.charAt(quote.length);
  return first !== '' && !['"', '$', '`', '(', '~', '#'].includes(first);
}

/**
 * A command that prints the line number of NAME's assignment in a profile and
 * stops at the `=`, so the value is never printed.
 */
function verifyExportCommand(name: string, rel: string, syntax: 'posix' | 'powershell'): string {
  if (syntax === 'powershell') {
    return `Select-String -Path "$HOME${path.sep}${rel}" -Pattern '^\\s*\\$env:${name}\\s*=' | ForEach-Object LineNumber`;
  }
  return `grep -noE '^[[:space:]]*export[[:space:]]+${name}=' ~/${rel}`;
}

/** Exports of known or secret-looking names, with line numbers and no values */
function scanSecretExports(filePath: string, knownVars: string[], syntax: 'posix' | 'powershell' = 'posix'): SecretExport[] {
  let content: string;
  try {
    content = fs.readFileSync(filePath, 'utf-8');
  } catch {
    return [];
  }

  const lineRe = syntax === 'powershell' ? PS_ENV_LINE_RE : EXPORT_LINE_RE;
  const found: SecretExport[] = [];
  content.split('\n').forEach((line, i) => {
    if (COMMENT_RE.test(line)) return;
    const match = lineRe.exec(line);
    if (!match) return;
    const name = match[1];
    if (!knownVars.includes(name) && !SECRET_NAME_RE.test(name)) return;
    found.push({ name, line: i + 1, plainText: isLiteralValue(line.slice(match[0].length)) });
  });
  return found;
}

/** Extract full export lines (verbatim) for specific var names from a profile */
function extractExportLines(filePath: string, varNames: string[], syntax: 'posix' | 'powershell' = 'posix'): Map<string, string> {
  const result = new Map<string, string>();
  if (!fs.existsSync(filePath)) return result;

  let content: string;
  try {
    content = fs.readFileSync(filePath, 'utf-8');
  } catch {
    return result;
  }

  const lineRe = syntax === 'powershell' ? PS_ENV_LINE_RE : EXPORT_LINE_RE;
  for (const line of content.split('\n')) {
    if (COMMENT_RE.test(line)) continue;
    const match = lineRe.exec(line);
    if (match && varNames.includes(match[1])) {
      result.set(match[1], line);
    }
  }
  return result;
}

/**
 * Extract the value from a PowerShell `$env:VAR = "value"` line.
 * Handles double-quoted, single-quoted, and unquoted values.
 */
function extractPsValue(line: string): string | null {
  // Match: $env:VAR = "value" or $env:VAR = 'value' or $env:VAR = value
  const match = line.match(/^\s*\$env:[A-Z_][A-Z0-9_]*\s*=\s*(?:"([^"]*)"|'([^']*)'|(\S+))/);
  if (!match) return null;
  return match[1] ?? match[2] ?? match[3] ?? null;
}

/** Resolve which profile specs to use for the given shell/platform */
function resolveProfileSpecs(shell: string, platform: string): ProfileSpec[] {
  if (platform === 'win32') {
    return POWERSHELL_PROFILES;
  }
  const shellName = path.basename(shell);
  if (shellName === 'zsh' || shell.endsWith('/zsh')) {
    return ZSH_PROFILES;
  } else if (shellName === 'bash' || shell.endsWith('/bash')) {
    return BASH_PROFILES;
  }
  return platform === 'darwin' ? ZSH_PROFILES : BASH_PROFILES;
}

// ── Bash interactive guard detection ─────────────────────────────────────────

/**
 * On most Linux distros, .bashrc starts with an interactive guard:
 *   case $- in *i*) ;; *) return;; esac
 * or:
 *   [ -z "$PS1" ] && return
 *
 * Exports placed AFTER this guard won't be set in non-interactive shells.
 * This function finds the line number of the guard so we can insert before it.
 */
function findBashInteractiveGuard(content: string): number {
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    // case $- in pattern (Debian/Ubuntu)
    if (/^case\s+\$-\s+in/.test(line)) return i;
    // [ -z "$PS1" ] && return (some distros)
    if (/\[\s*-z\s+"\$PS1"\s*\]/.test(line)) return i;
    // [[ $- != *i* ]] && return (another variant)
    if (/\[\[\s*\$-\s*!=\s*\*i\*\s*\]\]/.test(line)) return i;
  }
  return -1; // No guard found
}

/**
 * The step for a key whose export is already in the profile doctor recommends
 * and that doctor still reports, which with bash is every key in ~/.bashrc:
 * "move it to ~/.bashrc" asks for no change there (#502).
 *
 * This words the step and nothing else. The caller reports the finding at the
 * same severity whatever the file holds, so a check this does not recognise,
 * or an export inside an `if` block, costs a less exact sentence and never a
 * finding. Where a recognised check is above the last export of the name, the
 * step names both lines. Otherwise it names the export's line and leaves the
 * answer to the Verify command, which runs the file the way a non-interactive
 * bash reads it and prints `set` or `not set`, never the value.
 */
function inRecommendedProfileFix(name: string, profile: ProfileInfo): { fix: string; verify: string } {
  const base = path.basename(profile.path);
  const file = `~/${base}`;
  const verify = `env -u ${name} bash -c '. ${file} >/dev/null 2>&1; [ -n "\${${name}:+x}" ] && echo set || echo "not set"'`;
  const lines = profile.secretExports.filter((e) => e.name === name).map((e) => e.line);
  // The last export is the one an interactive shell ends up with.
  const exportLine = lines[lines.length - 1];
  const where = exportLine === undefined ? `the export line in ${file}` : `line ${exportLine} of ${file}`;

  let guardLine = 0;
  if (base === '.bashrc') {
    try {
      guardLine = findBashInteractiveGuard(fs.readFileSync(profile.path, 'utf-8')) + 1;
    } catch {
      // Not read: the step below does not depend on it.
    }
  }

  if (exportLine !== undefined && guardLine > 0 && guardLine < exportLine) {
    return {
      fix: `Move ${where} above the interactive check on line ${guardLine}, which stops a non-interactive bash from reading further, then run the Verify command: it prints "set" when such a shell gets the key`,
      verify,
    };
  }
  return {
    fix: `The export is ${where}, and doctor recognised no interactive check above it. Run the Verify command. On "not set", move the line above whatever returns early for a non-interactive shell and out of any if block or function. On "set", the line is in place: a shell that never reads ${file} (cron, or a login shell whose ~/.bash_profile does not source it) still needs to source it`,
    verify,
  };
}

// ── Main doctor function ─────────────────────────────────────────────────────

export function doctor(options?: DoctorOptions): DoctorResult {
  const home = options?.homeDir ?? os.homedir();
  const shell = options?.shell ?? process.env.SHELL ?? '';
  const platform = options?.platform ?? os.platform();
  const env = options?.envOverride ?? process.env;
  const knownVars = getKnownEnvVarNames();

  // Pick profile specs based on shell/platform
  const shellName = platform === 'win32' ? 'powershell' : path.basename(shell);
  const specs = resolveProfileSpecs(shell, platform);

  // Scan each profile
  const profiles: ProfileInfo[] = specs.map((spec) => {
    const fullPath = path.join(home, spec.file);
    const exists = fs.existsSync(fullPath);
    const syntax = spec.syntax ?? 'posix';
    const scan = exists ? scanProfile(fullPath, knownVars, syntax) : { vars: [] };
    const secretExports = exists ? scanSecretExports(fullPath, knownVars, syntax) : [];
    return {
      path: fullPath,
      exists,
      exportedVars: scan.vars,
      secretExports,
      nonInteractive: spec.nonInteractive,
      recommendation: spec.recommendation,
      ...(scan.readError ? { readError: scan.readError } : {}),
    };
  });

  // Build findings
  const findings: DoctorFinding[] = [];

  // Check each known env var
  const varsInEnv = knownVars.filter((v) => !!env[v]);

  // Vars in a non-recommended profile but not in env
  const allExportedVars = new Set<string>();
  const varsInNonInteractiveProfile = new Set<string>();
  const varsInInteractiveOnlyProfile = new Set<string>();

  for (const profile of profiles) {
    for (const v of profile.exportedVars) {
      allExportedVars.add(v);
      if (profile.nonInteractive) {
        varsInNonInteractiveProfile.add(v);
      } else {
        varsInInteractiveOnlyProfile.add(v);
      }
    }
  }

  // Windows: keys in PS profile but not in system env
  if (platform === 'win32') {
    for (const v of varsInInteractiveOnlyProfile) {
      if (!env[v]) {
        findings.push({
          severity: 'error',
          message: `${v} is in PowerShell $PROFILE (session-only) but not set as a system environment variable`,
          // setx would take the value on its command line; in PowerShell,
          // where $PROFILE has set it, this copies it without typing it.
          fix: `Run in PowerShell: [Environment]::SetEnvironmentVariable('${v}', $env:${v}, 'User') (sets persistent user env var, as setx does)`,
        });
      }
    }
    for (const v of varsInEnv) {
      if (varsInInteractiveOnlyProfile.has(v)) {
        findings.push({
          severity: 'info',
          message: `${v} is available (set as system environment variable)`,
        });
      } else if (!allExportedVars.has(v)) {
        findings.push({
          severity: 'info',
          message: `${v} is correctly configured and available`,
        });
      }
    }
  } else {
    // macOS/Linux: keys in wrong profile
    for (const v of varsInInteractiveOnlyProfile) {
      if (!varsInNonInteractiveProfile.has(v) && !env[v]) {
        const interactiveProfile = profiles.find(
          (p) => !p.nonInteractive && p.exportedVars.includes(v),
        );
        const recommendedProfile = profiles.find((p) => p.recommendation === 'recommended');

        if (interactiveProfile && recommendedProfile) {
          findings.push({
            severity: 'error',
            message: `${v} is in ~/${path.basename(interactiveProfile.path)} (interactive-only) but not available in subprocesses`,
            // The same finding at the same severity wherever the line is;
            // only the step differs when there is no other file to move it to.
            ...(interactiveProfile === recommendedProfile
              ? inRecommendedProfileFix(v, interactiveProfile)
              : { fix: `Move the export line from ~/${path.basename(interactiveProfile.path)} to ~/${path.basename(recommendedProfile.path)}` }),
          });
        }
      }
    }

    // Vars in env and in non-interactive profile = healthy
    for (const v of varsInEnv) {
      if (varsInNonInteractiveProfile.has(v)) {
        findings.push({
          severity: 'info',
          message: `${v} is correctly configured and available`,
        });
      } else if (varsInInteractiveOnlyProfile.has(v)) {
        const recommendedProfile = profiles.find((p) => p.recommendation === 'recommended');
        if (recommendedProfile) {
          findings.push({
            severity: 'warn',
            message: `${v} works in your terminal but may fail in subprocesses (CI, Docker, Claude Code Bash)`,
            // Still a warning when the line is already in that profile: the
            // step then names a line, since there is no other file to name.
            ...(recommendedProfile.exportedVars.includes(v)
              ? inRecommendedProfileFix(v, recommendedProfile)
              : { fix: `Move the export line to ~/${path.basename(recommendedProfile.path)}` }),
          });
        }
      }
    }
  }

  // Secrets under names doctor does not route sit in the profile in plain
  // text. The way out is the store, not another profile.
  profiles.forEach((profile, i) => {
    const file = `~/${path.basename(profile.path)}`;
    const rel = path.relative(home, profile.path);
    for (const exp of profile.secretExports) {
      if (!exp.plainText || knownVars.includes(exp.name)) continue;
      // An export line takes a name that starts with '_', and `secret set`
      // refuses each of those, so such a name gets no `secret set` command.
      const fix = isSettableSecretName(exp.name)
        ? `Run: secretless-ai secret set ${exp.name}, then remove line ${exp.line} from ${file}`
        : `${notSettableReason(exp.name)}; store it under a name \`secret set\` takes, then remove line ${exp.line} from ${file}.`;
      findings.push({
        severity: 'warn',
        message: `${exp.name} is stored in plain text in ${file} (line ${exp.line})`,
        fix,
        verify: verifyExportCommand(exp.name, rel, specs[i].syntax ?? 'posix'),
        kind: 'plain-text',
      });
    }
  });

  // Determine health
  let health: HealthStatus = 'healthy';
  if (findings.some((f) => f.severity === 'error')) {
    health = 'broken';
  } else if (findings.some((f) => f.severity === 'warn')) {
    health = 'degraded';
  } else if (varsInEnv.length === 0 && allExportedVars.size === 0) {
    // No key yet is a state, not an error. The way in is the store, not an
    // export line in a profile that AI tools can read. A secret-looking name
    // exported as a file path or as a value looked up at shell start is
    // listed with its profile, but it is not a known API key, so a profile
    // holding only such exports is empty too.
    health = 'empty';
    findings.push(noKeysFinding());
  }

  return {
    platform,
    shell: shellName || 'unknown',
    profiles,
    findings,
    health,
  };
}

export interface RemoteKeychainOptions {
  /** Default: this process's environment. */
  env?: Readonly<Record<string, string | undefined>>;
  /** Default: this machine's platform. */
  platform?: string;
  /** Whether the store this machine uses is the OS keychain. Default: read from the config. */
  usesKeychain?: () => boolean;
  /** Asks the login keychain whether it answers. Default: `security show-keychain-info`. For DI/testing. */
  probe?: () => RemoteKeychainProbe | null;
  /** Program the default probe runs in place of `/usr/bin/security`. For tests only: nothing reads it from the environment, config or a flag. */
  securityProgram?: string;
  /** Default: this user's home. */
  home?: string;
}

/**
 * The finding for a remote sign-in whose login keychain does not answer, or
 * null when that is not the case. macOS does not let a shell that came in
 * over SSH use the login keychain until it is unlocked in that shell, and
 * every read or write of a stored secret is then refused. The fix is the one
 * command the refusal itself gives (keychain-refusal.ts).
 *
 * Asked only on macOS, in a remote sign-in, when the store in use is the
 * Keychain. Nothing is unlocked and no password is asked for or read.
 */
export function remoteKeychainFinding(options: RemoteKeychainOptions = {}): DoctorFinding | null {
  const probe = remoteKeychainRefusal(options);
  if (!probe) return null;
  const home = options.home ?? os.homedir();
  const unlock = unlockKeychainCommand(probe.defaultKeychain, home);
  return {
    severity: 'warn',
    message: `You are ${DOCTOR_REMOTE_KEYCHAIN_TITLE}. macOS does not let a remote shell use the login keychain until it is unlocked in that shell, so stored secrets cannot be read or written here.`,
    verify: `security show-keychain-info ${keychainOperand(probe.defaultKeychain, home)}`,
    fix: `${unlock}  (asks for this Mac's login password, typed into the terminal; secretless-ai does not read it or store it)`,
  };
}

/**
 * What the login keychain said to a remote sign-in, when it refused; null in
 * every other case. This is the one question `doctor` and `verify` ask of the
 * keychain, under the conditions `remoteKeychainFinding` names: macOS, a
 * remote sign-in, the Keychain as the store in use. `verify` reads no stored
 * secret, so this is the only way it meets the refusal.
 */
export function remoteKeychainRefusal(options: RemoteKeychainOptions = {}): RemoteKeychainProbe | null {
  if ((options.platform ?? os.platform()) !== 'darwin') return null;
  if (!isRemoteSignIn(options.env ?? process.env)) return null;
  if (!(options.usesKeychain ?? configuredStoreIsKeychain)()) return null;
  const probe = (options.probe ?? (() => probeLoginKeychain(options.securityProgram ?? SECURITY_PROGRAM)))();
  return probe && probe.refused ? probe : null;
}

/**
 * Whether this machine's store is the Keychain: the config names `keychain`,
 * or names no backend at all, in which case a Mac stores secrets in its
 * keychain. File reads only: no backend is built and nothing is probed.
 */
function configuredStoreIsKeychain(): boolean {
  const configured = readConfiguredBackend();
  return configured.kind === 'none' || (configured.kind === 'supported' && configured.type === 'keychain');
}

/**
 * Ask whether the default keychain answers, without unlocking it:
 * `show-keychain-info` prints a keychain's lock settings, and says "User
 * interaction is not allowed" (exit status 36) of a locked one where no dialog
 * can be shown. Null when nothing was asked (SECRETLESS_OS_KEYCHAIN=off).
 */
export function probeLoginKeychain(program: string = SECURITY_PROGRAM): RemoteKeychainProbe | null {
  let defaultKeychain: string | null = null;
  try {
    const out = execFileSyncBounded(program, ['default-keychain'], DOCTOR_KEYCHAIN_PROBE_TIMEOUT_MS, { encoding: 'utf-8' });
    defaultKeychain = parseDefaultKeychain(String(out));
  } catch (err) {
    if (err instanceof OsKeychainRefusedError) return null;
  }
  const target = defaultKeychain ?? path.join(os.homedir(), 'Library', 'Keychains', 'login.keychain-db');
  try {
    execFileSyncBounded(program, ['show-keychain-info', target], DOCTOR_KEYCHAIN_PROBE_TIMEOUT_MS, { encoding: 'utf-8' });
    return { refused: false, answered: true, defaultKeychain };
  } catch (err) {
    if (err instanceof OsKeychainRefusedError) return null;
    const failed = (err ?? {}) as { status?: unknown; stderr?: unknown };
    const status = typeof failed.status === 'number' ? failed.status : null;
    return { refused: isInteractionNotAllowed(status, String(failed.stderr ?? '')), defaultKeychain };
  }
}

/**
 * The finding of the 'empty' state. It names only what was read, the
 * environment and the shell profiles. `store` is what the secret store holds,
 * left out when the store was not asked: the advice to store a key is given
 * unless the store was read and holds at least one name, or could not be read.
 */
export function noKeysFinding(store?: StoreCount): DoctorFinding {
  const finding: DoctorFinding = {
    severity: 'info',
    message: 'No API keys found in the environment or in shell profiles.',
    kind: 'no-keys',
  };
  if (store !== null && store !== undefined && 'unsupported' in store) {
    // `secret set` refuses this config, so storing a key is not the next step.
    finding.fix = `Choose a backend this version implements: ${CLI} backend set local`;
  } else if (store === undefined || (store !== null && store.count === 0)) {
    finding.fix = `Store one: ${CLI} secret set NAME`;
  }
  return finding;
}

// ── Quick diagnosis (lightweight, for verify output) ─────────────────────────

export function quickDiagnosis(options?: DoctorOptions): QuickDiagnosisResult {
  const home = options?.homeDir ?? os.homedir();
  const shell = options?.shell ?? process.env.SHELL ?? '';
  const platform = options?.platform ?? os.platform();
  const env = options?.envOverride ?? process.env;
  const knownVars = getKnownEnvVarNames();

  // Only check the 2-3 most common profiles
  const shellName = path.basename(shell);
  let quickProfiles: ProfileSpec[];
  if (shellName === 'zsh' || shell.endsWith('/zsh') || platform === 'darwin') {
    quickProfiles = [
      { file: '.zshenv', nonInteractive: true, recommendation: 'recommended' },
      { file: '.zshrc', nonInteractive: false, recommendation: 'interactive-only' },
    ];
  } else {
    quickProfiles = [
      { file: '.bashrc', nonInteractive: false, recommendation: 'recommended' },
      { file: '.bash_profile', nonInteractive: false, recommendation: 'login-only' },
    ];
  }

  const wrongProfile: string[] = [];
  const allFound = new Set<string>();

  for (const spec of quickProfiles) {
    const fullPath = path.join(home, spec.file);
    const exported = scanProfile(fullPath, knownVars).vars;
    for (const v of exported) {
      allFound.add(v);
      // In an interactive-only profile and not in env = wrong profile
      if (!spec.nonInteractive && !env[v]) {
        wrongProfile.push(v);
      }
    }
  }

  // Vars not found in any checked profile and not in env
  const missingEverywhere = knownVars.filter((v) => !allFound.has(v) && !env[v]);

  return { wrongProfile, missingEverywhere };
}

// ── Auto-fix: copy exports to the correct profile ────────────────────────────

/**
 * Detects export lines in wrong shell profiles and copies them to the
 * correct location automatically.
 *
 * Platform behavior:
 *   macOS/zsh:  Copies from .zshrc to .zshenv (appends)
 *   Linux/bash: Copies from .bash_profile/.profile to .bashrc (inserts
 *               BEFORE the interactive guard so non-interactive shells see them)
 *   Windows:    Reads values from PowerShell $PROFILE, runs setx to set
 *               persistent user environment variables
 *
 * Non-destructive: does not remove lines from the original profile.
 * Returns null if nothing needs fixing.
 */
export function fixProfiles(options?: DoctorOptions): FixResult | null {
  const home = options?.homeDir ?? os.homedir();
  const shell = options?.shell ?? process.env.SHELL ?? '';
  const platform = options?.platform ?? os.platform();
  const dryRun = options?.dryRun ?? false;
  const knownVars = getKnownEnvVarNames();
  const specs = resolveProfileSpecs(shell, platform);

  // ── Windows: extract values from PS profile, run setx ──────────────────
  if (platform === 'win32') {
    return fixWindowsProfiles(home, specs, knownVars, options?.envOverride ?? process.env, dryRun);
  }

  // ── macOS / Linux: copy export lines to correct profile ────────────────
  const recommendedSpec = specs.find((s) => s.recommendation === 'recommended');
  if (!recommendedSpec) return null;

  const targetPath = path.join(home, recommendedSpec.file);
  const targetVars = scanProfile(targetPath, knownVars).vars;
  const targetVarSet = new Set(targetVars);

  // Find vars in non-recommended profiles that are NOT already in the recommended profile
  const varsToFix: string[] = [];
  const sourceLines = new Map<string, string>();
  let primarySource = '';

  for (const spec of specs) {
    if (spec.file === recommendedSpec.file) continue;
    const sourcePath = path.join(home, spec.file);
    const lines = extractExportLines(sourcePath, knownVars);

    for (const [varName, line] of lines) {
      if (!targetVarSet.has(varName) && !sourceLines.has(varName)) {
        varsToFix.push(varName);
        sourceLines.set(varName, line);
        if (!primarySource) primarySource = spec.file;
      }
    }
  }

  if (varsToFix.length === 0) return null;

  // Build the block of export lines
  const linesToAppend = varsToFix.map((v) => sourceLines.get(v)!);
  const block = '\n# Added by secretless-ai (moved from wrong shell profile)\n'
    + linesToAppend.join('\n') + '\n';

  const created = !fs.existsSync(targetPath);
  const existing = created ? '' : fs.readFileSync(targetPath, 'utf-8');

  // On Linux/bash: insert BEFORE the interactive guard so non-interactive shells see the exports
  const isLinuxBash = recommendedSpec.file === '.bashrc';
  if (isLinuxBash && !created) {
    const guardLine = findBashInteractiveGuard(existing);
    if (guardLine > 0) {
      const lines = existing.split('\n');
      lines.splice(guardLine, 0, ...block.split('\n'));
      fs.writeFileSync(targetPath, lines.join('\n'));
    } else {
      // No guard found — safe to append
      fs.writeFileSync(targetPath, existing + block);
    }
  } else {
    // macOS/zsh or fresh file — append
    fs.writeFileSync(targetPath, existing + block);
  }

  return {
    fixed: varsToFix,
    sourceProfile: primarySource,
    targetProfile: recommendedSpec.file,
    created,
  };
}

/** Windows-specific fix: extract values from PS profile and run setx */
function fixWindowsProfiles(
  home: string,
  specs: ProfileSpec[],
  knownVars: string[],
  env: Record<string, string | undefined>,
  dryRun: boolean,
): FixResult | null {
  const varsToFix: string[] = [];
  const varValues = new Map<string, string>();
  let primarySource = '';

  for (const spec of specs) {
    const sourcePath = path.join(home, spec.file);
    const lines = extractExportLines(sourcePath, knownVars, 'powershell');

    for (const [varName, line] of lines) {
      // Only fix vars not already in system env
      if (!env[varName] && !varValues.has(varName)) {
        const value = extractPsValue(line);
        if (value) {
          varsToFix.push(varName);
          varValues.set(varName, value);
          if (!primarySource) primarySource = spec.file;
        }
      }
    }
  }

  if (varsToFix.length === 0) return null;

  const commands: string[] = [];
  for (const varName of varsToFix) {
    const value = varValues.get(varName)!;
    commands.push(`setx ${varName} "${value}"`);
    if (!dryRun) {
      try {
        execFileSync('setx', [varName, value], { stdio: 'pipe' });
      } catch {
        // setx failed — continue with remaining vars
      }
    }
  }

  return {
    fixed: varsToFix,
    sourceProfile: primarySource,
    targetProfile: 'System Environment Variables (setx)',
    created: false,
    commands,
  };
}
