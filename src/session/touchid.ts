/**
 * Touch ID integration — manages biometric authentication on macOS.
 *
 * Uses the macOS LocalAuthentication framework via an inline Swift script
 * to trigger real Touch ID authentication. The Swift script is compiled
 * once and cached at ~/.secretless-ai/bin/secretless-touchid.
 *
 * Falls back gracefully on non-macOS platforms or when Touch ID is unavailable.
 */

import * as os from 'os';
import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';
import { execSync, execFileSync, type ExecSyncOptions } from 'child_process';
import { writeSessionState, getSessionStatus, type SessionStatus } from './session-state';

const SECRETLESS_DIR = path.join(os.homedir(), '.secretless-ai');
const BIN_DIR = path.join(SECRETLESS_DIR, 'bin');
const TOUCHID_BINARY = path.join(BIN_DIR, 'secretless-touchid');
const TOUCHID_SWIFT_SRC = path.join(BIN_DIR, 'secretless-touchid.swift');

/**
 * Swift source for the Touch ID helper binary.
 * Uses LAContext from LocalAuthentication framework to trigger real biometrics.
 *
 * It always asks for the prompt first. When that fails it writes one line on
 * its error stream, with the system's error text and number, and its exit
 * code says which kind of failure it was (HELPER_EXIT below):
 *   0 authenticated, 1 not authenticated, 2 no authentication method,
 *   3 this session has no screen, so no prompt can be shown in it,
 *   4 the prompt was dismissed.
 *
 * Exit 3 is for a session with no screen and for nothing else: a shell that
 * came in over SSH has none (CGSessionCopyCurrentDictionary gives nil). There
 * the helper waits 10 seconds for an answer and no longer, since no prompt
 * can appear. In a session that has a screen, an error that says no prompt
 * was shown is answered as any other error is, with exit 1 or 2: the unlock
 * of such a session is the login's own, and is no act for this command.
 */
const SWIFT_SOURCE = `
import Foundation
import LocalAuthentication
import CoreGraphics

// LAError numbers, as LocalAuthentication documents them.
let userCancel = -2
let systemCancel = -4
let appCancel = -9

// Whether this process is in a session with a screen. A shell that came in
// over SSH is not, and no prompt can be shown in it.
let hasScreen = CGSessionCopyCurrentDictionary() != nil
let noScreen = "this session has no screen, so no prompt can be shown in it"

func words(_ error: Error?) -> String {
    guard let ns = error as NSError? else { return "no error was given" }
    return "\\(ns.localizedDescription) (\\(ns.domain) \\(ns.code))"
}

func stop(_ line: String, _ code: Int32) -> Never {
    fputs("error: \\(line)\\n", stderr)
    exit(code)
}

func stopFor(_ error: Error?) -> Never {
    let number = (error as NSError?)?.code
    if number == userCancel {
        stop("the prompt was dismissed: \\(words(error))", 4)
    }
    if !hasScreen {
        stop("\\(noScreen): \\(words(error))", 3)
    }
    if number == systemCancel || number == appCancel {
        stop("the prompt was dismissed: \\(words(error))", 4)
    }
    stop("not authenticated: \\(words(error))", 1)
}

let context = LAContext()

// Allow reuse of recent biometric auth within the session
if CommandLine.arguments.count > 1, let ttl = TimeInterval(CommandLine.arguments[1]) {
    context.touchIDAuthenticationAllowableReuseDuration = ttl
}

func authenticate(_ policy: LAPolicy) -> Never {
    let semaphore = DispatchSemaphore(value: 0)
    var authSuccess = false
    var authError: Error?
    context.evaluatePolicy(policy, localizedReason: "Secretless: Authenticate to access credentials") { success, error in
        authSuccess = success
        authError = error
        semaphore.signal()
    }
    if hasScreen {
        semaphore.wait()
    } else if semaphore.wait(timeout: .now() + 10) == .timedOut {
        stop("\\(noScreen): no answer in 10 seconds", 3)
    }
    if authSuccess { exit(0) }
    stopFor(authError)
}

var error: NSError?
guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
    // No biometric hardware or not enrolled
    // Fall back to device passcode
    guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
        if !hasScreen {
            stop("\\(noScreen): \\(words(error))", 3)
        }
        stop("No authentication method available: \\(words(error))", 2)
    }
    authenticate(.deviceOwnerAuthentication)
}

authenticate(.deviceOwnerAuthenticationWithBiometrics)
`.trim();

/** The exit codes of the helper that name a cause of their own. The Swift source above gives them. */
const HELPER_EXIT = { unavailable: 2, noPrompt: 3, dismissed: 4 } as const;

/** How long a person has to answer the prompt. */
const TOUCH_ID_TIMEOUT_MS = 60_000;

/** Why the helper did not authenticate. */
export type TouchIdFailureReason =
  /** No prompt can be shown in this shell: it has no screen. */
  | 'no-prompt'
  /** The prompt was shown and dismissed. */
  | 'dismissed'
  /** No answer within the time allowed. */
  | 'timeout'
  /** The Xcode command line tools, which build the helper, are not installed. */
  | 'no-tools'
  /** `swiftc` ran and did not build the helper, or ran out of time. */
  | 'not-built'
  /** This Mac has no authentication method set up. */
  | 'unavailable'
  /** The prompt was answered and the answer was not accepted, or the helper ended another way. */
  | 'failed';

export interface TouchIdFailure {
  reason: TouchIdFailureReason;
  /**
   * One line. The helper's own words: what it wrote on its error stream (the
   * system's error text and number), or what the system said of starting it.
   * After a timeout, that no answer came and in how many seconds, then what
   * the helper wrote. For a helper that was not built, the words of
   * `xcode-select` or of the compiler. Never a stored value: none of them is
   * handed one.
   */
  said: string;
  /**
   * The helper's exit code, or for `not-built` the compiler's. Null when the
   * one that failed was ended or never started, and for `no-tools`: neither
   * of them ran.
   */
  exitCode: number | null;
}

/** A session status, with the reason when the helper did not authenticate. */
export interface WarmSessionStatus extends SessionStatus {
  failure?: TouchIdFailure;
}

export interface WarmSessionOptions {
  /**
   * A program run in place of the compiled helper, on any system and without
   * asking `bioutil`. For tests only: nothing reads it from the environment,
   * config or a flag.
   */
  helper?: string;
  /** How long the helper may run. Default: TOUCH_ID_TIMEOUT_MS. For tests. */
  helperTimeoutMs?: number;
}

/** Hash of the Swift source to detect when recompilation is needed. */
const SWIFT_SOURCE_HASH = crypto.createHash('sha256').update(SWIFT_SOURCE).digest('hex').slice(0, 12);

/** Check if we're running on macOS. */
export function isMacOS(): boolean {
  return os.platform() === 'darwin';
}

/** Check if Touch ID hardware is available. */
export function isTouchIDAvailable(): boolean {
  if (!isMacOS()) return false;

  try {
    const result = execSync('bioutil -r -s', {
      encoding: 'utf-8',
      timeout: 5000,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return result.toLowerCase().includes('biometric');
  } catch {
    return false;
  }
}

/**
 * Ensure the Touch ID helper binary is compiled and up to date.
 * Compiles from Swift source on first run or when source changes.
 * Returns the path to the binary, or why there is none: what `xcode-select`
 * said where the Xcode command line tools are not installed, or what the
 * compiler said when it did not build the helper. For macOS only: the caller
 * has asked.
 */
export function buildTouchIdBinary(): { binary: string } | { failure: TouchIdFailure } {
  fs.mkdirSync(BIN_DIR, { recursive: true, mode: 0o700 });

  // Check if binary exists and is current
  const hashFile = TOUCHID_BINARY + '.hash';
  if (fs.existsSync(TOUCHID_BINARY) && fs.existsSync(hashFile)) {
    try {
      const existingHash = fs.readFileSync(hashFile, 'utf-8').trim();
      if (existingHash === SWIFT_SOURCE_HASH) {
        return { binary: TOUCHID_BINARY };
      }
    } catch {
      // Recompile
    }
  }

  // Without the command line tools `swiftc` is a stub that opens a window to
  // install them, so it is not started before this answers.
  try {
    execFileSync('/usr/bin/xcode-select', ['-p'], { timeout: 10_000, stdio: ['pipe', 'pipe', 'pipe'] });
  } catch (err) {
    return { failure: { reason: 'no-tools', said: saidBy(err, 'xcode-select gave no answer'), exitCode: null } };
  }

  // Write Swift source
  fs.writeFileSync(TOUCHID_SWIFT_SRC, SWIFT_SOURCE, { mode: 0o600 });

  // Compile
  try {
    execSync(
      `swiftc -O -o "${TOUCHID_BINARY}" "${TOUCHID_SWIFT_SRC}" -framework LocalAuthentication 2>&1`,
      {
        encoding: 'utf-8',
        timeout: 30000,
        stdio: ['pipe', 'pipe', 'pipe'],
      },
    );
    fs.chmodSync(TOUCHID_BINARY, 0o700);
    fs.writeFileSync(hashFile, SWIFT_SOURCE_HASH, { mode: 0o600 });
    return { binary: TOUCHID_BINARY };
  } catch (err) {
    // Compilation failed — clean up
    try { fs.unlinkSync(TOUCHID_SWIFT_SRC); } catch { /* ignore */ }
    const status = (err as { status?: unknown } | null)?.status;
    return {
      failure: {
        reason: 'not-built',
        said: saidBy(err, 'swiftc did not build the helper'),
        exitCode: typeof status === 'number' ? status : null,
      },
    };
  }
}

/** What a program that failed wrote on either stream, or the system's words for the failure where it wrote nothing. */
function saidBy(err: unknown, otherwise: string): string {
  const failed = (err ?? {}) as { stdout?: unknown; stderr?: unknown; message?: unknown };
  return oneLine(`${String(failed.stdout ?? '')}\n${String(failed.stderr ?? '')}`)
    || oneLine(String(failed.message ?? otherwise));
}

/** The lines of `text` that hold something, joined into one and cut to a length a terminal shows. */
function oneLine(text: string): string {
  const line = text.split(/\r?\n/).map(part => part.trim()).filter(part => part !== '').join(' | ');
  return line.length > 400 ? `${line.slice(0, 400)}...` : line;
}

/** The status of a session that was not warmed, with the reason. */
function notWarmed(ttl: number, failure: TouchIdFailure): WarmSessionStatus {
  return {
    warm: false,
    remainingSeconds: 0,
    expiresAt: '',
    authenticatedAt: '',
    ttlSeconds: ttl,
    tampered: false,
    failure,
  };
}

/**
 * Warm the session by triggering Touch ID authentication.
 *
 * On macOS: compiles (once) and runs a Swift binary that calls LAContext.
 * On other platforms: just writes session state (no biometric gate).
 *
 * Where the helper does not authenticate, nothing is written and the status
 * carries the reason (`failure`). A helper that cannot be built is one of
 * those reasons: the session is not started without the prompt.
 *
 * @param ttlSeconds - How long the session should remain warm
 * @returns Session status after warming
 */
export async function warmSession(ttlSeconds?: number, options: WarmSessionOptions = {}): Promise<WarmSessionStatus> {
  const ttl = ttlSeconds ?? 300;

  // A stand-in helper is run as the compiled one is on a Mac with Touch ID.
  if (options.helper !== undefined) {
    return authenticateWith(options.helper, ttl, options);
  }

  if (!isMacOS()) {
    // On non-macOS, just write session state (no biometric gate)
    writeSessionState(ttl);
    return getSessionStatus();
  }

  if (!isTouchIDAvailable()) {
    // No biometric hardware — write session without biometric gate
    writeSessionState(ttl);
    return getSessionStatus();
  }

  // Compile the Touch ID binary if needed
  const built = buildTouchIdBinary();
  if ('failure' in built) {
    return notWarmed(ttl, built.failure);
  }

  return authenticateWith(built.binary, ttl, options);
}

/** Run the helper (this triggers the actual biometric prompt) and write the session when it authenticates. */
function authenticateWith(binary: string, ttl: number, options: WarmSessionOptions): WarmSessionStatus {
  const failure = runTouchIdBinary(binary, ttl, options.helperTimeoutMs ?? TOUCH_ID_TIMEOUT_MS);
  if (failure) {
    return notWarmed(ttl, failure);
  }

  // Authentication succeeded — write session state
  writeSessionState(ttl);
  return getSessionStatus();
}

/**
 * Run the Touch ID binary.
 * @param binary - Path to the compiled binary
 * @param reuseDuration - LAContext reuse duration in seconds
 * @param timeoutMs - How long the person has to complete Touch ID
 * @returns null if authentication succeeded, and the reason if it did not
 */
function runTouchIdBinary(binary: string, reuseDuration: number, timeoutMs: number): TouchIdFailure | null {
  try {
    execFileSync(binary, [String(reuseDuration)], {
      timeout: timeoutMs,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return null;
  } catch (err) {
    const failed = (err ?? {}) as { status?: unknown; signal?: unknown; code?: unknown; stderr?: unknown; message?: unknown };
    const exitCode = typeof failed.status === 'number' ? failed.status : null;
    const wrote = oneLine(String(failed.stderr ?? ''));
    if (failed.code === 'ETIMEDOUT') {
      // Measured here: that no answer came. Whether a prompt was shown is not known.
      const none = `no answer in ${timeoutMs / 1000} seconds`;
      return { reason: 'timeout', said: wrote ? `${none}: ${wrote}` : none, exitCode: null };
    }
    if (exitCode === null) {
      // Never started, or ended by a signal: the system's words, not the helper's.
      const system = typeof failed.signal === 'string' ? `ended by ${failed.signal}` : oneLine(String(failed.message ?? 'the helper did not start'));
      return { reason: 'failed', said: wrote || system, exitCode: null };
    }
    const reason: TouchIdFailureReason =
      exitCode === HELPER_EXIT.noPrompt ? 'no-prompt'
        : exitCode === HELPER_EXIT.dismissed ? 'dismissed'
          : exitCode === HELPER_EXIT.unavailable ? 'unavailable'
            : 'failed';
    return { reason, said: wrote || 'the helper wrote nothing on its error stream', exitCode };
  }
}
