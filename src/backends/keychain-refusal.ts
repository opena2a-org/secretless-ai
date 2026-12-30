/**
 * The macOS Keychain answered "User interaction is not allowed".
 *
 * `security` gives that answer (exit status 36, errSecInteractionNotAllowed)
 * when the keychain is locked and no dialog can be shown to unlock it. The
 * common case is a remote sign-in: macOS does not let a shell that came in
 * over SSH use the login keychain until it is unlocked in that shell. Measured
 * on 2026-12-25, 0.23.0, over SSH inside tmux: `secret set` and `secret list`
 * ended with that text and nothing that named the remote sign-in or the
 * command that unlocks the keychain from the same shell.
 *
 * This file is the one place that text is built. Every command that reads or
 * writes the Keychain prints what `keychainRefusalAdvice` returns, under its
 * own first line, and `doctor` gives the same command.
 *
 * It never unlocks the keychain, never asks for or reads the login password,
 * and never holds a stored value: its inputs are an exit status, the text
 * `security` printed, three environment variable names and a path.
 */

import * as os from 'os';
import * as path from 'path';
import type { BoundedChildResult } from './bounded-child';

/** `security` exit status for errSecInteractionNotAllowed (-25308). */
export const SECURITY_INTERACTION_NOT_ALLOWED_STATUS = 36;

const INTERACTION_NOT_ALLOWED_TEXT = /User interaction is not allowed/i;

/** The login keychain as a person types it: the shell expands `~`. */
export const LOGIN_KEYCHAIN_TYPED = '~/Library/Keychains/login.keychain-db';

/** The first line of the cause in a remote sign-in. One line, so it is found whole. */
export const REMOTE_SIGN_IN_CAUSE =
  'You are signed in over SSH: macOS does not let a remote shell use the login keychain until it is unlocked in that shell.';

/** The first line of the cause when the process is not in a remote sign-in. */
export const LOCAL_CAUSE =
  'The Keychain is locked, or its approval dialog was dismissed or could not be shown.';

/** What `doctor` calls the case. */
export const DOCTOR_REMOTE_KEYCHAIN_TITLE = 'signed in over SSH and the login keychain does not answer';

/** The variables sshd sets in the session it starts. Any one, non-empty, is a remote sign-in. */
const REMOTE_SIGN_IN_VARIABLES = ['SSH_CONNECTION', 'SSH_TTY', 'SSH_CLIENT'] as const;

/** Whether the process runs in a remote sign-in. Reads names from the environment, nothing else. */
export function isRemoteSignIn(env: Readonly<Record<string, string | undefined>> = process.env): boolean {
  return REMOTE_SIGN_IN_VARIABLES.some((name) => {
    const value = env[name];
    return value !== undefined && value !== '';
  });
}

/** Whether a `security` answer is "User interaction is not allowed": the status, or that text. */
export function isInteractionNotAllowed(status: number | null, output: string): boolean {
  return status === SECURITY_INTERACTION_NOT_ALLOWED_STATUS || INTERACTION_NOT_ALLOWED_TEXT.test(output);
}

/** The same question of a finished child. A child that timed out or never started gave no answer. */
export function childSaidInteractionNotAllowed(res: BoundedChildResult): boolean {
  if (res.spawnError || res.timedOut) return false;
  return isInteractionNotAllowed(res.status, `${res.stderr}\n${res.stdout}`);
}

/**
 * The path in what `security default-keychain` prints, or null when it holds
 * none. The line is the path in double quotes, indented:
 *
 *       "/Users/name/Library/Keychains/login.keychain-db"
 */
export function parseDefaultKeychain(stdout: string): string | null {
  const quoted = /^\s*"(.+)"\s*$/m.exec(stdout);
  if (quoted) return quoted[1];
  const bare = stdout.trim();
  return bare.startsWith('/') && !bare.includes('\n') ? bare : null;
}

/** A path as one shell word: bare when every character is plain, else in single quotes. */
function shellWord(word: string): string {
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, `'\\''`)}'`;
}

/**
 * The keychain as the unlock command names it: `~/Library/Keychains/login.keychain-db`
 * when the default keychain is the login keychain of this home (or was not
 * learned), and the path `security default-keychain` gave when it differs.
 */
export function keychainOperand(defaultKeychain: string | null | undefined, home: string = os.homedir()): string {
  if (!defaultKeychain) return LOGIN_KEYCHAIN_TYPED;
  const login = path.join(home, 'Library', 'Keychains', 'login.keychain-db');
  if (path.normalize(defaultKeychain) === login) return LOGIN_KEYCHAIN_TYPED;
  // A line break cannot be typed as part of one command line.
  if (/[\r\n\0]/.test(defaultKeychain)) return LOGIN_KEYCHAIN_TYPED;
  return shellWord(defaultKeychain);
}

/** The one command that unlocks the keychain, ready to copy. */
export function unlockKeychainCommand(defaultKeychain?: string | null, home?: string): string {
  return `security unlock-keychain ${keychainOperand(defaultKeychain, home)}`;
}

export interface KeychainRefusalContext {
  /** The process runs in a remote sign-in (isRemoteSignIn). */
  remote: boolean;
  /** What `security default-keychain` named, when it was asked and answered. */
  defaultKeychain?: string | null;
  /** The home directory the login keychain is under. Default: this user's. */
  home?: string;
}

/**
 * The cause and what to do about it, as the lines every command prints under
 * its own first line. The unlock command stands on a line of its own. The
 * second advice says what `backend set local` changes, because it moves where
 * new entries go and is not the first step for one refused call.
 */
export function keychainRefusalAdvice(context: KeychainRefusalContext): string {
  const unlock = unlockKeychainCommand(context.defaultKeychain, context.home);
  return [
    `  ${context.remote ? REMOTE_SIGN_IN_CAUSE : LOCAL_CAUSE}`,
    '',
    '  Unlock it with this one command, in this shell:',
    '',
    `    ${unlock}`,
    '',
    "  It asks for this Mac's login password. The password is typed into the",
    '  terminal and goes to macOS: secretless-ai does not read it or store it.',
    '  Then run the same secretless-ai command again.',
    '',
    '  Verify:  security default-keychain',
    `  Fix:     ${unlock}`,
    '  Or:      secretless-ai backend set local  to use the encrypted file store.',
    '           New entries then go to the encrypted file. Entries already in the',
    '           Keychain stay there until  secretless-ai migrate --from keychain --to local',
  ].join('\n');
}

/**
 * The error class of this refusal, as the tool's usage telemetry counts it:
 * one where the process was in a remote sign-in, one where it was not. The
 * class is the whole of what is counted. It holds no entry name, no path and
 * nothing `security` printed.
 */
export const KEYCHAIN_REFUSED_REMOTE = 'KEYCHAIN_REFUSED_REMOTE';
export const KEYCHAIN_REFUSED_LOCAL = 'KEYCHAIN_REFUSED_LOCAL';
export type KeychainRefusalClass = typeof KEYCHAIN_REFUSED_REMOTE | typeof KEYCHAIN_REFUSED_LOCAL;

/** The class of the refusal this process met, when it met one. */
let refusalOfThisRun: KeychainRefusalClass | null = null;

/**
 * The class of the Keychain refusal this run met, or null when it met none.
 * Most commands print the refusal and return a failing code, so no error
 * reaches the CLI's own handler: it asks here once the command has ended.
 */
export function keychainRefusalOfThisRun(): KeychainRefusalClass | null {
  return refusalOfThisRun;
}

/**
 * A Keychain call refused with "User interaction is not allowed". Its own
 * class, so a caller can tell this refusal from every other store error and
 * count it by whether the sign-in was remote. The message is the caller's
 * first line (and any scrubbed detail), a blank line and the advice.
 */
export class KeychainInteractionRefusedError extends Error {
  override readonly name = 'KeychainInteractionRefusedError';
  /** The advice alone, as `keychainRefusalAdvice` built it. */
  readonly advice: string;
  /** Whether the process was in a remote sign-in. */
  readonly remote: boolean;
  /** The class a usage event carries for it: the CLI reads an error's `code`. */
  readonly code: KeychainRefusalClass;

  constructor(head: string, context: KeychainRefusalContext) {
    const advice = keychainRefusalAdvice(context);
    super(`${head}\n\n${advice}`);
    this.advice = advice;
    this.remote = context.remote;
    this.code = context.remote ? KEYCHAIN_REFUSED_REMOTE : KEYCHAIN_REFUSED_LOCAL;
    // Built only where the Keychain gave that answer, so this is the one
    // place a run's refusal is noted.
    refusalOfThisRun = this.code;
  }
}

/**
 * How long `doctor` waits for the login keychain to say whether it is locked.
 *
 * The value is the builder's, with its basis: 5 seconds. A keychain that
 * answers does so in milliseconds, and `doctor` asks only in a remote
 * sign-in, where no dialog can appear for a person to answer. Five seconds
 * covers a slow start of `security` on a loaded machine and keeps `doctor`
 * from waiting the 30 seconds a read or a write may.
 */
export const DOCTOR_KEYCHAIN_PROBE_TIMEOUT_MS = 5_000;

/** What `doctor` learned of the login keychain in a remote sign-in. */
export interface RemoteKeychainProbe {
  /** The keychain said "User interaction is not allowed". */
  refused: boolean;
  /** `show-keychain-info` exited 0: the keychain answers in this shell. Not set by a probe that was handed in. */
  answered?: boolean;
  /** What `security default-keychain` named, when it answered. */
  defaultKeychain: string | null;
}
