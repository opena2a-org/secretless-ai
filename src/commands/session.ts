import { parseDuration, unsupportedBackend, UnsupportedBackendError } from '../backends/config';
import { unlockKeychainCommand } from '../backends/keychain-refusal';
import { OS_KEYCHAIN_SWITCH } from '../backends/bounded-child';
import { warm, preloadCacheForWarmSession, type CachePreload } from '../session/warm';
import { getSessionStatus, MAX_SESSION_TTL_SECONDS } from '../session/session-state';
import { TOUCH_ID_TIMEOUT_MS, type TouchIdFailure } from '../session/touchid';
import { installDaemon, uninstallDaemon, isDaemonInstalled } from '../session/install';
import { probeLoginKeychain } from '../doctor';
import { detectAgentRuntime } from '../env';
import { formatRemainingTime, formatCommandError, CLI_BARE } from './utils';
import { escapeForDisplay } from '../display-safe';
import { EXIT_USAGE } from '../argv';

export interface RunWarmOptions {
  /** Default: this process's environment. Read for the AI agent runtime variables. */
  env?: NodeJS.ProcessEnv;
  /** Whether standard input is a terminal. Default: read from this process. */
  stdinIsTTY?: boolean;
  /** A program run in place of the Touch ID helper. For tests only: nothing reads it from the environment, config or a flag. */
  helper?: string;
  /** How long the helper may run. For tests. */
  helperTimeoutMs?: number;
  /** A program asked in place of `/usr/bin/security`. For tests only: nothing reads it from the environment, config or a flag. */
  securityProgram?: string;
}

/** The line `warm` prints when `--ttl` asks for more than the longest session. */
export function ttlCutLine(asked: string): string {
  return `  --ttl ${escapeForDisplay(asked)} is more than a session may last: cut to ${MAX_SESSION_TTL_SECONDS / 3600} hours.`;
}

/** The line under a failed helper: its own words, and its exit code when it had one. */
function helperLine(failure: TouchIdFailure): string {
  const exit = failure.exitCode === null ? '' : ` (exit ${failure.exitCode})`;
  return `  Touch ID helper: ${escapeForDisplay(failure.said)}${exit}`;
}

/** What to do about a helper that did not authenticate, in one line. `no-prompt` has lines of its own. */
function whatToDo(failure: TouchIdFailure): string {
  const again = `${CLI_BARE} warm`;
  switch (failure.reason) {
    case 'dismissed':
      return `  The prompt was dismissed. Run it again and answer the prompt: ${again}`;
    case 'timeout':
      return `  The prompt timed out after ${TOUCH_ID_TIMEOUT_MS / 1000} seconds. Run it again and answer within that time: ${again}`;
    case 'not-built':
      return `  The Touch ID helper could not be built. Install the Xcode command line tools (xcode-select --install), then run: ${again}`;
    case 'unavailable':
      return `  This Mac has no login password or Touch ID to ask for. Set one in System Settings, then run: ${again}`;
    case 'no-prompt':
      return `  No prompt can be shown in this shell. Run it in a terminal at the Mac's own screen: ${again}`;
    default:
      return `  The authentication did not succeed. Run it again: ${again}`;
  }
}

/**
 * Whether a session may start where the helper could show no prompt, and the
 * one line that says why or why not.
 *
 * It may when standard input is a terminal, no AI agent runtime is detected
 * (the test `secret get --force` uses) and the keychain answers one read in
 * this shell: a shell with no screen gets that answer only after the person
 * has typed the Mac's login password into `security unlock-keychain` there. The
 * agent runtime is looked at first, and under one the keychain is not asked.
 * Nothing is unlocked here and no password is asked for or read.
 */
function withoutPromptDecision(options: RunWarmOptions): { goOn: boolean; line: string } {
  const again = `${CLI_BARE} warm`;
  const agentRuntime = detectAgentRuntime(options.env ?? process.env);
  if (agentRuntime) {
    return {
      goOn: false,
      line: `  No prompt can be shown here, and an AI agent runtime is set (${agentRuntime}), so nothing else is taken as the authentication. Run it yourself in a terminal: ${again}`,
    };
  }
  if (!(options.stdinIsTTY ?? process.stdin.isTTY === true)) {
    return {
      goOn: false,
      line: `  No prompt can be shown here, and standard input is not a terminal, so nothing else is taken as the authentication. Run it in a terminal: ${again}`,
    };
  }
  const probe = options.securityProgram === undefined ? probeLoginKeychain() : probeLoginKeychain(options.securityProgram);
  if (probe === null) {
    return {
      goOn: false,
      line: `  No prompt can be shown here, and the keychain was not asked: ${OS_KEYCHAIN_SWITCH}=off is set. Unset it, then run: ${again}`,
    };
  }
  if (probe.answered !== true) {
    return {
      goOn: false,
      line: `  No prompt can be shown here, and the keychain does not answer in this shell. Unlock it, then run ${again}: ${unlockKeychainCommand(probe.defaultKeychain)}`,
    };
  }
  return {
    goOn: true,
    line: '  No prompt can be shown here; the keychain answers in this shell, so its unlock is taken as the authentication.',
  };
}

export async function runWarm(args: string[], options: RunWarmOptions = {}): Promise<number> {
  // Parse --ttl flag (accepts seconds or duration strings like 5m, 1h, 1d)
  let ttlSeconds: number | undefined;
  let ttlCut: string | undefined;
  let cacheTtlSeconds: number | undefined;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--ttl' && args[i + 1]) {
      const raw = args[++i];
      const parsed = parseDuration(raw);
      if (parsed > 0) {
        // A session lasts MAX_SESSION_TTL_SECONDS at most. The session file
        // is cut to that where it is written (writeSessionState); the cache
        // TTL was not, and is cut here. The number goes on as asked: it is
        // also the TTL a session mark is read with below.
        ttlCut = parsed > MAX_SESSION_TTL_SECONDS ? raw : undefined;
        cacheTtlSeconds = Math.min(parsed, MAX_SESSION_TTL_SECONDS);
        ttlSeconds = parsed;
      } else {
        // A value the flag cannot use: the session is not warmed, so it exits
        // EXIT_USAGE, as `cache ttl` with a duration it does not take does (#471).
        console.error(`\n  Invalid TTL: ${escapeForDisplay(raw)}. Examples: 300, 5m, 1h, 1d\n`);
        return EXIT_USAGE;
      }
    }
  }

  const noBroker = args.includes('--no-broker');

  // Before the session is read or warmed, and before "already warm" can be
  // answered: a session warmed for a backend this version does not implement
  // preloads nothing and would be reported as ready (#182).
  const unsupported = unsupportedBackend();
  if (unsupported) {
    console.error(formatCommandError(new UnsupportedBackendError(unsupported)));
    return 1;
  }

  console.log('\n  Secretless Session\n');

  // Check if already warm
  const current = getSessionStatus(ttlSeconds);
  if (current.warm) {
    console.log('  Session is already warm.');
    console.log(`  Expires in:   ${formatRemainingTime(current.remainingSeconds)}`);
    console.log(`  Expires at:   ${current.expiresAt}`);
    // The preload is run for a warm session too. The run that warmed it may
    // have met a store that refused, and it wrote the session mark all the
    // same: this is then the run made after unlocking the store, and with no
    // preload here it said "already warm", exited 0 and preloaded nothing
    // until the session ended. What the cache holds is served from it, so a
    // preload that went through asks the store for nothing.
    //
    // It is given no TTL and reads the session mark itself, with the mark's
    // own TTL. `current` was read with the TTL of `--ttl`, which calls a mark
    // warm whose own TTL ended long ago; this run authenticates nothing, so
    // for such a mark no store is opened, and it says so. No cache TTL is
    // written on this path.
    try {
      const preload = await preloadCacheForWarmSession();
      if (!preload) {
        console.log('  Cache:        not preloaded: the session\'s own TTL has ended, so no store was opened');
        console.log('                (to authenticate again and preload, run warm without --ttl)');
      } else {
        printCacheLine(preload);
        if (preload.refused) {
          printRefusal(preload);
          return 1;
        }
      }
    } catch (err) {
      console.error(`\n  Error: ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
    console.log();
    return 0;
  }

  // Said where a session is about to be started, since that is what is cut.
  // A run on a session that is warm already starts none.
  if (ttlCut !== undefined) console.log(ttlCutLine(ttlCut));
  console.log('  Warming session...');

  try {
    // The line of the decision, kept for the refusal: where the session goes
    // on it is printed at once, before the preload.
    let refusal: string | undefined;
    const result = await warm(ttlSeconds, !noBroker, {
      helper: options.helper,
      helperTimeoutMs: options.helperTimeoutMs,
      cacheTtlSeconds,
      withoutPrompt: (failure) => {
        const decision = withoutPromptDecision(options);
        if (decision.goOn) {
          console.log(helperLine(failure));
          console.log(decision.line);
        } else {
          refusal = decision.line;
        }
        return decision.goOn;
      },
    });
    if (!result.sessionWarm) {
      console.error(`  Session warming failed.${result.error ? ` ${result.error}` : ''}`);
      if (result.failure) {
        // The helper's own words, then what to do for that reason.
        console.error(helperLine(result.failure));
        console.error(`${refusal ?? whatToDo(result.failure)}\n`);
      } else {
        console.log('  Try again or check system authentication settings.\n');
      }
      return 1;
    }

    console.log('  Session is warm.\n');
    console.log(`  TTL:          ${result.session.ttlSeconds}s (${formatRemainingTime(result.session.ttlSeconds)})`);
    console.log(`  Expires at:   ${result.session.expiresAt}`);
    console.log(`  Touch ID:     ${result.startedWithoutPrompt ? 'no prompt shown (keychain unlock taken)' : result.touchIdUsed ? 'used' : 'not required'}`);

    // The preload as it went.
    const preload = result.cachePreload;
    if (preload) printCacheLine(preload);

    if (result.brokerStarted) {
      console.log('  Broker:       started (was not running)');
    } else if (result.brokerRunning) {
      console.log('  Broker:       running');
    } else {
      console.log('  Broker:       not running (start with: secretless-ai broker start)');
    }

    if (preload?.refused) {
      printRefusal(preload);
      return 1;
    }

    console.log('\n  You can now use AI tools without repeated auth prompts.');
    // The last line: how many values were preloaded and when the session
    // ends. A count and a time, never a name or a value.
    console.log(`  Preloaded ${result.cachePreloaded} value${result.cachePreloaded === 1 ? '' : 's'}. The session ends at ${result.session.expiresAt}.\n`);
    return 0;
  } catch (err) {
    console.error(`\n  Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

/**
 * The `Cache:` line: the preload as it went. A store that refused it is said
 * here and not as "nothing to preload": the first read of a secret meets the
 * same refusal, and this is the one place the person learns of it beforehand.
 * Names of entries are printed, and no value: the report holds none.
 */
function printCacheLine(preload: CachePreload): void {
  const refused = preload.refused;
  const counted = (n: number) => `${n} secret${n === 1 ? '' : 's'} preloaded`;
  if (!preload.needed) {
    console.log('  Cache:        no preload needed (the local backend asks for no prompt)');
  } else if (!refused) {
    console.log(preload.preloaded > 0
      ? `  Cache:        ${counted(preload.preloaded)}`
      : '  Cache:        nothing stored (the store answered and holds no entry)');
  } else if (preload.preloaded === 0) {
    console.log(`  Cache:        NOT preloaded: ${refused.reason}`);
  } else if (refused.names) {
    console.log(`  Cache:        ${counted(preload.preloaded)}, ${refused.names.length} NOT preloaded: ${refused.reason}`);
    console.log(`  Not read:     ${refused.names.map(escapeForDisplay).join(', ')}`);
  } else {
    const under = refused.prefixes.map((prefix) => `${prefix}/`).join(' and ');
    console.log(`  Cache:        ${counted(preload.preloaded)}, not preloaded: all under ${under}. ${refused.reason}`);
  }
}

/**
 * What follows a refused preload, on stderr, after every other line of the
 * report: the store's own words under its first line, as every other command
 * prints them (for a Keychain refusal, the cause and the command that unlocks
 * it), and what to do next. A line the store did not indent still lands
 * indented.
 */
function printRefusal(preload: CachePreload): void {
  const detail = preload.refused?.detail;
  if (detail) {
    const lines = detail.split('\n').map((line) => (line === '' || /^\s/.test(line) ? line : `  ${line}`));
    console.error(`\n${lines.join('\n')}`);
  }
  console.error('\n  The session is warm, but the store refused the preload: the next read of a');
  console.error('  secret that was not preloaded asks the store again and meets the same answer.');
  console.error('  Once the store answers, run this command again: it preloads what is missing.\n');
}

export function runInstall(args: string[]): number {
  const subcommand = args[0];

  if (subcommand === 'uninstall' || subcommand === 'remove') {
    const result = uninstallDaemon();
    console.log(`\n  ${result.message}\n`);
    return result.removed ? 0 : 1;
  }

  if (subcommand === 'status' || subcommand === 'check') {
    const installed = isDaemonInstalled();
    console.log(`\n  LaunchAgent: ${installed ? 'installed' : 'not installed'}`);
    if (!installed) {
      console.log('  Install: npx secretless-ai install');
    }
    console.log();
    return 0;
  }

  // Reject unknown subcommands
  if (subcommand && subcommand !== 'install') {
    console.error(`\n  Unknown install command: ${escapeForDisplay(subcommand)}`);
    console.log('  Usage:');
    console.log('    secretless-ai install              Install broker as login daemon');
    console.log('    secretless-ai install uninstall     Remove login daemon');
    console.log('    secretless-ai install status        Check installation status\n');
    return EXIT_USAGE;
  }

  // Default: install
  console.log('\n  Secretless Installer\n');

  const result = installDaemon();

  if (result.installed) {
    console.log(`  Platform:     ${result.platform}`);
    console.log(`  Plist:        ${result.plistPath}`);
    console.log(`  Daemon:       ${result.loaded ? 'loaded and running' : 'installed (not loaded)'}`);
    console.log();

    if (result.loaded) {
      console.log('  Broker daemon will start automatically on login.');
      console.log('  Warm your session: npx secretless-ai warm\n');
    }
    return 0;
  }
  console.log(`  ${result.message}\n`);
  return 1;
}
