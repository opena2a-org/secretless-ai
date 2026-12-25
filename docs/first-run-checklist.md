# First-run checklist

<!-- src/first-run-checklist.test.ts runs the checks on this page. Each "check:" comment names the command whose output the block under it shows. -->
<!-- src/first-run-checklist-not-confirmed.test.ts runs the checks in the states where they do not confirm. Each "does not confirm:" comment names the command and the state in which it prints the block under it. -->

Setup is not finished when `init` exits 0. It is finished when the tool has confirmed each part works. Run these six checks in order in a project you have just set up with `secretless-ai init`. For each one, this page gives the command, the line that means it worked and the exit code. If you get something else, the page linked in that step explains it.

This page only confirms. [Getting started](getting-started.md) explains what each command does and how to set the project up. Without a global install ([Install](install.md)), put `npx` in front of each command.

The full output of every command on this page, as the built tool printed it, is in [the captured run](captures/first-run-checklist.txt). The lines shown under "If it does not confirm", and the verdict of a project set up for Cursor only, come from [the runs that did not confirm](captures/first-run-not-confirmed.txt).

Blocks marked trimmed leave out lines. Every other block is the whole output, apart from the blank lines before and after it. No line was changed.

## 1. `secretless-ai status`

```bash
secretless-ai status
```

In a project holding a `.claude/` directory, trimmed:

<!-- check: status in a project holding .claude/ -->

```
  ── Verdict ─────────────────────────────────────────────────
  Protected (3 observations need attention)
```

In a project set up for Cursor only, trimmed:

<!-- check: status in a project holding .cursor/ -->

```
  ── Verdict ─────────────────────────────────────────────────
  Advisory only: instructions for Cursor, which nothing enforces (7 observations need attention)
```

Exit code: 0, with either verdict.

- `Protected` means a Claude Code hook or deny rule refuses a credential file before Claude Code reads it.
- `Advisory only` means the project was set up through instruction files alone. The tool is asked not to read credential files, and nothing stops it if it does.

The observations marked `⚠` each name a command; they do not stop the verdict counting.

If it does not confirm: in a folder where `init` was not run, trimmed:

<!-- does not confirm: status, init was not run -->

```
  Not protected. Run `secretless-ai init` to install hooks.
```

See [Troubleshooting: `status` says Not protected](troubleshooting.md#status-says-not-protected).

If you expected `Protected` and the project was set up for Cursor only, trimmed:

<!-- does not confirm: status, a project set up for Cursor only -->

```
  Advisory only: instructions for Cursor, which nothing enforces (7 observations need attention)
```

See [Troubleshooting: `status` says Advisory only, not Protected](troubleshooting.md#status-says-advisory-only-not-protected). Both exit 0, so read the verdict, not the exit code.

## 2. `secretless-ai verify`

```bash
secretless-ai verify
```

Trimmed:

<!-- check: verify -->

```
  AI context: clean (no credentials found)

  WARN No API keys found in env vars.
```

The line that confirms this step is `AI context: clean (no credentials found)`. Exit code: 1 while the `WARN` line is printed, because no known API key variable is set in this shell, which is expected before you store a key.

For the `WARN` line, see [Troubleshooting: `verify` warns that no API keys were found](troubleshooting.md#verify-warns-that-no-api-keys-were-found).

If it does not confirm: with a made-up token in `CLAUDE.md`, trimmed:

<!-- does not confirm: verify, a made-up token in CLAUDE.md -->

```
  FAIL Credentials found in AI context or transcripts.
```

Exit code: 1. A credential is in a file an AI tool reads; the lines above this one name the file and line. See [I want to keep my API keys out of AI tools](use-cases/protect-my-credentials.md#step-2-verify-protection).

## 3. `secretless-ai scan`

```bash
secretless-ai scan
```

<!-- check: scan -->

```
  Secretless Scanner

  No hardcoded credentials found.

  Verify keys are working: npx secretless-ai verify
```

Exit code: 0.

If it does not confirm: with a made-up token in `app.js`, trimmed:

<!-- does not confirm: scan, a made-up token in app.js -->

```
  1 credential found
```

Exit code: 1. Each finding names its file and line and carries a `Fix:` line. `scan` also exits 1 when it could not read every file. See [Scan coverage and exit codes](scanning.md).

## 4. Store one secret and see its name in `secretless-ai secret list`

```bash
secretless-ai secret set FIRST_RUN_WORD
secretless-ai secret list
```

Type the value at the hidden prompt. For this check, use a plain word, not a real key. The output below was captured with the word piped in on standard input. In a terminal, `secret set` asks whether to add the shell profile hook instead of printing the two lines about the shell profile ([The shell profile hook](use-cases/shell-profile-hook.md)).

<!-- check: secret set -->

```
  Stored: FIRST_RUN_WORD (5 chars, alphanumeric)
  Shell profile not changed: there is no terminal to ask on before editing ~/.zshenv.
  To give one command this secret:  secretless-ai run --only FIRST_RUN_WORD -- <command>
  The next `secretless-ai secret set` run in a terminal asks again.
```

<!-- check: secret list -->

```
  1 secret(s):

    FIRST_RUN_WORD

  Scope: global (local backend) — shared across all projects on this machine
```

The lines that confirm this step are `Stored: FIRST_RUN_WORD` and the name `FIRST_RUN_WORD` under `1 secret(s):`. Exit code: 0 for both commands. The scope line names the backend that holds the secret. These outputs were captured with the `local` backend; with no backend set, a Mac stores the secret in its keychain and the line reads `keychain-macos`.

If it does not confirm: with no backend set and `SECRETLESS_OS_KEYCHAIN=off` in the environment, `secret set` exits 1, trimmed:

<!-- does not confirm: secret set, no backend set -->

```
  Error: /usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.
```

See [Troubleshooting: `secret set` says the keychain was not started](troubleshooting.md#secret-set-says-the-keychain-was-not-started).

`secret list` then exits 0 and shows no name, trimmed:

<!-- does not confirm: secret list, no backend set -->

```
  No secrets stored.
```

The `Scope:` line under it names the backend that was listed. See [Storage backends](use-cases/storage-backends.md) for how to see and switch the backend.

## 5. `secretless-ai run --only NAME -- <command>`

```bash
secretless-ai run --only FIRST_RUN_WORD -- sh -c 'echo "FIRST_RUN_WORD has ${#FIRST_RUN_WORD} characters"'
```

<!-- check: run -->

```
FIRST_RUN_WORD has 5 characters
```

The confirming line names the length you stored in step 4, not 0. Exit code: the command's own, here 0.

If it does not confirm: with nothing stored under the name, trimmed:

<!-- does not confirm: run, nothing stored under the name -->

```
  Error: Requested secret not found in the store: FIRST_RUN_WORD
```

Exit code: 1, and the command was not run. See [Troubleshooting: `run --only` says the secret is not found](troubleshooting.md#run---only-says-the-secret-is-not-found).

## 6. `secretless-ai doctor`, when an earlier line differs

Run this when one of steps 1 to 5 printed something other than the line this page shows, or when `status` or `verify` prints `Diagnose: npx secretless-ai doctor`.

```bash
secretless-ai doctor
```

In a scratch home directory with one secret stored and no shell profile:

<!-- check: doctor, last line -->

```
  Secretless Doctor

  Platform: darwin
  Shell:    zsh

  Shell profiles:
    - ~/.zshenv (RECOMMENDED): not found
    - ~/.zshrc (interactive-only): not found
    - ~/.zprofile (login-only): not found

  Findings:
    [INFO] No API keys found in the environment or in shell profiles.

  Git credentials:
    + No plaintext credential in ~/.git-credentials, ~/.config/git/credentials, ~/.netrc, ~/_netrc
    + No credential.helper set to store

  No API keys found in the environment or in shell profiles. The secret store (local backend) holds 1 secret. List them: npx secretless-ai secret list
```

The last line names the next command to run. Exit code: 0.

If it does not confirm: when `~/.zshrc` alone exports `ANTHROPIC_API_KEY` and the environment does not hold it, trimmed:

<!-- does not confirm: doctor, ~/.zshrc alone exports ANTHROPIC_API_KEY -->

```
    [ERROR] ANTHROPIC_API_KEY is in ~/.zshrc (interactive-only) but not available in subprocesses
  BROKEN: Keys are not available to subprocesses.
```

Exit code: 1. See [Run doctor: A key in the interactive-only profile](use-cases/run-doctor.md#2-a-key-in-the-interactive-only-profile-broken).

If `doctor` reports any other finding marked other than `[INFO]`, or a git credential line not marked `+`, see [Run doctor](use-cases/run-doctor.md), which gives the meaning and the fix for each line. If your message is on no page, see [Troubleshooting](troubleshooting.md#if-your-message-is-not-here).

To remove the word stored for this check, run `secretless-ai secret rm FIRST_RUN_WORD`.

## How these outputs were captured

Every output block on this page that shows a check confirming was captured from the CLI built from this repository with `npm run build`, version 0.23.1, run as `secretless-ai` through `dist/cli.js`, the file the package's `bin` entry names. The runs were on macOS with zsh, in a new temporary project folder holding an empty `.claude/` directory (and, for the `Advisory only` verdict, a second one holding a `.cursor/` directory), after `secretless-ai init`. They used a temporary `HOME`, `OPENA2A_TELEMETRY=off` so no usage event was sent, and `SECRETLESS_OS_KEYCHAIN=off` so the machine's keychain was not touched. With the keychain off and no backend set, `secret set` is refused, so `secretless-ai backend set local` was run in the temporary `HOME` before step 4. The value stored in step 4 was a plain five-letter word piped in on standard input; it is not shown here.

The blocks under "If it does not confirm" are from the same version, with a temporary `HOME`, `OPENA2A_TELEMETRY=off` and `SECRETLESS_OS_KEYCHAIN=off`. [Their capture](captures/first-run-not-confirmed.txt) says how each state was set up.
