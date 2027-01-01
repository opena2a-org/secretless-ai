# Troubleshooting

This page lists messages a new user meets on a first run, what each one means and the command that fixes it. [Getting started](getting-started.md) shows what each step prints when it works; come here when a step prints something else.

Run this first:

```bash
secretless-ai doctor
```

`doctor` reads your shell profiles, the API key variables set in this shell and the plaintext git credential files, and ends with a line that names the next step. Before any secret is stored, it ends:

```
  No keys stored yet. Store one: npx secretless-ai secret set NAME
```

The commands below write `secretless-ai`. Without a global install ([Install](install.md)), put `npx` in front of each command.

## `init` exits 1 and says it could not update .claude/settings.json

`init` prints, trimmed:

```
  Configured: none

  Could not update .claude/settings.json

    Secretless did not modify the file, so nothing was lost:
      Expected double-quoted property name in JSON at position 31 (line 1 column 32)

    Claude Code settings must be strict JSON. Comments (//) and
    trailing commas are not valid, though some editors write them.

    No deny patterns and no hook wiring were installed, so Claude Code
    is not protected in this project yet.

  Verify: node -e 'JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"))' .claude/settings.json
  Fix:    remove the comments and trailing commas, then re-run: secretless-ai init
```

The project's `.claude/settings.json` holds a comment or a trailing comma, so `init` left Claude Code not configured and exits 1, as [step 1 of Getting started](getting-started.md#step-1-set-up-the-project) says. Remove them until the `Verify:` command prints nothing and exits 0, then run:

```bash
secretless-ai init
```

```
  Configured: Claude Code (1 of 1 detected)
    Enforced: Claude Code (guard hook and deny patterns)

  Modified:
    ~ .claude/settings.json (added 147 deny patterns)
```

## `status` says Not protected

```
  ── Verdict ─────────────────────────────────────────────────
  Not protected. Run `secretless-ai init` to install hooks.
```

`init` has not been run in this folder, so no hook, deny rule or instruction file is in place. Run it in the root of the project:

```bash
secretless-ai init
secretless-ai status
```

```
  ── Verdict ─────────────────────────────────────────────────
  Protected (3 observations need attention)
```

## `status` says Advisory only, not Protected

In a project holding a `.cursor/` directory, trimmed:

```
  ⚠ Claude Code hook not installed                                                     → for Claude Code: mkdir -p .claude && secretless-ai init
  ✓ Tool instructions: Cursor (advisory, not enforced)

  ── Verdict ─────────────────────────────────────────────────
  Advisory only: instructions for Cursor, which nothing enforces (7 observations need attention)
```

The project was set up through instruction files alone, which the tool is asked to follow and nothing enforces; [step 2 of Getting started](getting-started.md#step-2-confirm-the-setup) says what each verdict means. Only Claude Code gets `Protected`. If you use Claude Code in this project, give it a `.claude/` directory and run `init` again:

```bash
mkdir -p .claude && secretless-ai init
secretless-ai status
```

```
  Configured: Claude Code, Cursor (2 of 2 detected)
    Enforced: Claude Code (guard hook and deny patterns)
    Advisory: Cursor (instruction file, nothing enforces it)
```

```
  ── Verdict ─────────────────────────────────────────────────
  Protected (3 observations need attention)
```

If you use only Cursor, GitHub Copilot, Windsurf or Cline, `Advisory only` is the verdict that setup gets, and no command changes it. [Cursor, Copilot, Windsurf, Cline and Aider](use-cases/other-ai-tools.md#3-what-advisory-only-means) says what the instruction file asks of each tool.

## `secret set` says the keychain was not started

```
  Error: /usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.

  Nothing was read from or written to any store.

  Verify:  printenv SECRETLESS_OS_KEYCHAIN
  Fix:     unset SECRETLESS_OS_KEYCHAIN
```

With no backend set, a Mac stores secrets in its keychain, and `SECRETLESS_OS_KEYCHAIN=off` in your environment stops Secretless from opening it, so nothing was stored. Run `unset SECRETLESS_OS_KEYCHAIN` to use the keychain, or keep the keychain out of it and store secrets in the AES-256-GCM encrypted file:

```bash
secretless-ai backend set local
secretless-ai secret set DEMO_WORD
```

```
  Backend set to: local
```

```
  Stored: DEMO_WORD (7 chars, alphanumeric)
```

`secretless-ai backend` prints the backend in use and why it was chosen.

## Over SSH on macOS

A command that reads or writes a stored secret (`secret set`, `secret get`, `secret list`, `secret rm`, `run`, `env`, `backend list`, `setup`) stops with `User interaction is not allowed` and, under it, the line `You are signed in over SSH: macOS does not let a remote shell use the login keychain until it is unlocked in that shell.`

That is the cause. The login keychain is unlocked for the session at the Mac's own screen, and a shell that came in over SSH is a different session: macOS cannot show it the unlock dialog, so it refuses. Secretless reads the remote sign-in from `SSH_CONNECTION`, `SSH_TTY` or `SSH_CLIENT`, which a tmux or screen session started from that shell still carries. Where none of them is set, the first line says the keychain is locked and the rest of the message is the same. The message prints the one command that unlocks the keychain from that same shell:

```bash
security unlock-keychain ~/Library/Keychains/login.keychain-db
```

It asks for the Mac's login password. You type it into the terminal and it goes to macOS; Secretless does not ask for it, read it or store it, and never runs this command for you. Then run the same `secretless-ai` command again. When the default keychain is not the login keychain, the message names the path `security default-keychain` returns in place of this one.

On the macOS Keychain, `secret list` and `secret list --all-profiles` ask for each entry's attributes and not for its value. Where one entry cannot be read they list the others, name the entry that was not read, and exit 1 with the count; `--all-profiles` marks it `NOT READ` under its profile and prints the cause and the command after the profiles. An entry that answers for its attributes is listed, exit 0, even where the Keychain would refuse its value, so the listing ends with `Values not checked:`, the number of names listed that way, and the command that checks one: `secretless-ai secret show NAME` reads the value, never prints it, and exits 1 when it is refused. `--json` gives the number as `valuesNotChecked`, and `--all-profiles` gives it for each profile. A name the key index holds and the Keychain has no entry for is not listed: a line after the list, `Not listed:`, gives the number of such names, and the exit stays 0.

The other backends list this way:

- `vault`, `1password` and `gcp-sm` list through the store's own listing of names and request no value, so an entry whose value your credential may not read is listed too. Their listing ends with the same `Values not checked:` line, with the number of names listed, and `--json` gives it as `valuesNotChecked`.
- On Vault, each listed name is confirmed by its metadata, which says whether the entry was deleted. A name Vault lists whose latest version is deleted, destroyed or absent is not printed: a line after the list, `Not listed:`, gives the number of such names, and the exit stays 0. `--json` gives the number as `withoutCurrentVersion`, and `--all-profiles` gives it for each profile. A deletion time (Vault sets one ahead of time under `delete_version_after`) is compared with this machine's clock, not Vault's: where this clock runs ahead, an entry near its scheduled deletion is counted there a little early. A token that may list and may not read `metadata` gets deleted names in the list as well.
- The Linux keyring has no call that answers for an entry without its value, so each value is looked up and dropped.
- The `local` store is one encrypted file, decrypted whole for any read.

`secretless-ai warm` is not stopped by this, and says it. It warms the session and starts the broker as it does anywhere, and then prints one of three lines for its preload of the stored secrets: `Cache:        3 secrets preloaded`, `Cache:        nothing stored (the store answered and holds no entry)`, or `Cache:        NOT preloaded:` and the first line of the Keychain's refusal. After the last it prints the same cause and command as above and exits 1, because the first `run` or `secret get` of that shell would meet the same refusal. Unlock the keychain and run `warm` again: the session is warm already by then, so it prints `Session is already warm.`, and it runs the preload all the same and prints the `Cache:` line for it, exit 0 once the keychain answers. If the session's own TTL has ended by then, `warm` authenticates again first; given `--ttl` there, it can print `Session is already warm.` with `Cache:        not preloaded: the session's own TTL has ended, so no store was opened`, and then `warm` without `--ttl` is the command to run. This holds on a Mac with no backend configured as well, where the secrets are in the Keychain. Earlier versions printed `Cache:        no secrets to preload` and exited 0 in this case.

`secretless-ai verify` reads environment variables and AI-context files and no stored secret, so it is not stopped by this. In a remote sign-in whose login keychain does not answer, it prints `You are signed in over SSH and the login keychain does not answer, so a stored secret cannot be read or written from this shell.` and the same cause and command above its verdict; the verdict and the exit code are what they would be without it. `secretless-ai doctor` reports the same case as `signed in over SSH and the login keychain does not answer`, with the same command. Both ask the keychain only in a remote sign-in.

The second way out keeps the keychain out of it:

```bash
secretless-ai backend set local
```

After it, new entries go to the AES-256-GCM encrypted file. Entries already in the keychain stay there until `secretless-ai migrate --from keychain --to local`, which has to read them and so needs the keychain unlocked once. It changes where every later secret is stored, so it is not the first step for one refused command.

The third way out is for `secretless-ai warm` on a Mac with Touch ID. A remote shell has no screen, so the Touch ID prompt cannot be shown in it. Unlock the keychain in that shell with the command above, then run `warm` in the same shell:

```bash
secretless-ai warm --ttl 8h
```

```
  Secretless Session

  Warming session...
  Touch ID helper: error: this session has no screen, so no prompt can be shown in it: User interaction required. (com.apple.LocalAuthentication -1004) (exit 3)
  No prompt can be shown here; the keychain answers in this shell, so its unlock is taken as the authentication.
  Session is warm.

  TTL:          28800s (8h 0m)
  Expires at:   2027-01-01T21:33:38.954Z
  Touch ID:     no prompt shown (keychain unlock taken)
  Cache:        3 secrets preloaded
  Broker:       not running (start with: secretless-ai broker start)

  You can now use AI tools without repeated auth prompts.
  Preloaded 3 values. The session ends at 2027-01-01T21:33:38.954Z.
```

The words after `Touch ID helper:` in this block are a stand-in's, in the form the helper writes: the compiled helper was not run for this page, and the system's text on your Mac may differ. In your shell the line holds the helper's own words: what it wrote on its error stream, with the system's error text and number, and its exit code. `warm` then asks the keychain one question, whether it answers in this shell, with `security show-keychain-info`. It unlocks nothing and asks for no password. The last line gives the count of values preloaded and the time the session ends, never a name or a value. It is printed by a run that has just warmed the session and exits 0: where the store refuses the preload, `warm` exits 1 without it.

`warm` goes on without the prompt only when all of these hold: the helper says no prompt can be shown, standard input is a terminal, no AI agent runtime is detected (the test `secret get --force` uses), and the keychain answers. Under an AI agent runtime it never goes on, and it does not ask the keychain. Where the keychain does not answer, it writes no session, preloads nothing and exits 1 with the unlock command:

```
  Warming session...
  Session warming failed.
  Touch ID helper: error: this session has no screen, so no prompt can be shown in it: User interaction required. (com.apple.LocalAuthentication -1004) (exit 3)
  No prompt can be shown here, and the keychain does not answer in this shell. Unlock it, then run secretless-ai warm: security unlock-keychain ~/Library/Keychains/login.keychain-db
```

Here too the words after `Touch ID helper:` are a stand-in's, in the form the helper writes, and the system's text on your Mac may differ.

Where a prompt can be shown, the prompt is still required. The helper says no prompt can be shown only in a session that has no screen, as a shell that came in over SSH is; in a session that has a screen it never says so, and `warm` does not go on by the keychain there. A prompt that was dismissed, or not answered within 60 seconds, ends `warm` with exit 1, the helper's line and a line that says which of the two it was; the unlocked keychain is not taken in its place. On a Mac with Touch ID where the helper cannot be built, `warm` exits 1 with what the compiler said and names `xcode-select --install`.

With [telemetry](../README.md#telemetry) on, a run the Keychain refused this way is counted by whether the sign-in was remote. A run that ends in an error sends an `error` event with the fields of every usage event, whose name is the command and the error's class joined by a colon. For this refusal the class is `KEYCHAIN_REFUSED_REMOTE` or `KEYCHAIN_REFUSED_LOCAL`, as in `run:KEYCHAIN_REFUSED_REMOTE`, and a command that prints the refusal and exits 1 sends the event after its command event. No entry name, no path and nothing the Keychain printed is in it. `OPENA2A_TELEMETRY_DEBUG=print` shows each event as it is sent.

## A stored secret is empty in a new terminal

`secret set` leaves your shell profile as it is when the value is piped in, when its question is answered no, or when `--no-shell-hook` is given. With the value piped in, it prints:

```
  Stored: DEMO_WORD (7 chars, alphanumeric)
  Shell profile not changed: there is no terminal to ask on before editing ~/.zshenv.
  To give one command this secret:  secretless-ai run --only DEMO_WORD -- <command>
  The next `secretless-ai secret set` run in a terminal asks again.
```

A new terminal then prints `DEMO_WORD has 0 characters` for `echo "DEMO_WORD has ${#DEMO_WORD} characters"`. The secret is in the store; nothing exports it into new shells. To give it to one command, which needs no hook:

```bash
secretless-ai run --only DEMO_WORD -- sh -c 'echo "DEMO_WORD has ${#DEMO_WORD} characters"'
```

```
DEMO_WORD has 7 characters
```

To have every new terminal receive every stored secret, store the secret again in a terminal, type the value at the hidden prompt and answer `y`, trimmed:

```bash
secretless-ai secret set DEMO_WORD
```

```
  Enter value for DEMO_WORD (input hidden): 
  Stored: DEMO_WORD (7 chars, alphanumeric)
  Add a hook to ~/.zshenv that exports every stored secret in each new shell? [y/N] y
  Shell hook installed in ~/.zshenv
  Run: source ~/.zshenv   (or open a new terminal)
```

The hook exports every stored secret in each new shell, as its question says; `run --only` gives one command only the secrets it names. [The shell profile hook](use-cases/shell-profile-hook.md) shows when `secret set` asks, the two lines the hook writes, how to check for them and how to remove them.

## `run --only` says the secret is not found

```
  Error: Requested secret not found in the store: DEMO_WROD

  Nothing was injected and the command was not run.

  Did you mean:  DEMO_WROD -> DEMO_WORD

  Verify:  secretless-ai secret list
  Fix:     secretless-ai secret set DEMO_WROD
```

A name after `--only` is not in the store, so the command did not run; [step 4 of Getting started](getting-started.md#step-4-run-one-command-with-the-secret) covers this case. The `Did you mean:` line appears when a stored name is close. Correct the name to one that `secretless-ai secret list` prints, or store the missing one with `secretless-ai secret set NAME`:

```bash
secretless-ai run --only DEMO_WORD -- sh -c 'echo "DEMO_WORD has ${#DEMO_WORD} characters"'
```

```
DEMO_WORD has 7 characters
```

If the miss names another profile, as in `DEMO_TEAM_NAME is stored in profile team, not in profile home.`, [Named profiles: What a miss hint means](use-cases/named-profiles.md#what-a-miss-hint-means) explains it.

## Unknown command

```
Unknown command: protect
Run `secretless-ai --help` for the list of commands.
```

The word after `secretless-ai` is not a command, so nothing ran and the exit code is 2. List the commands and run the one you meant, here `protect-mcp`:

```bash
secretless-ai --help
secretless-ai protect-mcp
```

[Commands](commands.md) describes them, and [Exit codes and scan coverage](commands.md#exit-codes-and-scan-coverage) says what each exit code means.

## `verify` warns that no API keys were found

```
  AI context: clean (no credentials found)

  WARN No API keys found in env vars.

  ── Next Steps ──────────────────────────────────────────────
  Diagnose: npx secretless-ai doctor
```

`verify` exits 1 because no known API key variable is set in this shell, which is expected before you store one; [step 2 of Getting started](getting-started.md#step-2-confirm-the-setup) explains it. The line that says the setup works is `AI context: clean`. To see what this machine holds, run:

```bash
secretless-ai doctor
```

[Run doctor](use-cases/run-doctor.md) says what each line it prints means and the command that fixes each problem.

## Messages with their own page

Each message below has a page that shows it in full, what it means and the steps that clear it. The words quoted here are taken from that page.

- **Claude Code refused a read or a command** with a reason that starts `Secretless: blocked`, such as `Secretless: blocked access to secret file matching pattern '.env'`: [Claude Code was blocked from a file or a command](use-cases/claude-code-blocked.md).
- **Claude Code did not send a prompt** and showed `Secretless: prompt not sent: it holds a value that matches the GitHub Token pattern.` or `Secretless: prompt not sent: it holds the value of your stored secret MY_NOTE.`: [My prompt was refused](use-cases/prompt-refused.md).
- **An MCP server stopped starting after `protect-mcp`**, and the entry's command run by hand printed a line that begins `secretless-mcp:`, such as `secretless-mcp: Vault directory not found:` or `secretless-mcp: Failed to start weather-mcp-server: spawn weather-mcp-server ENOENT`, or the shell printed `permission denied: <repo>/dist/mcp-wrapper.js`: [An MCP server will not start after its config was protected](use-cases/mcp-server-not-starting.md).
- **`init` exited 1 and printed `Not configured:`** with a refused path on the line under it, such as `.windsurfrules is a symbolic link (Windsurf)`. This is a different message from the one about `.claude/settings.json` [above](#init-exits-1-and-says-it-could-not-update-claudesettingsjson): [init exited 1: what the refused path line means](use-cases/init-refused-path.md).
- **A vault command stopped with an error about identity.json**, such as `Error: ~/.opena2a/aim-core/identity.json holds no agent identity (no agentId, publicKey or secretKey).` or `Error: Vault exists, but no agent identity could be read from ~/.opena2a/aim-core.`: [I got an error about identity.json](use-cases/identity-file-errors.md).
- **A secret command refused the configured backend** with `Error: Backend "quantum-vault" is not supported by secretless-ai 0.23.1.`, or a report command such as `backend`, `status` or `verify` printed `secret store not read: backend quantum-vault is not supported by this version`: [Storage backends](use-cases/storage-backends.md).
- **`run --only` or `secret get` missed and named another profile**: `DEMO_TEAM_NAME is stored in profile team, not in profile home.` The entry [`run --only` says the secret is not found](#run---only-says-the-secret-is-not-found) covers the miss itself: [Named profiles: What a miss hint means](use-cases/named-profiles.md#what-a-miss-hint-means).
- **`status` says `Advisory only`** for Cursor, GitHub Copilot, Windsurf or Cline. The entry [`status` says Advisory only, not Protected](#status-says-advisory-only-not-protected) covers it: [What "Advisory only" means](use-cases/other-ai-tools.md#3-what-advisory-only-means).
- **Every broker grant is refused after the broker was started with `--aim-url`**: the agent gets `HTTP 403` with `{"error":"denied"}`, `broker start` prints `Grants are denied until AIM answers.`, and the audit log gives the reason `aim-lookup-unavailable`, `aim-agent-unknown` or `aim-agent-unverified`: [Grants checked against AIM](use-cases/broker-aim-grants.md).
- **`doctor` ended with `BROKEN: Keys are not available to subprocesses.`** or `DEGRADED: Keys work in your terminal but may fail in subprocesses.`, after an `[ERROR]` or `[WARN]` line that names a key and a profile. A profile that only interactive or login shells read exports the key, so Claude Code's Bash tool, a CI step or a script does not see it; `doctor --fix` copies the export line into the profile every shell reads: [Run doctor: A key in the interactive-only profile](use-cases/run-doctor.md#2-a-key-in-the-interactive-only-profile-broken).
- **`doctor` ended with `DEGRADED: A shell profile holds a secret in plain text.`**, after a line such as `[WARN] EXAMPLE_TOKEN is stored in plain text in ~/.zshenv (line 2)`. The profile writes the value out; store it with `secret set` and delete the export line, which `--fix` does not do: [Run doctor: A secret in plain text in a profile](use-cases/run-doctor.md#4-a-secret-in-plain-text-in-a-profile-degraded).
- **`doctor` printed a `[WARN]` line under `Git credentials:`**, such as `[WARN] ~/.git-credentials holds 1 plaintext credential line (line 1) for git.example.com`. Git keeps a token in plain text there; the warning changes neither the verdict nor the exit code: [Run doctor: A credential in a git credential file](use-cases/run-doctor.md#5-a-credential-in-a-git-credential-file).
- **`doctor` ended with `Not checked: ~/.zshenv (EACCES). Export lines in these files were not read.`** The profile exists but could not be read, so nothing in it was checked: [Run doctor: Other endings](use-cases/run-doctor.md#6-other-endings).
- **`secret set` printed `Shell profile not changed: there is no terminal to ask on before editing ~/.zshenv.`**, or, after a yes, a line that ends `is not on PATH, so the hook runs this copy by its full path:`. The entry [A stored secret is empty in a new terminal](#a-stored-secret-is-empty-in-a-new-terminal) covers the first: [The shell profile hook](use-cases/shell-profile-hook.md#1-which-commands-offer-or-write-the-hook-and-when).
- **`install uninstall` exited 1 with `Broker daemon is not installed (no plist found).`**, or `cache clear` printed `No cache file found.` There was no login item or cache to remove, so nothing is left to do for that step: [Remove Secretless from a machine](use-cases/remove-from-machine.md#the-broker-and-its-login-item).
- **`protect-mcp` printed `No MCP configurations found.`**, or listed a server as `not protected: the store refuses its name`, and exited 0. No config was found where it looks, or the server's key stays in the file in plain text: [Protect an MCP config: When there is nothing to protect, or the tool refuses](use-cases/protect-mcp-config.md#when-there-is-nothing-to-protect-or-the-tool-refuses).
- **A command given `--profile` stopped with `Error: Profile "nosuch", named by --profile, is not defined in`** the config file. Nothing falls back to another store, and nothing was read or written: [Named profiles: Choose the profile a command uses](use-cases/named-profiles.md#choose-the-profile-a-command-uses).
- **`broker check` printed a line that starts `failed:`**, such as `failed: orders-idp refused the client (invalid_client).` The provider or the API did not accept the check, and the line names the step to fix: [Check an exchange provider: Failures and the step that fixes each](use-cases/broker-check.md#failures-and-the-step-that-fixes-each).
- **`broker start` exited 1 and printed `Error: Failed to load policies from`** the policy file, with a reason such as `Policy file is not a single well-formed JSON value` or `Rule "scanner-demo-readonly": unknown constraint "timeWindoww".` The broker cannot apply the policy file as written, so it did not start, and it left no assertion key files to clean up: [broker start was refused: the policy file is malformed](use-cases/broker-policy-refused.md).
- **A broker command printed `Failed to load grants from`** the grant file, with a reason such as `tokenEndpoint must be an https URL.` The grant file holds an entry this build cannot apply, so the broker did not start and the file was not changed: [Add a provider: When the result would not load](use-cases/broker-connect.md#when-the-result-would-not-load) and [The token exchange: Refusals of the grant file](use-cases/broker-exchange.md#refusals-of-the-grant-file).
- **`broker start` printed `Error: agent credential` and a path, then `can be read or written by other users (mode 644).`** Other users can read or write the agent's credential file, so the broker was not started: [Point an agent's API base URL at the broker](use-cases/broker-proxy.md#4-save-the-agents-credential-where-only-you-can-read-it).
- **`broker issuer export` printed `Error: Cannot export the issuer files for grant file`** and a reason. Neither file was written, and the line says what to change: [Publish the broker's discovery document and key set: Refusals](use-cases/broker-issuer-export.md#refusals).

## How these outputs were captured

Every output block on this page was captured from the CLI built from this repository, version 0.23.1, run in temporary project directories with a temporary `HOME`, `OPENA2A_TELEMETRY=off` so no usage event was sent, and `SECRETLESS_OS_KEYCHAIN=off` so the machine's keychain was not touched. The `warm` blocks under [Over SSH on macOS](#over-ssh-on-macos) were captured from the `warm` command of the same build with stand-ins for the Touch ID helper, for `security` and for the store, because the Mac they were captured on had a screen, where the real helper asks a person for Touch ID, and the real keychain was not touched; the words after `Touch ID helper:` are the stand-in's, in the form the helper writes, and the system's text on your Mac may differ. Most blocks show the part of an output that the entry is about, and a block marked trimmed also leaves out lines between the ones it shows; no line was changed. The page has no entry for a Node.js older than 20.19, because no such version was available to capture its output; [Install](install.md#npm) names the version required.

## If your message is not here

Run `doctor` and read each line it prints:

```bash
secretless-ai doctor
```

[Run doctor](use-cases/run-doctor.md) says what each line means and gives the command that fixes each problem it reports. A `Fix:` line in the output names the next command too.

If that does not clear it, ask on the [Discord](https://discord.gg/uRZa3KXgEn) that the [README](../README.md) names. Include:

- the version, the first line of `secretless-ai --version`, such as `secretless-ai 0.23.1`;
- the command you ran and the message it printed;
- the output of `secretless-ai doctor`.

[Reporting a problem](reporting-a-problem.md) says what else to collect, what each of those outputs holds, what never to paste, and where to send a report.

Never paste a secret's value, in a message or in a file you attach. `doctor` prints the names of variables, the profiles and line numbers that export them, and the hosts of git credentials, never a value: a run of the 0.23.1 build with a placeholder value exported from two profiles, set in its environment and written in `~/.git-credentials` printed none of it. Those names and hosts are still shown to everyone in the channel, so read the output before you post it and cut any you do not want seen. Some other commands do print values, such as `secretless-ai env`; do not paste their output.

A message that looks like a security problem in Secretless itself, such as a value shown where the docs say it is not, goes not to Discord but privately, through [GitHub private vulnerability reporting](https://github.com/opena2a-org/secretless-ai/security/advisories/new) or `info@opena2a.org`, as the README says.
