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

The hook exports every stored secret in each new shell, as its question says; `run --only` gives one command only the secrets it names.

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

## How these outputs were captured

Every output block on this page was captured from the CLI built from this repository, version 0.23.1, run in temporary project directories with a temporary `HOME`, `OPENA2A_TELEMETRY=off` so no usage event was sent, and `SECRETLESS_OS_KEYCHAIN=off` so the machine's keychain was not touched. Most blocks show the part of an output that the entry is about, and a block marked trimmed also leaves out lines between the ones it shows; no line was changed. The page has no entry for a Node.js older than 20.19, because no such version was available to capture its output; [Install](install.md#npm) names the version required.
