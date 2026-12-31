# verify reports a problem: what each failing line means and the command that fixes it

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source)), a project where `secretless-ai init` has run

`init` ends by telling you to run `secretless-ai verify`. This page is for when `verify` then prints `WARN`, `FAIL`, `NOT CHECKED` or `Directory not found`. For each, it shows the output, what the line means, the command that puts it right, and the `verify` output that confirms it.

| The line | What it means | What puts it right |
|----------|---------------|--------------------|
| `WARN No API keys found in env vars.` | This shell sets none of the key variables `verify` knows. Nothing is exposed | [Run with a stored key](#2-warn-no-api-keys-found-in-env-vars), or `doctor --fix` when a profile holds the key |
| `! Anthropic API Key CLAUDE.md:38` and `FAIL` | A credential is on that line of a file the AI tool loads | [Delete the line](#3-fail-a-credential-in-claudemd-or-a-settings-file) |
| `! Anthropic API Key .env:1` and `FAIL` | A credential is in the project's `.env` | [`import .env`, then delete the line](#4-fail-a-credential-in-env) |
| `! MCP Server Env Secret .mcp.json:6` and `FAIL` | An MCP server's `env` holds a secret in plain text | [`protect-mcp`](#5-fail-a-secret-in-an-mcp-config) |
| `Exposed in Transcripts` and `FAIL` | A saved Claude Code session holds a credential | [`clean`](#6-fail-a-credential-in-a-transcript) |
| `Not read: 1 path` and `NOT CHECKED` | A transcript could not be read, so nothing is known about it | [Remove the link or restore the permission](#7-not-checked-a-transcript-was-not-read) |
| `secret store not read` and `NOT CHECKED` | The configuration names a backend this version does not have | [`backend set local`](#8-not-checked-the-backend-is-not-supported) |
| `Directory not found` | The folder you gave `verify` does not exist | [Correct the path](#9-directory-not-found) |

Every line in the table comes with exit code 1. `verify` does **not** check the guard hook or the deny patterns: with either one removed it still prints `PASS`. [Section 10](#10-what-verify-does-not-notice-the-hook-and-the-deny-patterns) shows that, and the command that does notice.

## What verify checks

Read from `src/verify.ts` and `runVerify` in `src/commands/core.ts`:

1. The folder it is given exists.
2. At least one known key variable is set in the shell. `verify --all` lists the names.
3. No credential is in the files an AI tool loads: `~/.claude/CLAUDE.md` and `~/.claude/settings.json`, and in the project `CLAUDE.md`, `.claude/settings.json`, `.env`, `.env.local`, `config.json`, `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.cursorrules`, `.windsurfrules`, `.clinerules` and `.github/copilot-instructions.md`.
4. No MCP server in a project config has a secret written out in its `env`, whatever its format. For this check it also reads `.windsurf/mcp.json`.
5. No credential is in the five most recent Claude Code transcripts.
6. Each of those transcripts, and each folder that holds transcripts, could be read.
7. The configured storage backend is one this version has.

## How these outputs were made

Every output block is from the source build at version 0.23.1, run as `secretless-ai` on macOS with Node.js 26.13.1 on 2026-12-31. Without a global install, put `npx` in front of each command. `HOME` was a new temporary folder and the project a new folder in it, with `SECRETLESS_OS_KEYCHAIN=off` and `OPENA2A_TELEMETRY=off`, so no real key, profile or transcript was read. As the keychain was off, `secretless-ai backend set local` was run first.

A line of `...` marks where lines were left out. The temporary home folder is shown as `/Users/you`. No other line was changed.

Where a case needs a credential, a value in the format of an Anthropic API key was put together from fragments at run time. It is not on this page, and `verify` never prints a value.

`verify` looks only at whether a key variable has a value, so the word `placeholder` stands in for a key: `ANTHROPIC_API_KEY=placeholder secretless-ai verify`. If your shell already sets a key, run `secretless-ai verify` alone. Do not type a real key in front of a command: it would stay in your shell history.

## 1. When all is well

The project held only an empty `.claude/` directory.

```bash
secretless-ai init
```

It exited 0:

```
  Secretless v0.23.1
  Keeping secrets out of AI

  Configured: Claude Code (1 of 1 detected)
    Enforced: Claude Code (guard hook and deny patterns)

  Created:
    + .claude/hooks/secretless-guard.sh
    + .claude/hooks/secretless-output-check.cjs
    + .claude/settings.json (147 deny patterns)
    + CLAUDE.md

  Next steps:
    Verify: secretless-ai verify
...
```

```bash
ANTHROPIC_API_KEY=placeholder secretless-ai verify
```

It exited 0:

```
  Secretless Verify

  Scope: this project + global AI config (~/.claude) + current-shell env vars
         files read: CLAUDE.md, .claude/settings.json

  Profile   none (default)
  Backend   local (user-config: ~/.secretless-ai/config.json)
  Project   none, local has no project (default)
  Identity  this OS user (default)

  │ + ANTHROPIC_API_KEY
    45 known env vars not set (use --all to list)

  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

`files read:` names what was checked. A file missing from that line was not read.

From here on, each section changes one thing in this project, and puts it right before the next section.

## 2. `WARN No API keys found in env vars.`

The same project, in a shell that sets no key:

```bash
secretless-ai verify
```

It exited 1:

```
...
    46 known env vars not set (use --all to list)

  AI context: clean (no credentials found)

  WARN No API keys found in env vars.

  ── Next Steps ──────────────────────────────────────────────
  Diagnose: npx secretless-ai doctor
```

No key is exposed, as `AI context: clean` says; there is only no key in this shell for a command to use. This is normal straight after `init`.

**If you have not stored the key yet,** store it, typing the value at the hidden prompt:

```bash
secretless-ai secret set ANTHROPIC_API_KEY
```

For this page the word `placeholder` was piped in instead of a key. Then run `verify` with the stored key in its environment:

```bash
secretless-ai run --only ANTHROPIC_API_KEY -- secretless-ai verify
```

It exited 0:

```
...
  │ + ANTHROPIC_API_KEY
    45 known env vars not set (use --all to list)

  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

`run` has to find the program after `--`. Without a global install it exits 1 with `Failed to start secretless-ai.`; write `npx secretless-ai verify` after the `--` instead. A plain `secretless-ai verify` in the same shell still prints the `WARN` line, because `run` gives the key to that one command only. That is a sound way to work, not a fault to fix.

**If a shell profile already exports the key,** `verify` can say so. With the export line in `~/.zshrc`, `secretless-ai verify` exited 1 and added two lines:

```
...
  WARN No API keys found in env vars.
  Found 1 key(s) in interactive-only shell profile:
  │ - ANTHROPIC_API_KEY

  ── Next Steps ──────────────────────────────────────────────
  Diagnose: npx secretless-ai doctor
```

Only interactive terminals read `~/.zshrc`, so an AI tool's subprocess does not get the key. This copies the export line to `~/.zshenv`, which every zsh reads:

```bash
secretless-ai doctor --fix
```

It exited 0:

```
...
  Auto-fix applied:
    Copied 1 export(s) from ~/.zshrc to ~/.zshenv
      + ANTHROPIC_API_KEY
    Created ~/.zshenv
    Restart your terminal for changes to take effect.
```

In a new zsh, `secretless-ai verify` then exited 0:

```
...
  │ + ANTHROPIC_API_KEY
    45 known env vars not set (use --all to list)

  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

[Run doctor](run-doctor.md) covers the other states of a shell profile.

## 3. `FAIL`: a credential in CLAUDE.md or a settings file

A line with a key was added at the end of `CLAUDE.md`. `verify` exited 1:

```
...
  ── Exposed in AI Context ───────────────────────────────────
  │ ! Anthropic API Key CLAUDE.md:38

  FAIL Credentials found in AI context or transcripts.

  ── Next Steps ──────────────────────────────────────────────
  Protect context:    npx secretless-ai init
```

Line 38 of `CLAUDE.md` holds a value in the format of an Anthropic API key, and Claude Code loads that file into its context.

**The `init` that the output suggests does not clear this.** Run here, it printed `Already up to date. No files changed.`, and `verify` printed the same `FAIL` again. Delete the line yourself, with the number `verify` printed:

```bash
sed -i.bak '38d' CLAUDE.md && rm CLAUDE.md.bak
ANTHROPIC_API_KEY=placeholder secretless-ai verify
```

`verify` exited 0:

```
...
  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

The `rm` matters: the `.bak` copy still holds the key. Deleting the line does not undo the exposure either, so replace the key at its provider.

The same section names any other file in check 3. A key in an `env` entry of the settings file gave `│ ! Anthropic API Key .claude/settings.json:200`, and one in the home folder gave `│ ! Anthropic API Key ~/.claude/CLAUDE.md:1`. Both exited 1 with the same `FAIL`, and both went back to `PASS` once the key was taken out of the file. In a settings file remove the whole entry, and keep the JSON valid.

## 4. `FAIL`: a credential in .env

The project was given a `.env` with a key on line 1 and `PORT=3000` on line 2. `verify` exited 1:

```
...
  ── Exposed in AI Context ───────────────────────────────────
  │ ! Anthropic API Key .env:1

  FAIL Credentials found in AI context or transcripts.

  ── Next Steps ──────────────────────────────────────────────
  Store the keys:     npx secretless-ai import .env
                      then delete those lines, and start the app with npx secretless-ai run -- <command>
```

Line 1 of `.env` holds a key in plain text, inside the project the AI tool works in. Store it first:

```bash
secretless-ai import .env
```

It exited 0 (it exits 1 when there is no `.env` in the folder):

```
  Secretless Import

  Imported 2 secret(s) from .env:

    + ANTHROPIC_API_KEY
    + PORT
```

`import` stores every line, not only the key, and leaves the file as it is, so `verify` still printed `FAIL` at this point. Delete the line it named:

```bash
sed -i.bak '1d' .env && rm .env.bak
ANTHROPIC_API_KEY=placeholder secretless-ai verify
```

`verify` exited 0:

```
...
         files read: CLAUDE.md, .claude/settings.json, .env
...
  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

`.env` is still read, and no longer holds a key. Start the app with `secretless-ai run --only ANTHROPIC_API_KEY -- <command>`. [Move a project off its .env file](import-env.md) has the rest.

## 5. `FAIL`: a secret in an MCP config

The project was given a `.mcp.json` with one server, `notes`, whose `env` set `NOTES_API_TOKEN` to a random value made at run time. `verify` exited 1:

```
...
  ── Exposed in AI Context ───────────────────────────────────
  │ ! MCP Server Env Secret .mcp.json:6

  FAIL Credentials found in AI context or transcripts.

  ── Next Steps ──────────────────────────────────────────────
  MCP env secrets:    Run npx secretless-ai protect-mcp to encrypt exposed secrets.
```

Line 6 writes out a value under a name that says it is a secret. The value matches no vendor's key format; here the name is what counts.

```bash
secretless-ai protect-mcp
```

It exited 0:

```
  Secretless MCP Protection

  Scanned 1 client(s)

  + claude-code/notes
      NOTES_API_TOKEN (encrypted)

  1 secret(s) encrypted across 1 server(s).
...
```

```bash
ANTHROPIC_API_KEY=placeholder secretless-ai verify
```

It exited 0:

```
...
         files read: CLAUDE.md, .claude/settings.json, .mcp.json
...
  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

[Protect an MCP config, check it, undo it](protect-mcp-config.md) shows what changed in the file and how to put it back.

## 6. `FAIL`: a credential in a transcript

Claude Code saves each session under `~/.claude/projects`, or under `projects` in the folder `CLAUDE_CONFIG_DIR` names. A made-up session file there held a message with a key in it. `verify` exited 1:

```
...
  AI context: clean (no credentials found)

  ── Exposed in Transcripts ──────────────────────────────────
  │ ! Anthropic API Key ~/.claude/projects/demo/session.jsonl:1

  FAIL Credentials found in AI context or transcripts.

  ── Next Steps ──────────────────────────────────────────────
  Redact transcripts: npx secretless-ai clean
```

Line 1 of that session file holds a key, so the key was part of a conversation. The session can belong to any project, not only this one.

```bash
secretless-ai clean
```

It replaces the value in the transcript with a marker, and exited 0:

```
  Scanning Claude Code transcripts...

  ~/.claude/projects/demo/session.jsonl
    Line 1:  .message.content → [REDACTED:anthropic]

  Scanned:  1 files in 0.0s
  Found:    1 credential(s) in 1 file(s)
  Redacted: 1
...
```

```bash
ANTHROPIC_API_KEY=placeholder secretless-ai verify
```

It exited 0:

```
...
         files read: CLAUDE.md, .claude/settings.json, 1 recent transcript
...
  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

The key still works for anyone who has it, so replace it at its provider.

## 7. `NOT CHECKED`: a transcript was not read

`~/.claude/projects/demo` was given a symbolic link, `linked.jsonl`. `verify` exited 1:

```
...
  AI context: clean (no credentials found)

  Not read: 1 path, so not known to be clean:
    ~/.claude/projects/demo/linked.jsonl  not followed (symbolic link)
      Verify: ls -ld /Users/you/.claude/projects/demo/linked.jsonl

  NOT CHECKED No credentials found in what was read, but 1 transcript path was not read, so this is not a pass.
```

`verify` does not follow links there, so it cannot say what is behind this one. The `Verify:` command shows where the link points. If you do not need it, remove the link, which leaves the file it points to alone:

```bash
rm ~/.claude/projects/demo/linked.jsonl
ANTHROPIC_API_KEY=placeholder secretless-ai verify
```

`verify` exited 0:

```
...
  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

With read permission taken off `session.jsonl` instead, `verify` exited 1 and gave another reason:

```
...
  Not read: 1 path, so not known to be clean:
    ~/.claude/projects/demo/session.jsonl  not read (EACCES)
      Verify: ls -ld /Users/you/.claude/projects/demo/session.jsonl

  NOT CHECKED No credentials found in what was read, but 1 transcript path was not read, so this is not a pass.
```

`EACCES` means your user may not read the file. Give the permission back:

```bash
chmod 600 ~/.claude/projects/demo/session.jsonl
ANTHROPIC_API_KEY=placeholder secretless-ai verify
```

`verify` exited 0:

```
...
         files read: CLAUDE.md, .claude/settings.json, 1 recent transcript
...
  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

## 8. `NOT CHECKED`: the backend is not supported

The backend in `~/.secretless-ai/config.json` was changed to `nosuch`, a name no version has. `verify` exited 1:

```
...
  ! secret store not read: backend nosuch is not supported by this version

  AI context: clean (no credentials found)

  NOT CHECKED No credentials found in AI context or transcripts, but backend nosuch (unsupported by 0.23.1) was not read, so this is not a pass.

  ── Next Steps ──────────────────────────────────────────────
  Fix: npx secretless-ai backend set local
```

The files are clean, but commands that need a stored secret cannot reach the store, because this version does not know the backend. Choose one it has:

```bash
secretless-ai backend set local
```

It exited 0:

```
  Backend set to: local

  Run `npx secretless-ai protect-mcp` to re-protect MCP servers with the new backend.
  The config named nosuch (unsupported by 0.23.1): its secrets were not read and are not migrated.
```

```bash
ANTHROPIC_API_KEY=placeholder secretless-ai verify
```

It exited 0:

```
...
  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

If a newer version of Secretless wrote that name, upgrade instead, so that you keep the secrets it stored. [Storage backends](storage-backends.md) lists the backends.

## 9. `Directory not found`

`verify` takes a folder as an argument. With its name mistyped:

```bash
secretless-ai verify ../projcet
```

It exited 1 and checked nothing:

```
  Directory not found: /Users/you/projcet
  Check the path and try again.
```

Nothing is at that path. Give the right one, or run `verify` in the project with no path. `ANTHROPIC_API_KEY=placeholder secretless-ai verify ../project` exited 0:

```
...
  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

A folder that exists and that you may not read is not refused. Run on one with mode `000`, `verify` printed `files read: none (no AI context file or transcript found)` and then `PASS`, and exited 0. Look at `files read:` before you trust a `PASS`.

## 10. What verify does not notice: the hook and the deny patterns

These two are what `init` sets up to block Claude Code, and `verify` checks neither. `status` is the command for them.

**The guard hook.** The file was removed:

```bash
rm .claude/hooks/secretless-guard.sh
ANTHROPIC_API_KEY=placeholder secretless-ai verify
```

`verify` exited 0, as if nothing had changed:

```
...
  AI context: clean (no credentials found)

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

```bash
secretless-ai status
```

`status` noticed, and exited 0 as well, so read its verdict and not its exit code:

```
...
  ⚠ Claude Code hook not installed                                                  → secretless-ai init
...
  ── Verdict ─────────────────────────────────────────────────
  Advisory only: instructions for Claude Code, which nothing enforces (4 observations need attention)
```

Only the guard script is gone: the `PreToolUse` entry in `.claude/settings.json` still names it, and there is no file for it to run. The deny patterns were not touched. All 147 were still in `.claude/settings.json`, where Claude Code applies them itself, and `status --json` gave `"denyRuleCount": 147`. The verdict's `which nothing enforces` is about the instruction file: `status` does not count deny patterns that have no guard script beside them. Put the script back:

```bash
secretless-ai init
```

It exited 0:

```
...
  Created:
    + .claude/hooks/secretless-guard.sh
...
```

```bash
secretless-ai status
```

It exited 0:

```
...
  ✓ Claude Code hook installed (.claude/settings.json — 147 deny patterns)
...
  ── Verdict ─────────────────────────────────────────────────
  Protected (3 observations need attention)
```

One of the three observations is the key from section 6, which `status` lists until it is replaced. `verify` printed the same `PASS` as before the fix, so it cannot confirm this one.

**The deny patterns.** The `permissions.deny` list was removed from `.claude/settings.json`. `verify` again printed `PASS` and exited 0. `status` still says `Protected`, because the hook is in place. The only sign is that the first line below no longer ends in `— 147 deny patterns`:

```
...
  ✓ Claude Code hook installed (.claude/settings.json)
...
  ── Verdict ─────────────────────────────────────────────────
  Protected (3 observations need attention)
```

The same command puts the patterns back:

```bash
secretless-ai init
```

It exited 0:

```
...
  Modified:
    ~ .claude/settings.json (added 147 deny patterns)
...
```

`status` then showed the count again:

```
...
  ✓ Claude Code hook installed (.claude/settings.json — 147 deny patterns)
...
```

## A `PASS` with a line to read first

An example key, made of the word `EXAMPLE` and a run of `x`, was added to `CLAUDE.md`. `verify` exited 0 and said it had left a value out:

```
...
  AI context: clean (no credentials found)

  1 value in AI context looked like a placeholder and was not counted.
  Confirm none are real: npx secretless-ai scan --show-placeholders

  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

`secretless-ai scan --show-placeholders` names the file and line, and exits 1 when it lists one. If the value is a real key, treat it as in [section 3](#3-fail-a-credential-in-claudemd-or-a-settings-file).

## What this page leaves out

These are in the source and were not run for this page:

- **A remote sign-in whose login keychain does not answer.** Over SSH to a Mac, `verify` adds a line that says so, and the unlock command. The verdict and the exit code stay the same. See [Troubleshooting](../troubleshooting.md).
- **The GCP project lines.** With the `gcp-sm` backend, `verify` lists the project each secret name resolves from. See [I already have a vault](bring-your-own-vault.md).
- **The other files of checks 3 and 4,** such as `.cursorrules`, `config.json` and `.cursor/mcp.json`. They get the same checks as the files shown here.
- **A path that a permission, a link loop or a file in the way stops `verify` from reaching.** It exits 1 with the cause and a `Verify:` command.
- **Files and lines `verify` passes over without a word,** such as a `.env` it may not read. [Exit codes](../exit-codes.md#secretless-ai-verify) lists the ones that were run.

`verify` does not read your source code at all. `secretless-ai scan` does.

## Next steps

- [First-run checklist](../first-run-checklist.md): the six checks to run after `init`, `verify` among them
- [Run doctor](run-doctor.md): a key that works in your terminal and not in a subprocess
- [Claude Code was blocked from a file or a command](claude-code-blocked.md): what the guard hook does when it is in place
