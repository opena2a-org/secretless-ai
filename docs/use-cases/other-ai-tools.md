# Cursor, Copilot, Windsurf, Cline and Aider: what init writes and what "Advisory only" means

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source)), a project you use with Cursor, GitHub Copilot, Windsurf, Cline or Aider

Secretless sets up six AI tools. In Claude Code a guard hook and deny patterns enforce the setup. Cursor, GitHub Copilot, Windsurf and Cline get an instruction file, and Aider gets an ignore file. This page shows what `init` writes for each of the five, what `status` and `verify` then say, what "Advisory only" means, and what to do when `init` leaves a tool not configured.

Every output block below is the real output of the source build at version 0.24.0, run as `secretless-ai`, the name the package's `bin` entry gives it. Blocks marked as trimmed are shortened. Each run used a new temporary home directory and a new temporary project outside the repository, with `OPENA2A_TELEMETRY=off` and `SECRETLESS_OS_KEYCHAIN=off`, so no real configuration or credential was read. No secret was stored for this page.

## 1. Run init in a Cursor project

`init` detects Cursor from a `.cursor/` directory, a `.cursorrules` file or a `.cursor/rules` directory in the project root. The project here held only an empty `.cursor/` directory. From the project, run:

```bash
npx secretless-ai init
```

It printed this and exited 0:

```
  Secretless v0.24.0
  Keeping secrets out of AI

  Configured: Cursor (1 of 1 detected)
    Advisory: Cursor (instruction file, nothing enforces it)

  Created:
    + .cursor/rules/secretless.mdc

  Next steps:
    Verify: secretless-ai verify
    Scan:   secretless-ai scan
    Status: secretless-ai status

  Transcript watcher not installed: no transcript directory yet. Claude Code creates ~/.claude/projects at its first session.
    Install it then: secretless-ai watch install

  Next: npx secretless-ai status
```

The project then held one file, the one `init` named:

```
./.cursor/rules/secretless.mdc
```

No `.claude/` directory, hook or settings file was written: those are for Claude Code, which was not detected here. In a second project that already held a `.cursorrules` file, `init` wrote its block into `.cursorrules` instead.

## 2. Check it with status and verify

```bash
npx secretless-ai status
```

Exit code 0 (trimmed: the `Resolved` block is left out):

```
  ── Observations ────────────────────────────────────────────
  ⚠ Claude Code hook not installed                                                     → for Claude Code: mkdir -p .claude && secretless-ai init
  ⚠ Output check hook not installed                                                    → for Claude Code: mkdir -p .claude && secretless-ai init
  ⚠ Stop hook not installed (transcripts unredacted)                                   → for Claude Code: mkdir -p .claude && secretless-ai init
  ⚠ Prompt check not installed (a credential in a prompt is sent and is not redacted)  → for Claude Code: mkdir -p .claude && secretless-ai init
  ✓ Tool instructions: Cursor (advisory, not enforced)
  ✓ No credentials detected in scanned files
  ⚠ Biometric session not initialized                                                  → secretless-ai warm
  ⚠ Transcript watcher not running                                                     → secretless-ai watch install
  ⚠ Broker daemon not installed                                                        → secretless-ai install

  ── Verdict ─────────────────────────────────────────────────
  Advisory only: instructions for Cursor, which nothing enforces (7 observations need attention)
```

The verdict is `Advisory only`, not `Protected`. `status` prints `Protected` only where the Claude Code hook or deny patterns apply. The four hook lines are about Claude Code: they tell you what you would get by also setting up Claude Code in this project, and they are not faults in the Cursor setup.

```bash
npx secretless-ai verify
```

Exit code 1 (trimmed: the `Profile`, `Backend`, `Project` and `Identity` lines are left out):

```
  Secretless Verify

  Scope: this project + global AI config (~/.claude) + current-shell env vars
         files read: none (no AI context file or transcript found)

    46 known env vars not set (use --all to list)

  AI context: clean (no credentials found)

  WARN No API keys found in env vars.

  ── Next Steps ──────────────────────────────────────────────
  Diagnose: npx secretless-ai doctor
```

`verify` does not print an `Advisory only` line: it checks for credentials in AI context and in the shell, not how each tool is set up. Use `status` for that. Here it exited 1 because the shell it ran in held no API keys, which is the `WARN` line. It did not read the Cursor rule file; its `files read:` line says so.

## 3. What "Advisory only" means

The file `init` wrote is a Cursor rule with `alwaysApply: true` in its front matter, so Cursor is asked to load it into every chat. It asks the assistant to:

- never read, write or reference `.env` files (templates such as `.env.example` excepted), private key files (`*.key`, `*.pem`, `*.p12`, `*.pfx`), `.aws/credentials`, `.ssh/*`, Terraform state and variables, and `secrets/` or `credentials/` directories;
- refer to a credential by name (`$VAR_NAME` in a shell command, `process.env.VAR_NAME` in code), never hardcode it, and never print its value;
- never ask you to paste a key into the chat, and tell you to rotate any credential that shows up there.

An excerpt of the file (trimmed):

```
---
description: Secretless credential protection (managed by secretless-ai)
alwaysApply: true
---

<!-- secretless:managed -->
## Secretless Mode
<!-- Written by secretless-ai 0.24.0 -->

This project uses Secretless to protect credentials from AI context.
...
**If you need a credential:**
1. Reference it via `$VAR_NAME` in shell commands or `process.env.VAR_NAME` in code
2. Never hardcode credentials in source files
3. Never print or echo key values — only reference them as variables
```

Advisory means this is a request to the model, and nothing checks that it is followed. No hook runs before Cursor reads a file or runs a command, so if the model opens `.env` anyway, nothing stops it. The file has no effect at all if Cursor does not load it. In Claude Code the same request sits in `CLAUDE.md`, and `init` also writes a guard hook and deny patterns, which it reports as `Enforced: Claude Code (guard hook and deny patterns)`. That is the difference between `Advisory only` and `Protected`.

The same holds for GitHub Copilot, Windsurf and Cline: each got an instruction file carrying the same list of blocked file patterns, and the verdict `Advisory only: instructions for <tool>, which nothing enforces`.

Aider is set up differently. `init` wrote `.aiderignore`, a list of paths Aider is given to leave out (`.env`, `.env.*` with the templates excepted, key files, `*.tfstate`, `*.tfvars`, `.aws/`, `.ssh/`, `secrets/`, `credentials/`). Aider reads that file itself, so `status` reports it on its own terms:

```
  ✓ Ignore file: Aider (.aiderignore, no hook enforces it)
```

```
  Ignore file only: .aiderignore for Aider, which no hook enforces (7 observations need attention)
```

Secretless does not check that Aider applies the ignore file.

## 4. When init leaves a tool not configured

`init` does not write through a symbolic link. In this project `.windsurfrules` was a symbolic link to `../shared/windsurf-rules.md`, a file shared with other projects. Running `npx secretless-ai init` printed this and exited 1:

```
  Secretless v0.24.0
  Keeping secrets out of AI

  Configured: none

  Not configured: Windsurf
    .windsurfrules is a symbolic link (Windsurf)
    Nothing was written for these tools: init does not write through a
    symbolic or hard link, into an entry of the wrong kind, or outside the
    project.

  Verify: ls -ld -- .windsurfrules
  Fix:    replace the link .windsurfrules with a copy of what it points to, or remove the link, then re-run: npx secretless-ai init .

  Next steps:
    Verify: secretless-ai verify
    Scan:   secretless-ai scan
    Status: secretless-ai status
```

The shared file was left as it was. `status` then gave this verdict (trimmed to the verdict):

```
  Not protected. Run `secretless-ai init` to configure Windsurf. Hooks are installed for Claude Code only.
```

Exit code 1 is the signal to look at the `Not configured:` lines. Run the `Verify:` command to see the entry, then do what the `Fix:` line says. Here the link was replaced with a copy of the file it pointed to, and `init` was run again:

```bash
rm .windsurfrules && cp ../shared/windsurf-rules.md .windsurfrules
npx secretless-ai init .
```

It exited 0 (trimmed after `Modified:`):

```
  Configured: Windsurf (1 of 1 detected)
    Advisory: Windsurf (instruction file, nothing enforces it)

  Modified:
    ~ .windsurfrules
```

The Secretless block was appended below the copied text, and `status` read `Advisory only: instructions for Windsurf, which nothing enforces`. The other projects that share the original file did not get the block. If they should, run `init` in each of them in the same way.

## The six tools

Each row comes from a run of `init` in a new project holding only the marker shown, followed by `status`.

| Tool | Marker in the project | File `init` wrote | What `status` reports |
|------|------------------------|-------------------|-----------------------|
| Claude Code | `.claude/` | `.claude/settings.json` (147 deny patterns), `.claude/hooks/secretless-guard.sh`, `.claude/hooks/secretless-output-check.cjs`, `CLAUDE.md` | Enforced: guard hook and deny patterns; verdict `Protected` |
| Cursor | `.cursor/` | `.cursor/rules/secretless.mdc` | Advisory; verdict `Advisory only` |
| GitHub Copilot | `.copilot/` | `.github/copilot-instructions.md` | Advisory; verdict `Advisory only` |
| Windsurf | `.windsurf/` | `.windsurfrules` | Advisory; verdict `Advisory only` |
| Cline | `.cline/` | `.clinerules/secretless.md` | Advisory; verdict `Advisory only` |
| Aider | `.aider.conf.yml` | `.aiderignore` | Ignore file, no hook enforces it; verdict `Ignore file only` |

Other markers detect the same tools, for example `.cursorrules` for Cursor, `.github/copilot-instructions.md` for Copilot, `.windsurfrules` for Windsurf, `.clinerules` for Cline and `.aiderignore` for Aider. Only the markers in the table were walked for this page. Whether each tool loads its file is up to the tool, and was not tested here.

## Next steps

- [Protect My Credentials](protect-my-credentials.md): what `init` does for Claude Code
- [My prompt was refused](prompt-refused.md): the prompt check, which runs in Claude Code only
- [Commands](../commands.md): the full command list
