# Getting started

This page takes a project from nothing to a first command that receives a stored secret. Each step shows the command, what you see when it worked, and what to do when you see something else. Finish a step before you start the next.

The steps write `secretless-ai`. Without a global install ([Install](install.md)), put `npx` in front of each command.

When a step prints a message this page does not show, [Troubleshooting](troubleshooting.md) lists the messages a first run can meet, what each means and the command that fixes it.

## Step 1: set up the project

You need Node.js 20.19 or later. In the root of your project, run:

```bash
npx secretless-ai init
```

`init` sets up each AI tool it finds in the project. In a project holding an empty `.claude/` directory, it prints, trimmed:

```
  Configured: Claude Code (1 of 1 detected)
    Enforced: Claude Code (guard hook and deny patterns)

  Created:
    + .claude/hooks/secretless-guard.sh
    + .claude/hooks/secretless-output-check.cjs
    + .claude/settings.json (147 deny patterns)
    + CLAUDE.md

  Next steps:
    Verify: secretless-ai verify
    Scan:   secretless-ai scan
    Status: secretless-ai status
```

In a project holding a `.cursor/` directory, it writes an instruction file for Cursor instead:

```
  Configured: Cursor (1 of 1 detected)
    Advisory: Cursor (instruction file, nothing enforces it)

  Created:
    + .cursor/rules/secretless.mdc
```

A tool is detected by what the project holds: `.claude/` or `CLAUDE.md` for Claude Code, `.cursor/` or `.cursorrules` for Cursor, `.github/copilot-instructions.md` or `.copilot` for GitHub Copilot, `.windsurfrules` or `.windsurf` for Windsurf, `.clinerules` or `.cline` for Cline, and `.aider.conf.yml` or `.aiderignore` for Aider. A project holding none of them is set up for Claude Code.

In a folder that holds none of these, an empty one included, `init` sets up Claude Code and exits 0; its first line then reads `Configured: Claude Code (no AI tools detected — defaulted to Claude Code)`. A run that exits 0 ends on `Next: npx secretless-ai status`, the command of step 2 that exits 0 before a key is stored.

If you see something else: `init` exits 1 when it leaves a tool not configured, as with a `.claude/settings.json` that is not strict JSON; follow the `Verify:` and `Fix:` lines it prints, then run `init` again.

Next: step 2 checks what `init` set up.

## Step 2: confirm the setup

```bash
secretless-ai verify
secretless-ai status
```

`verify` reads the AI context files of the project and of `~/.claude`, and the known API key variables of your shell. In the Claude Code project it prints, trimmed:

```
  Scope: this project + global AI config (~/.claude) + current-shell env vars
         files read: CLAUDE.md, .claude/settings.json

  AI context: clean (no credentials found)

  WARN No API keys found in env vars.
```

The line that confirms this step is `AI context: clean`. The `WARN` line, and an exit code of 1 with it, mean no known API key variable is set in this shell, which is expected before you store one.

`status` ends with a verdict. In the Claude Code project, trimmed:

```
  ── Observations ────────────────────────────────────────────
  ✓ Claude Code hook installed (.claude/settings.json — 147 deny patterns)
  ✓ Output check hook installed (PostToolUse)
  ✓ Stop hook installed (transcript redaction)
  ✓ Prompt check installed (a credential in a prompt is refused before it is sent)
  ✓ Tool instructions: Claude Code (advisory, not enforced)
  ✓ No credentials detected in scanned files

  ── Verdict ─────────────────────────────────────────────────
  Protected (2 observations need attention)
```

In the Cursor project, trimmed:

```
  ✓ Tool instructions: Cursor (advisory, not enforced)

  ── Verdict ─────────────────────────────────────────────────
  Advisory only: instructions for Cursor, which nothing enforces (6 observations need attention)
```

- `Protected` means a Claude Code hook or deny rule is in place: Claude Code is refused a credential file before it reads it. Only Claude Code gets this.
- `Advisory only` means the project was set up through instruction files alone, as for Cursor, GitHub Copilot, Windsurf and Cline. The tool is asked not to read credential files, and nothing stops it if it does.
- Aider is set up through `.aiderignore`, and its verdict reads `Ignore file only`: Aider reads the file, and no hook enforces it.

The observations marked `⚠` name the command that addresses each one; the transcript watcher and the broker are optional for this page.

If you see something else: `FAIL Credentials found in AI context or transcripts` from `verify` names the files and the commands to fix them; a `status` verdict other than the one you expected means `init` did not configure that tool, so run step 1 again in the project root and read what it printed.

Next: step 3 stores a secret.

## Step 3: store a first secret

The example stores a made-up word under the name `DEMO_WORD`:

```bash
echo pelican | secretless-ai secret set DEMO_WORD
secretless-ai secret list
```

```
  Stored: DEMO_WORD (7 chars, alphanumeric)
  Shell profile not changed: there is no terminal to ask on before editing ~/.zshenv.
  To give one command this secret:  secretless-ai run --only DEMO_WORD -- <command>
```

```
  1 secret(s):

    DEMO_WORD

  Scope: global (local backend) — shared across all projects on this machine
```

`secret list` prints names only, never values.

Do not store a real secret the way this example does. A value written on the command line is saved in your shell history, and that includes one given to `echo` and piped in. The example pipes a made-up word only so its output can be captured. For a real secret, run `secretless-ai secret set NAME` and type or paste the value at the prompt, where input is hidden, or copy the value and run `secretless-ai secret set NAME --from-clipboard`.

The scope line names the backend that holds the secret. These outputs were captured with the AES-256-GCM encrypted file backend (`local`); with no backend set, a Mac stores the secret in its keychain and the line reads `keychain-macos`.

If you see something else: an error from `secret set` names the store it could not write to, with `Verify:` and `Fix:` lines; `No secrets stored` from `secret list` means the value went to a different backend or was not stored, so run `secretless-ai status` and read its `Backend` line.

Next: step 4 gives the secret to one command.

## Step 4: run one command with the secret

```bash
secretless-ai run --only DEMO_WORD -- sh -c 'echo "DEMO_WORD has ${#DEMO_WORD} characters"'
```

```
DEMO_WORD has 7 characters
```

`run --only DEMO_WORD` starts the command after `--` with `DEMO_WORD` in its environment, and no other stored secret. The same command run without `secretless-ai run` prints `DEMO_WORD has 0 characters`: the value is in that one process, not in your shell or your files.

That holds as long as your shell does not export the stored secrets itself. Step 3 did not add the shell profile hook, so here it does not. In a terminal that has loaded the hook, every stored secret is already a variable of the shell; `run --only DEMO_WORD` leaves the others out of the command's environment and names them on standard error, and a command started any other way inherits all of them. For a trial, decline the hook. [The shell profile hook](use-cases/shell-profile-hook.md) shows both cases.

If you see something else: `Requested secret not found in the store: DEMO_WORD` means the name differs from the one `secret list` prints, and the command was not run; store it with step 3 or correct the name.

Next: step 5 lists where to go from here.

## Step 5: where to go next

- [Commands](commands.md): every command and its options.
- [Managing secrets](managing-secrets.md): import a `.env`, move secrets to another machine, give git a stored token, push to a cloud store.
- [Scanning](scanning.md): find hardcoded credentials in a project and in CI.
- [How it works](how-it-works.md): what the hooks and deny rules do, and the storage backends.

To remove the example secret, run `secretless-ai secret rm DEMO_WORD`.

Later, to move to a newer version, see [Upgrade](install.md#upgrade), and to bring a project set up earlier up to date, see [After upgrading](install.md#after-upgrading). To back out or remove the package, see [Uninstall](install.md#uninstall).

## How these outputs were captured

Every output block on this page was captured from the CLI built from this repository, version 0.23.1, run in fresh temporary project directories with a temporary `HOME`, `OPENA2A_TELEMETRY=off` so no usage event was sent, and `SECRETLESS_OS_KEYCHAIN=off` so the machine's keychain was not touched. Blocks marked trimmed leave out lines; no line was changed.
