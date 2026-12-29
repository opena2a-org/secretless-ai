# Claude Code was blocked from a file or a command: what the message means and what to do

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source)), Claude Code

This page is for a Claude Code user who just saw a tool call refused with a message that starts `Secretless: blocked`: the assistant tried to read a credential file or run a command that would print a secret, and the guard hook stopped it before it ran.

Every output block below is the real output of the source build at version 0.23.1, trimmed where long. The run used a new temporary home directory and a new temporary project holding an empty `.claude/` directory, with `OPENA2A_TELEMETRY=off` so no usage event was sent and `SECRETLESS_OS_KEYCHAIN=off` so the machine's keychain was not touched. No real credential was read. The one sample value was made at run time by joining fragments; this page shows only its name, `DEMO_API_KEY`.

## 1. Set up a project for the walk

Build the tool from this tree, then make a new empty project that holds an empty `.claude/` directory:

```bash
npm run build
W=$(mktemp -d)
mkdir -p "$W/home" "$W/proj/.claude" "$W/bin"
printf '#!/bin/sh\nexec node %s/dist/cli.js "$@"\n' "$PWD" > "$W/bin/secretless-ai"
chmod +x "$W/bin/secretless-ai"
export PATH="$W/bin:$PATH" HOME="$W/home" OPENA2A_TELEMETRY=off SECRETLESS_OS_KEYCHAIN=off
cd "$W/proj"
secretless-ai init
```

The small script in `$W/bin` makes `secretless-ai` run the build, so the commands below read as they would with an installed copy. `init` printed:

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
    Scan:   secretless-ai scan
    Status: secretless-ai status
```

The guard is `.claude/hooks/secretless-guard.sh`. `.claude/settings.json` registers it as a `PreToolUse` hook, so Claude Code runs it before each `Read`, `Grep`, `Glob`, `Bash`, `Write` and `Edit` call:

```json
[
  {
    "matcher": "Read|Grep|Glob|Bash|Write|Edit",
    "hooks": [
      {
        "type": "command",
        "command": "\"$CLAUDE_PROJECT_DIR\"/.claude/hooks/secretless-guard.sh"
      }
    ]
  }
]
```

The same file holds the deny rules, such as `Read(.env)` and `Read(.env.local)`, which Claude Code applies itself.

## 2. A blocked file read and a blocked command

Claude Code sends the hook one JSON object on standard input that names the tool and its input. The walk sent the hook that object by hand, the shape the guard tests under `src` use, and printed what it answered.

### A file read

The assistant asks to read `.env`:

```bash
printf '%s' '{"tool_name":"Read","tool_input":{"file_path":".env"}}' | bash .claude/hooks/secretless-guard.sh
```

```
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked access to secret file matching pattern '.env'"}}
```

The hook exited 0 with `permissionDecision` set to `deny`. Claude Code does not run the read and shows the assistant the reason: the file name matched the pattern `.env`. The file did not have to exist; the guard judges the name, and nothing was opened.

### A command

The assistant asks to run `cat .env` in Bash:

```bash
printf '%s' '{"tool_name":"Bash","tool_input":{"command":"cat .env"}}' | bash .claude/hooks/secretless-guard.sh
```

```
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked command that reads secret files. Matched `cat .env`: a reader verb, then the secret-file name `.env`. This guard matches command text and cannot tell a filename from a search pattern, so a committed template (like .env.example) or a pattern that merely contains a secret-file token is blocked too. Safe path: open committed template files with the Read tool and search with the Grep tool instead of Bash. To write a note that names a secret file, use cat > FILE with a single-quoted heredoc delimiter, or printf or echo of single-quoted text into a file."}}
```

The command rule reads the list of secret files the file rule above reads: the dotenv names, key and certificate files (`*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.crt`), `.aws/credentials`, every file under `.ssh/`, `.docker/config.json`, `.git-credentials`, `.npmrc`, `.pypirc`, Terraform state and variable files (`*.tfstate`, `*.tfvars`), and the `secrets/` and `credentials/` folders. Sent to the hook the same way, `cat ~/.aws/credentials`, `cat .npmrc` and `cat secrets/db.txt` were each refused with this message, the path named in place of `.env`. So was `cat ~/.ssh/id_ed25519.pub`: the file rule refuses every path under `.ssh/`, a public key and `known_hosts` included, and the command rule gives the same answer. `ls ~/.ssh` and `touch .npmrc` printed nothing and exited 0: they list and write, and read nothing. A command that ran in an earlier version may be refused now; the `Safe path` in the message applies to it as it does to `.env`.

Two more commands that would print a secret were refused the same way. `printenv`:

```
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked a command that can print the environment, credentials included. Matched `printenv`: printenv prints the whole environment, or the value of each variable it names. Safe path: check that a variable is set without printing its value, [ -n \"$NAME\" ] && echo set."}}
```

and `echo $DEMO_API_KEY`:

```
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked command that exposes secret environment variables"}}
```

Each reason names what matched and, where it has one, a `Safe path`. None of them shows a value. A read of `README.md` and the command `ls -la` printed nothing and exited 0: no output means the call is allowed.

## 3. What to do instead

The block means the value should not reach the conversation. Store it once, then give it to the one command that needs it by name. The assistant then sees the name and never the value.

This walk stored the sample in the `local` backend of the temporary home. The value was piped in from a shell variable made at run time, and the variable was unset straight after:

```bash
secretless-ai backend set local
printf '%s' "$V" | secretless-ai secret set DEMO_API_KEY
secretless-ai secret list
```

```
  Backend set to: local
```

```
  Stored: DEMO_API_KEY (26 chars, printable ASCII)
  Shell profile not changed: there is no terminal to ask on before editing ~/.zshenv.
  To give one command this secret:  secretless-ai run --only DEMO_API_KEY -- <command>
  The next `secretless-ai secret set` run in a terminal asks again.
```

```
  1 secret(s):

    DEMO_API_KEY
```

On your own machine, run `secretless-ai secret set DEMO_API_KEY` in a terminal and type the value when it asks; input is hidden. Do not paste the value into Claude Code.

Then run the command with `secretless-ai run --only NAME -- <command>`. Here the command reports only the length of the value:

```bash
secretless-ai run --only DEMO_API_KEY -- sh -c 'echo "DEMO_API_KEY has ${#DEMO_API_KEY} characters"'
```

```
DEMO_API_KEY has 26 characters
```

`run --only` sets `DEMO_API_KEY` in that one command's environment and in no other. The guard lets the assistant run it: sent to the hook as a Bash command, that line printed nothing and exited 0, and so did `secretless-ai run --only DEMO_API_KEY -- npm test` and `secretless-ai secret list`.

`run --only` does not make a printing command safe. Sent to the hook, `secretless-ai run --only DEMO_API_KEY -- sh -c 'echo $DEMO_API_KEY'` was refused:

```
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Secretless: blocked command that exposes secret environment variables"}}
```

Give the secret to the program that uses it, such as your tests, a deploy script or a client, not to `echo`.

Do not remove the hook to get past a block. When the walk deleted `.claude/hooks/secretless-guard.sh` from a copy of the project, `status` reported:

```
  ⚠ Claude Code hook not installed                                                  → secretless-ai init
...
  ── Verdict ─────────────────────────────────────────────────
  Advisory only: instructions for Claude Code, which nothing enforces (3 observations need attention)
```

Running `secretless-ai init` again wrote the file back (`+ .claude/hooks/secretless-guard.sh`) and the verdict returned to `Protected`.

## 4. Confirm the project is still enforced

```bash
secretless-ai verify
secretless-ai status
```

`verify` printed this and exited 1:

```
  Secretless Verify

  Scope: this project + global AI config (~/.claude) + current-shell env vars
         files read: CLAUDE.md, .claude/settings.json

  Profile   none (default)
  Backend   local (user-config: ~/.secretless-ai/config.json)
  Project   none, local has no project (default)
  Identity  this OS user (default)

    46 known env vars not set (use --all to list)

  AI context: clean (no credentials found)

  WARN No API keys found in env vars.

  ── Next Steps ──────────────────────────────────────────────
  Diagnose: npx secretless-ai doctor
```

`AI context: clean` is the line that matters after a block: no credential value was found in the files it read, `CLAUDE.md` and `.claude/settings.json`. The `WARN` and the exit code 1 come from the shell: it sets none of the 46 credential variables `verify` knows, which is the case here because the secret reaches commands through `run --only` and not through the shell. `verify` does not check the hook or the deny rules; `status` does.

`status` printed this and exited 0:

```
  Secretless Status

  ── Resolved ────────────────────────────────────────────────
  Profile   none (default)
  Backend   local (user-config: ~/.secretless-ai/config.json)
  Project   none, local has no project (default)
  Identity  this OS user (default)

  ── Observations ────────────────────────────────────────────
  ✓ Claude Code hook installed (.claude/settings.json — 147 deny patterns)
  ✓ Output check hook installed (PostToolUse)
  ✓ Stop hook installed (transcript redaction)
  ✓ Prompt check installed (a credential in a prompt is refused before it is sent)
  ✓ Tool instructions: Claude Code (advisory, not enforced)
  ✓ No credentials detected in scanned files
  ⚠ Transcript watcher not running                                                  → secretless-ai watch install
  ⚠ Broker daemon not installed                                                     → secretless-ai install

  ── Verdict ─────────────────────────────────────────────────
  Protected (2 observations need attention)
```

`Protected` means the guard hook and deny patterns apply to Claude Code in this project: `status` prints it only where they do. The two warnings are for the transcript watcher and the broker, which are separate from the guard. If the verdict reads `Advisory only` or the first observation reads `Claude Code hook not installed`, run `secretless-ai init` again in the project root.

## What the hook and deny rules do not cover

- **What a command prints.** The guard checks a command before it runs and cannot see its output, so a command whose own output is a credential puts that value in the conversation. `.claude/hooks/secretless-output-check.cjs` warns after a Bash command prints a credential-shaped value; that is detection, not prevention. See [What the guard cannot see](../managing-secrets.md#what-the-guard-cannot-see). The output check was not run for this page.
- **A credential in a file with an ordinary name.** The guard judges file names and command text, not file contents. In this walk, a `Read` of `config/app.yaml` and the command `cat config/app.yaml` were both allowed. `secretless-ai scan` finds credentials in source files.
- **Anything outside Claude Code's tool calls.** The hook is a gate on the assistant's tool path, not a security boundary around the machine ([How it works](../how-it-works.md)). Other processes, and other AI tools, are not checked by it; [other AI tools](other-ai-tools.md) get instruction or ignore files that nothing enforces.
- **False positives.** As its own message says, the guard matches command text, so a committed template such as `.env.example` or a search pattern that contains a secret-file name is blocked too. Use the `Read` and `Grep` tools for those, as the `Safe path` says.

Only the commands shown on this page were sent to the hook. Other command shapes and other tools were not measured here.

## Next steps

- [My prompt was refused](prompt-refused.md): the prompt-submit hook, which refuses a prompt that holds a credential
- [Protect My Credentials](protect-my-credentials.md): what `init` does under the hood
- [Commands](../commands.md): the full command list
