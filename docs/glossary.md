# Glossary

**Time:** 3 minutes to scan
**Prerequisites:** none

Each word below is written the way `init`, `status` and the other commands print it, or the way the README and these pages use it. Each one is defined once, from the code that prints the word or decides it. The link after each definition goes to the page that says more. The entries are in alphabetical order.

The broker has words of its own: grant file, binding, exchange provider, refusal code, policy file and others. They are defined in [Broker terms](use-cases/broker-terms.md) and not repeated here.

## Advisory, Advisory only

The mode of a tool that `init` sets up with an instruction file: Cursor, GitHub Copilot, Windsurf and Cline. `init` prints it under `Configured:` as `Advisory: Cursor (instruction file, nothing enforces it)`. `status` lists the file as `Tool instructions: Cursor (advisory, not enforced)`. When `status` finds instruction files and nothing that earns `Protected` or `Ignore file only`, the verdict reads `Advisory only: instructions for Cursor, which nothing enforces`. The tool is asked not to read credential files, and nothing stops it if it does. In `status --json` this state is `"enforcement": "advisory"` with `isProtected` false. More in [Cursor, Copilot, Windsurf, Cline and Aider: what "Advisory only" means](use-cases/other-ai-tools.md#3-what-advisory-only-means).

## Backend

The store that holds the secrets you keep with `secret set` or `import`. It is one of `local` (an AES-256-GCM encrypted file on this machine), `keychain` (the macOS Keychain or Linux Secret Service), `1password`, `vault` (HashiCorp Vault KV v2) or `gcp-sm` (GCP Secret Manager). `secretless-ai backend set local` writes the choice to `~/.secretless-ai/config.json`. While no backend is set, Secretless uses the OS keychain where one is available and the encrypted file otherwise, and `status` says so on its `Backend` line, for example `keychain-macos (default: local, upgraded to the OS keychain while no backend is set)`. More in [Storage backends](use-cases/storage-backends.md#1-which-backends-exist-and-which-one-is-used-by-default).

## Configured, Not configured

The first line `init` prints: the tools it wrote a set-up for in this run, then how many of the detected tools that is, as in `Configured: Claude Code (1 of 1 detected)`. With no AI tool detected, `init` sets up Claude Code and says `(no AI tools detected — defaulted to Claude Code)`. A tool is left off the line when `init` could not merge into its `.claude/settings.json` or refused the path of its instruction file (a symbolic link, or a place outside the project). A refused tool is listed under `Not configured:`, and `init` exits 1. `Configured` says what was written, not that anything enforces it: the indented lines under it (`Enforced`, `Ignore file`, `Advisory`) say that. More in [init exited 1: what the refused path line means](use-cases/init-refused-path.md#2-what-it-means).

## Deny patterns, deny rules

The entries `init` writes under `permissions.deny` in `.claude/settings.json`, such as `Read(.env)`, `Grep(.env.local)` and `Bash(cat .env*)`. Claude Code itself refuses a tool call that matches one, before it runs. The `.env` files are listed by name, so committed templates such as `.env.example` stay readable. `init` prints the count beside the file, as in `.claude/settings.json (147 deny patterns)`, and `status` repeats it on its `Claude Code hook installed` line. The pages say "deny rules" and "deny patterns" for the same entries. More in [Claude Code was blocked from a file or a command](use-cases/claude-code-blocked.md).

## Enforced

The line under `Configured:` that names the tools `init` set up with a guard hook and deny patterns: `Enforced: Claude Code (guard hook and deny patterns)`. Claude Code is the only tool with this mode. The line reports what `init` wrote, and `status` is the command that checks the hook is still wired; its word for the same state is `Protected`. More in [Getting started: set up the project](getting-started.md#step-1-set-up-the-project).

## Guard hook

The script `.claude/hooks/secretless-guard.sh` that `init` writes, and the `PreToolUse` entry in `.claude/settings.json` that runs it before each `Read`, `Grep`, `Glob`, `Bash`, `Write` and `Edit` call of Claude Code. It refuses a call whose path is a credential file, or whose command text reads one or prints secret environment variables, with a message that starts `Secretless: blocked`. It reads the command before it runs and cannot see what the command prints; the output check hook below covers part of that. `status` prints `Claude Code hook installed` when a settings file runs it, and `Claude Code guard script not run` when the script is on disk and nothing runs it. More in [Claude Code was blocked from a file or a command](use-cases/claude-code-blocked.md#2-a-blocked-file-read-and-a-blocked-command).

## Ignore file, Ignore file only

The mode of Aider. `init` adds a block marked `# Secretless` to `.aiderignore`, the list of paths Aider leaves out, and prints `Ignore file: Aider (.aiderignore, no hook enforces it)`. When that file is the only set-up `status` finds, the verdict reads `Ignore file only: .aiderignore for Aider, which no hook enforces`. Aider reads the file itself, and Secretless does not check that it applies it. More in [Cursor, Copilot, Windsurf, Cline and Aider](use-cases/other-ai-tools.md#3-what-advisory-only-means).

## install_id

The identifier each telemetry event carries so that one machine's runs are counted once. It is the `installId` member of the telemetry setting file, `~/.config/opena2a/telemetry.json` (or `$XDG_CONFIG_HOME/opena2a/telemetry.json`), and other OpenA2A tools that read the same file send the same one. When the file holds none, the telemetry package makes one from a hash of the platform, the Node major version and the last change time of the npm cache folder, counted in 30-day steps, or a random UUID when it cannot read that folder, and stores it. While telemetry is off, Secretless writes no `install_id` and removes a stored one, and `telemetry status` prints `install_id:  none (one is created on the first run with telemetry on)`. More in [Run with telemetry off](use-cases/telemetry-off.md).

## Instruction files

The files `init` writes a Secretless block into, marked `secretless:managed`, which ask an AI tool not to read credential files and to refer to a credential by name. They are `CLAUDE.md` for Claude Code, `.cursor/rules/secretless.mdc` for Cursor (or an existing `.cursorrules`), `.github/copilot-instructions.md` for GitHub Copilot, `.windsurfrules` for Windsurf, and a `.clinerules` file, `.clinerules/secretless.md` or `.cline/rules/secretless.md` for Cline. Nothing checks that the tool follows them, which is why a project with nothing else reads `Advisory only`. Claude Code gets one too, beside its guard hook and deny patterns, so `status` lists `Tool instructions: Claude Code (advisory, not enforced)` even in a `Protected` project. More in [Cursor, Copilot, Windsurf, Cline and Aider](use-cases/other-ai-tools.md#the-six-tools).

## Not enforced

A `status` verdict: `Not enforced: the guard script is on disk and no settings file runs it`. The guard script is in `.claude/hooks/`, but no settings file runs it, `.claude/settings.json` holds no deny pattern, and no instruction file was found. `secretless-ai init` wires it again. More in [Remove Secretless from a project: what status prints after](use-cases/remove-from-project.md#3-what-status-prints-after).

## Not protected

A `status` verdict: the project has no guard script in `.claude/hooks/`, no instruction file and no ignore file, and no user-level settings cover it. Deny patterns in `.claude/settings.json` without the guard script do not count. It is also printed when `.claude/settings.json` cannot be read, since then the deny patterns and the hook entry could not be checked; that line names the file to fix instead of `init`. More in [Troubleshooting: status says Not protected](troubleshooting.md#status-says-not-protected).

## Observations

The rows `status` prints before its verdict. A `✓` row is a check that passed. A `⚠` row is one that needs attention, followed by `→` and the command that addresses it, such as `⚠ Transcript watcher not running` and `secretless-ai watch install`. The verdict counts the `⚠` rows, as in `Protected (2 observations need attention)`, or, when credentials were found in project files, `(1 unblocked credential needs review)`. `status` exits 0 whatever the verdict, so read the verdict. More in [Getting started: confirm the setup](getting-started.md#step-2-confirm-the-setup).

## Output check hook

The script `.claude/hooks/secretless-output-check.cjs` and the `PostToolUse` entry that runs it after each `Bash` call of Claude Code. It reads what the command printed and warns when it matches a credential pattern, naming the pattern and not the value. It finds a value after it is in the conversation; it does not prevent it. `status` prints `Output check hook installed (PostToolUse)`. More in [Store and use secrets: what the guard cannot see](managing-secrets.md#what-the-guard-cannot-see).

## Profile

A named store, an entry under `profiles` in `~/.secretless-ai/config.json` that names a backend, and for `gcp-sm` its project and identity. A command that reads or writes secrets for use (`run`, `env`, `secret`) takes the profile from `--profile`, then `SECRETLESS_PROFILE`, then the `profile:` line of a `.secretless` file you trusted, then `defaultProfile`. With none of these it uses the backend the config names outside any profile. `status` and `verify` print the result on their `Profile` line. More in [Named profiles](use-cases/named-profiles.md#what-a-profile-is).

## Prompt-submit hook, prompt check

The `UserPromptSubmit` entry `init` writes in `.claude/settings.json`, which runs `hook --check-prompt` on each prompt before Claude Code sends it. It refuses a prompt that holds a value shaped like a credential (a documented example key passes) or the value of a stored secret, and the refusal names the pattern or the secret's name, never the value. Reading the stored values reads the backend: a request to the service for Vault and GCP Secret Manager, and a run of `op` for 1Password. `status` prints `Prompt check installed (a credential in a prompt is refused before it is sent)`. More in [My prompt was refused](use-cases/prompt-refused.md).

## Protected

The `status` verdict for a project where Claude Code's guard hook or deny patterns apply. It is printed when a settings file runs the guard script, or the guard script is on disk and `.claude/settings.json` holds at least one deny pattern, or `~/.claude/settings.json` holds a Secretless install that reaches this project. In the last case the line reads `Protected by user-level settings in ~/.claude/settings.json`. It ends `— Clean` when no observation is marked `⚠`, and with the count otherwise. Instruction files or an ignore file alone never earn it. In `status --json` this state is `"enforcement": "hook"`.

`protect-mcp` and `mcp-status` use the word for something else: a protected MCP server is one whose entry runs through the `secretless-mcp` wrapper, which reads its secrets from the backend. More in [Troubleshooting: status says Advisory only, not Protected](troubleshooting.md#status-says-advisory-only-not-protected), and for MCP servers in [Commands: MCP server protection](commands.md#mcp-server-protection).

## Shell profile hook

Two lines added to `~/.zshenv` (on macOS, or when `SHELL` ends in `/zsh`) or `~/.bashrc`: the comment `# secretless-ai: auto-load secrets from vault` and a line that runs `secretless-ai env`, which exports every stored secret as an environment variable in each new shell. Only `secret set` writes it, after it stores the value, and only when it runs on a terminal and you answer `y` to its question. `--no-shell-hook` skips the question, and with the value piped in it is not asked. `run --only NAME -- <command>` gives one command one secret instead. More in [The shell profile hook](use-cases/shell-profile-hook.md).

## Stop hook, transcript cleaner

The `Stop` entry `init` writes in `.claude/settings.json`, which runs `clean --last` when Claude Code finishes a response, to redact credentials in the most recent session transcript of each project. `status` prints `Stop hook installed (transcript redaction)`, or `target missing (transcripts unredacted)` when the copy of Secretless the entry runs is gone. More in [Install: a project an earlier version set up](install.md#a-project-an-earlier-version-set-up).

## Tier-1 telemetry

The usage data Secretless sends unless something turns it off. "Tier-1" is the label of the `@opena2a/telemetry` package it uses, and an event holds only the tool name, version, `event` type (`command` or `error`), command name, success, duration, platform, Node major version and the `install_id`. A run that ends in an error sends one more event, whose name is the command and the error's class, such as `run:KEYCHAIN_REFUSED_REMOTE`. It is off for a run with `OPENA2A_TELEMETRY=off` or `DO_NOT_TRACK=1`, off for every run after `secretless-ai telemetry off`, and never sent from CI or a test runner. `secretless-ai telemetry status` shows the state. It has nothing to do with the Tier 1, 2 and 3 of [How it works: Architecture](how-it-works.md#architecture), which name ways to hand a credential to an agent. More in [Run with telemetry off](use-cases/telemetry-off.md) and the README's [Telemetry](../README.md#telemetry) section.

## Transcript watcher

A background process, started by `secretless-ai watch install`, that watches the folder where Claude Code saves its transcripts (`~/.claude/projects`, or `projects/` under `CLAUDE_CONFIG_DIR`, and any `--dir` you add). It redacts a credential that reaches a saved transcript and shows a desktop notification. On macOS it also starts at each login. After a successful set-up, `init` offers to install it when that folder exists, and `--no-watch` skips the offer. `status` prints `Transcript watcher running` or `⚠ Transcript watcher not running`. More in [I want to keep my API keys out of AI tools](use-cases/protect-my-credentials.md#step-1-initialize-protection).

## User-level settings

Claude Code's own settings file in your home folder, `~/.claude/settings.json`, which applies to every project. `status` reads it beside the project's file and counts it as protection for a project when it holds a Secretless install with a guard script that runs or at least one deny pattern. When the project has no set-up of its own, the verdict then reads `Protected by user-level settings in ~/.claude/settings.json`, and when that rests on the deny patterns alone a `✓ User-level deny patterns apply` row gives their count. More in [Remove Secretless from a machine](use-cases/remove-from-machine.md).
