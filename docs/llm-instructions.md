# Instructions for coding assistants

This page is for an AI coding assistant that helps someone use secretless-ai. It says what the tool is for, the rules to follow around secrets, the commands for the common jobs and where things are in this repository.

## What secretless-ai is

secretless-ai keeps API keys out of project files and out of an AI tool's context. It stores secrets in a storage backend (the OS keychain, a local encrypted store, 1Password, Vault or GCP Secret Manager), hands a value to the one command that needs it, and sets up Claude Code, Cursor, GitHub Copilot, Windsurf, Cline and Aider not to read credential files. Reach for it when a project needs an API key, when a key sits in a `.env` file or in source, or when someone asks whether their AI tools can see their secrets.

## Rules for an assistant

- Refer to a secret by its name only, such as `STRIPE_SECRET_KEY`. The name is not secret; the value is.
- Never read, print or echo a stored value. Do not run `secretless-ai secret get`, `secretless-ai env` or `env` under `run`, and do not `cat` a `.env` file. `secret get --force` and `env` are refused when an AI agent runtime is detected.
- Never put a value on a command line. `secret set NAME=VALUE` puts the value in shell history, and a process's arguments are visible in `ps`.
- To store a secret, ask the person to run `npx secretless-ai secret set STRIPE_SECRET_KEY` in their own terminal. On a terminal it prompts with input hidden, so the value never reaches you. For a key copied from a web page, `npx secretless-ai secret set STRIPE_SECRET_KEY --from-clipboard` reads the clipboard and then clears it, unless the clipboard changed in the meantime.
- To give a command its secret, run it under the injector, which puts the value in that command's environment only:

```bash
npx secretless-ai run --only STRIPE_SECRET_KEY -- node charge.js
```

- The program must read the value from its environment. `run` refuses to start a command whose arguments carry a stored value of eight or more characters, so do not expand the variable into the command line yourself.
- To see which secrets exist, list their names with `npx secretless-ai secret list`. To see which credential variables the shell sets, run `npx secretless-ai verify`, which names the known ones that are set, without their values.

## Commands for the common jobs

Every command below is run as `npx secretless-ai <command>` or, after a global install, `secretless-ai <command>`. Each accepts `--help`. For each of them, exit `2` means the command line was refused and nothing ran (an unknown command, a missing argument or an unknown flag).

- `npx secretless-ai init`: sets up protections for the AI tools in the current project (deny rules, hooks and instruction files; Claude Code when no tool is detected). Exits 1 when the directory does not exist, a Claude Code settings file cannot be read or is not a JSON object, a custom rules file is not fully in force, or a tool was left not configured.
- `npx secretless-ai verify`: checks that keys are usable from environment variables but hidden from AI context, and names the known credential variables that are set, never their values. Exits 1 when a credential is found in AI context or a transcript, when no API key is set in the environment, or when the directory is missing or cannot be opened.
- `npx secretless-ai scan`: scans source and recognized config files for hardcoded credentials (`--json` or `--format sarif` for CI). Exits 1 when it finds a credential or when the scan is incomplete (a file cap reached, a path it could not open, a file skipped for size or a path excluded by `.secretlessignore`).
- `npx secretless-ai status`: shows the protection status of the project (`--json` for CI). Exits 1 when the directory is missing or cannot be opened.
- `npx secretless-ai secret set NAME`: stores a secret. It prompts with input hidden on a terminal, or reads the value from a pipe; `--from-clipboard` reads the clipboard. Exits 2 when NAME is left out, and 1 when the name is not valid or no value was given.
- `npx secretless-ai secret list`: lists stored secret names, never values. `--long` adds descriptions and metadata. With `--needs-rotation` it lists exposed secrets not yet rotated and exits 1 while any is open.
- `npx secretless-ai import .env`: stores the `KEY=value` lines of the file as secrets and prints the names it imported (a line whose name is not valid is skipped). The file is left in place, so the person deletes it afterwards. Exits 1 when the file is not found or the import fails.
- `npx secretless-ai run --only NAME -- <command>`: runs the command with only the named secrets injected into its environment (`--only` takes a comma-separated list). Exits with the command's own exit code; exits 1 without running it when a named secret is not stored or a value is on its command line, and 2 when `--` or the command is missing.

## Requirements and switches

- Node.js 20.19.0 or later: the `engines` field of `package.json` requires `>=20.19.0`.
- `OPENA2A_TELEMETRY=off` before a command turns anonymous usage telemetry off for that run, for example `OPENA2A_TELEMETRY=off npx secretless-ai scan`. `npx secretless-ai telemetry status` shows the current state.

## Where things are in this repository

- `src/cli.ts`: the CLI entry point. It dispatches each command to its module, and the build writes it to `dist/cli.js`, the `secretless-ai` binary.
- `src/commands/`: one module per command group, such as `core.ts` (`init`, `scan`, `status`, `verify`), `secrets.ts` (`secret`) and `env-run.ts` (`run`, `env`, `import`).
- `src/command-help.ts`: the text a command prints for `<command> --help`; `src/commands/help.ts` prints the full list for `--help`.
- [docs/commands.md](commands.md): the commands, MCP server protection and exit codes.
- [docs/scanning.md](scanning.md): what a scan opens, which gaps fail a build, and scanning in CI.
- [docs/managing-secrets.md](managing-secrets.md): storing secrets, using them by name, moving them and asking an assistant to use one.
