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
- `npx secretless-ai verify`: checks that keys are usable from environment variables but hidden from AI context, and names the known credential variables that are set, never their values. Exits 1 when a credential is found in AI context or a transcript, when a transcript could not be read or is a symbolic link, when no API key is set in the environment, or when the directory is missing or cannot be opened.
- `npx secretless-ai scan`: scans source and recognized config files for hardcoded credentials (`--json` or `--format sarif` for CI). Exits 1 when it finds a credential or when the scan is incomplete (a file cap reached, a path it could not open, a file skipped for size or a path excluded by `.secretlessignore`).
- `npx secretless-ai status`: shows the protection status of the project (`--json` for CI). Exits 1 when the directory is missing or cannot be opened.
- `npx secretless-ai secret set NAME`: stores a secret. It prompts with input hidden on a terminal, or reads the value from a pipe; `--from-clipboard` reads the clipboard. Exits 2 when NAME is left out, and 1 when the name is not valid or no value was given.
- `npx secretless-ai secret list`: lists stored secret names, never values. `--long` adds descriptions and metadata. With `--needs-rotation` it lists exposed secrets not yet rotated and exits 1 while any is open.
- `npx secretless-ai import .env`: stores the `KEY=value` lines of the file as secrets and prints the names it imported (a line whose name is not valid is skipped). The file is left in place, so the person deletes it afterwards. Exits 1 when the file is not found or the import fails.
- `npx secretless-ai run --only NAME -- <command>`: runs the command with only the named secrets injected into its environment (`--only` takes a comma-separated list). Exits with the command's own exit code; exits 1 without running it when a named secret is not stored or a value is on its command line, and 2 when `--` or the command is missing.

## Upgrading and removing

The [Upgrade section of docs/install.md](install.md#upgrade) gives the commands: `npm install -g secretless-ai@latest` for an npm install, `brew upgrade opena2a-org/tap/secretless-ai` for the Homebrew tap, and `npx secretless-ai@latest <command>` when running with npx. `secretless-ai --version` prints the version now run. Upgrading the package changes nothing in a project set up earlier: run `npx secretless-ai init` again in each such project. Where `protect-mcp` protects MCP servers, run `npx secretless-ai protect-mcp` once after upgrading to 0.24.0 or later.

Removing the package (`npm uninstall -g secretless-ai`, or `brew uninstall secretless-ai`) removes only the program. The project files `init` wrote, the stored secrets, the shell profile hook and the telemetry setting file stay until removed by hand. The [Uninstall section of docs/install.md](install.md#uninstall) lists them and links the back-out pages, [remove-from-project.md](use-cases/remove-from-project.md) and [remove-from-machine.md](use-cases/remove-from-machine.md), to follow before the package is removed.

## Requirements and switches

- Node.js 20.19.0 or later: the `engines` field of `package.json` requires `>=20.19.0`.
- `OPENA2A_TELEMETRY=off` before a command turns usage telemetry off for that run, for example `OPENA2A_TELEMETRY=off npx secretless-ai scan`. `npx secretless-ai telemetry status` shows the current state; [use-cases/telemetry-off.md](use-cases/telemetry-off.md) has every switch (`DO_NOT_TRACK`, `telemetry off`, CI) and the status line each one prints.

## Where things are in this repository

- `src/cli.ts`: the CLI entry point. It dispatches each command to its module, and the build writes it to `dist/cli.js`, the `secretless-ai` binary.
- `src/commands/`: one module per command group, such as `core.ts` (`init`, `scan`, `status`, `verify`), `secrets.ts` (`secret`) and `env-run.ts` (`run`, `env`, `import`).
- `src/command-help.ts`: the text a command prints for `<command> --help`; `src/commands/help.ts` prints the full list for `--help`.
- [docs/commands.md](commands.md): the commands, MCP server protection and exit codes.
- [docs/scanning.md](scanning.md): what a scan opens, which gaps fail a build, and scanning in CI.
- [docs/json-output.md](json-output.md): the commands that take `--json`, the fields each prints, which of them a script can rely on, and a sample of each.
- [docs/managing-secrets.md](managing-secrets.md): storing secrets, using them by name, moving them and asking an assistant to use one.

## Which page to open

- [docs/getting-started.md](getting-started.md): taking a project from nothing to a first command that receives a stored secret.
- [docs/troubleshooting.md](troubleshooting.md): a message met on a first run, what it means and the command that fixes it.
- [use-cases/protect-my-credentials.md](use-cases/protect-my-credentials.md): stopping AI coding tools from reading credential files in a project.
- [use-cases/init-refused-path.md](use-cases/init-refused-path.md): an `init` that exits 1 after refusing an instruction file path (a link or an entry of the wrong kind), what was still set up, the fix and the `status` line that confirms it, with the real output of each step.
- [use-cases/verify-reports-a-problem.md](use-cases/verify-reports-a-problem.md): a `verify` that exits 1: what each `WARN`, `FAIL`, `NOT CHECKED` or `Directory not found` line means, the fix and the `verify` output that confirms it, with the real output of each. `verify` does not check the guard hook or the deny patterns; `status` does.
- [use-cases/claude-code-blocked.md](use-cases/claude-code-blocked.md): a Claude Code read or command the guard hook blocked, what the refusal means and the `run --only` route, with the real output of each step.
- [use-cases/transcript-credential.md](use-cases/transcript-credential.md): a credential in a saved Claude Code transcript: what `verify` and `status` print, `clean` to redact it, `watch install` for later ones, and what none of it covers (the key must still be rotated), with the real output of each step.
- [use-cases/secure-mcp-configs.md](use-cases/secure-mcp-configs.md): API keys that MCP client configs hold in plaintext JSON.
- [commands.md](commands.md#the-record-of-each-start): `mcp-status --history` for which MCP server was handed which secrets, `mcp-pin` for a server refused because its program changed (ask the user before running it), and `inventory` for the skills and instruction files assistants load.
- [use-cases/protect-mcp-config.md](use-cases/protect-mcp-config.md): one MCP config protected, checked and restored, with the real output of each step.
- [use-cases/mcp-server-not-starting.md](use-cases/mcp-server-not-starting.md): a protected MCP server that does not start: running the entry's command by hand to see what the wrapper printed, and for each message (`permission denied` on a source build's wrapper, `Vault directory not found`, `No binding ... is stored`, `Failed to load secrets`, a changed command, `Failed to start`) what it means, the fix and the command that confirms it, with the real output of each.
- [use-cases/migrate-from-dotenv.md](use-cases/migrate-from-dotenv.md): moving `.env` contents into encrypted storage and blocking AI tools from the files.
- [use-cases/import-env.md](use-cases/import-env.md): one `.env` file imported, checked with `secret list`, used with `run --only`, and undone, with the real output of each step.
- [use-cases/bring-your-own-vault.md](use-cases/bring-your-own-vault.md): pointing Secretless at an existing HashiCorp Vault, GCP Secret Manager or 1Password.
- [use-cases/team-setup.md](use-cases/team-setup.md): a team that resolves secrets from one shared backend.
- [use-cases/storage-backends.md](use-cases/storage-backends.md): which backend is in use, switching it, and a refusal or "not read" line for a backend this version does not implement.
- [use-cases/named-profiles.md](use-cases/named-profiles.md): choosing which store a command uses, listing every profile, and a miss that names another profile.
- [use-cases/store-secret-without-terminal.md](use-cases/store-secret-without-terminal.md): storing a secret where nobody can answer a prompt (a CI job, a container build, a script): the value piped in on standard input to `secret set NAME`, `secret list` to confirm the name, what the bare `secret set NAME`, `--from-clipboard` and `import` print and exit with there, the shell profile left as it is, and why `NAME=VALUE` is the form to avoid. A person or the CI's own secret store supplies the value; you never read or type one.
- [use-cases/move-secrets.md](use-cases/move-secrets.md): moving stored secrets from one machine to another: `export --out <file>.secretless-bundle` on the first, the bundle carried as a file and the passphrase by another route, `import <bundle>` on the second and `secret list` to confirm the names, with each refusal (`export` inside an AI agent session, a wrong passphrase, a name already stored) and the real output of each step.
- [use-cases/run-broker.md](use-cases/run-broker.md): running the local daemon that mediates credential access for agents under policy rules.
- [use-cases/broker-proxy.md](use-cases/broker-proxy.md): pointing an agent's API base URL at the broker's proxy route.
- [use-cases/broker-exchange.md](use-cases/broker-exchange.md): how the broker exchanges a signed assertion at an identity provider's token endpoint.
- [use-cases/broker-connect.md](use-cases/broker-connect.md): adding one exchange provider and its binding to the grant file.
- [use-cases/broker-check.md](use-cases/broker-check.md): testing one exchange provider against its real token endpoint and the real API.
- [use-cases/broker-issuer-export.md](use-cases/broker-issuer-export.md): publishing what a verifier needs to check the broker's assertion signature.
- [use-cases/broker-decision-events.md](use-cases/broker-decision-events.md): writing each broker decision as a `gen_ai.tool.call.decision` event to a file the operator names; off by default; the name follows a proposal that may change.
- [use-cases/broker-aim-grants.md](use-cases/broker-aim-grants.md): every grant refused after AIM was turned on, and what fixes each case.
- [use-cases/broker-terms.md](use-cases/broker-terms.md): the broker's words defined once from the code: grant file, binding, exchange provider, adapter, client assertion, client authentication, refusal code, issuer, proxy route, policy file and its time window.
- [use-cases/telemetry-off.md](use-cases/telemetry-off.md): running the tool with no usage data sent: `OPENA2A_TELEMETRY=off` or `DO_NOT_TRACK` for one run, `telemetry off` for every run, CI and test runners, and the `state: off` line of `telemetry status` that confirms it, with the real output of each.
- [use-cases/shell-profile-hook.md](use-cases/shell-profile-hook.md): the hook `secret set` can add to `~/.zshenv` or `~/.bashrc` that exports every stored secret in each new terminal: when it is offered, the two lines it writes, how to check for it (`doctor` and `status` do not report it), how to delete it by hand, and `run --only NAME -- <command>` as the alternative.
- [use-cases/run-doctor.md](use-cases/run-doctor.md): `doctor` for a key that works in a terminal but not in a subprocess, a secret written in plain text in a shell profile, or a plaintext git credential file: what each line and verdict means, the `Fix:` for each (`doctor --fix` copies only export lines of known keys; a plain-text secret goes into the store with `secret set NAME`), and the exit code of each state, with the real output of each.
- [use-cases/remove-from-machine.md](use-cases/remove-from-machine.md): taking Secretless off a machine: `secret list` to see the stored names, `secret rm NAME` or `backend purge --prefix secret --yes` to delete them, where the values sit per backend, the telemetry setting file, the watcher and broker login items, git credential helpers, user-level Claude Code hooks, the `~/.secretless-ai` directory and `npm uninstall -g secretless-ai`, with the real output of each step.
