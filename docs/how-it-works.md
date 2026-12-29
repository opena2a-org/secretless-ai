# How it works

1. **Scans** your project for hardcoded credentials in source files, key files, and the config files it recognizes by name; a directory scan does not open other files, such as `values.yaml` or `main.tf` (see [What a directory scan opens](scanning.md#what-a-directory-scan-opens)), and naming a file scans it: `npx secretless-ai scan deploy/values.yaml`. It matches 57 credential patterns from [`@opena2a/credential-patterns@0.1.3`](https://www.npmjs.com/package/@opena2a/credential-patterns), read from the installed package each time the tool starts and not copied into this repository, and 4 more for formats that catalog version does not match: 88-character Azure Storage account keys, Slack tokens with three numeric groups or a longer secret, GitHub App user access tokens (`ghu_`) and Square `EAAA` access tokens (`src/added-patterns.ts`). Six patterns for shell history and transcripts, which `scan` does not use, are kept here too (`LOCAL_PATTERNS` in `src/patterns.ts`). Suppresses fixture-path false positives via `.secretlessignore` defaults (`test/`, `__tests__/`, `examples/`, `e2e/`, `docs/vhs/`, `node_modules/`, etc.).
2. **Migrates** them to secure storage: OS keychain, 1Password, HashiCorp Vault, GCP Secret Manager, or AES-256-GCM encrypted file.
3. **Gates** AI-tool reads of credential files. 18 file patterns enforced as Claude Code deny rules, plus a PreToolUse hook that denies tool calls that would read credential files or expose secrets before they run, by one list of file names for a file-tool call and for a Bash command that reads a file: a gate on the assistant's tool path, not a security boundary around the machine. Other tools get instruction files or ignore patterns (see [Supported tools](#supported-tools)).
4. **Brokers** access through environment variables: commands and AI tools see the name, and the value goes to the process that uses it. In Claude Code a PostToolUse check warns after a Bash command prints a credential-shaped value.

## Architecture

Three layers. Use one, two, or all three. Vault Exec (Tier 2) reads the Identity Vault, not the configured [storage backend](#storage-backends); the broker (Tier 3) reads the backend. [Two separate stores](use-cases/run-broker.md#storage-two-separate-stores) says which command fills each.

**Tier 1: In-process SDK.** Credentials resolved in the call stack and zeroized after use. Available in the Python and TypeScript AIM SDKs. Sub-millisecond overhead.

**Tier 2: Vault Exec.** Runs one command with a credential from the Identity Vault (`~/.aim/vault`, filled by `vault register`) set in that command's environment. Vault Exec does not export the value to the calling shell, pass it on the command line, or write it to a file.

```bash
npx secretless-ai vault exec github -- sh -c 'printf "Authorization: Bearer %s\n" "$GITHUB" | curl -s -H @- https://api.github.com/user'
```

The child process receives the value as `$GITHUB` and holds it in its environment for as long as it runs. Vault Exec does not mask the child's output: whatever the command prints goes to whoever ran it, so when an AI assistant runs a wrapped command that prints its environment or the credential, the value enters the assistant's context (see [What the guard cannot see](managing-secrets.md#what-the-guard-cannot-see)). While the child runs, another process running as the same user can read its environment. Wraps any command, in any language.

Vault Exec does not read the configured storage backend: a secret stored with `secret set` is not visible to it, and `vault exec` stops with `Vault resolution denied: Namespace "<name>" not found`. For a secret in the backend, `run --only` sets it in one command's environment under its stored name:

```bash
npx secretless-ai run --only GITHUB_TOKEN -- sh -c 'printf "Authorization: Bearer %s\n" "$GITHUB_TOKEN" | curl -s -H @- https://api.github.com/user'
```

**Tier 3: Broker with identity policy.** A local daemon that mediates credential access across multiple agents. Policy rules allow or deny access by agent ID, credential name, time window, and rate limit. Optional AIM integration adds trust-score and capability constraints.

```bash
npx secretless-ai broker start
```

See [Run the Broker](use-cases/run-broker.md) for when to use the daemon and how to configure it.

AIM is optional. `run --only` and the broker work against any of the five [storage backends](#storage-backends) with no AIM involvement. Vault Exec needs the optional `@opena2a/aim-core` package for its Identity Vault, and no AIM server. Tier 3 adds identity-bound policy when an AIM server is reachable. Default-deny still enforces locally without one.

## Supported tools

| Tool | Protection method |
|---|---|
| Claude Code | PreToolUse hook (`secretless-guard.sh`, a gate on the assistant's tool path: denies tool calls that would read credential files or expose secrets, before they run) + PostToolUse output check (`secretless-output-check.cjs`, warns after a Bash command prints a credential-shaped value; detection, not prevention) + deny rules + CLAUDE.md |
| Cursor | `.cursor/rules/secretless.mdc` instructions |
| GitHub Copilot | `.github/copilot-instructions.md` instructions |
| Windsurf | `.windsurfrules` instructions |
| Cline | `.clinerules/secretless.md` instructions |
| Aider | `.aiderignore` file patterns |

Claude Code gets the strongest protection because it supports [hooks](https://code.claude.com/docs/en/hooks). Hook commands run before the assistant's tool calls and can deny them: a gate on the assistant's tool path, not a security boundary against other processes on the machine.

The Stop hook `init` adds, which redacts the session transcript after each turn, and the git pre-commit hook `hook install` adds store the path of the copy of Secretless that installed them (or `npx --yes secretless-ai@<version>` when that copy runs from npm's npx cache, which npm may remove), so a teammate whose checkout carries your committed `.claude/settings.json` runs `npx secretless-ai init` once, and when that copy is gone the hook prints one line naming the missing file and the command that reinstalls it, the pre-commit hook blocks the commit, and `status` and `hook status` report it as `target missing`.

`init` prints the mode of each tool it configures (`Enforced`, `Ignore file` or `Advisory`). `status` prints `Protected` only where Claude Code applies a guard hook or deny patterns; a project configured through instruction files alone reads `Advisory only`, one configured through `.aiderignore` reads `Ignore file only`, and `status --json` carries the same as `enforcement` (`hook`, `ignore-file`, `advisory` or `none`). An `advisory` project has `isProtected` false and `summary.verdict` `not-protected`: no hook runs and no deny pattern applies there.

For Cursor, GitHub Copilot, Windsurf and Cline, Secretless writes an instruction file that asks the model not to read credential files. For Aider it writes patterns to `.aiderignore`, a list of paths for Aider to leave out. The table shows the file `init` creates in a project with no rule file yet. `init` never creates a `.cursorrules` file or a single-file `.clinerules`; where a project already has one, the block is appended to it. A Cursor project whose rules live only in `.cursorrules` gets no `.mdc` file, and a Cline project with a `.cline/rules/` directory and no `.clinerules` gets `.cline/rules/secretless.md`.

## Storage backends

| Backend | Storage | Best for |
|---|---|---|
| `local` | AES-256-GCM encrypted file | Quick start, single machine |
| `keychain` | macOS Keychain or Linux Secret Service | Native OS integration |
| `1password` | 1Password vault | Teams, CI/CD, multi-device |
| `vault` | HashiCorp Vault KV v2 | Enterprise, self-hosted |
| `gcp-sm` | GCP Secret Manager | GCP-native workloads |

```bash
npx secretless-ai backend set 1password                  # switch backend
npx secretless-ai migrate --from keychain --to 1password # migrate existing secrets
```

Both lines need the 1Password CLI. On a machine with no `op` program on `PATH`, `npx secretless-ai backend set 1password` exits 1 and `npx secretless-ai migrate --from keychain --to 1password` exits 1: each is refused with nothing copied, and the configured backend stays as it was.

A shell signed in to a Mac over SSH cannot use the login keychain until it is unlocked in that shell. The refusal names the remote sign-in and the one command that unlocks it: [Over SSH on macOS](troubleshooting.md#over-ssh-on-macos).

Every command of this section was run with the built tool, in a temporary home with the OS keychain switched off: [the captured run](captures/storage-backends.txt) holds each command and what it printed. Not every line could be run to its end there; [what was run and what was not](#what-was-run-and-what-was-not) says which.

`backend set` changes where secrets are read and written from then on, and copies nothing. A secret stored before the switch stays in the store it was in, and `secret list` shows only what the configured backend holds. `migrate` copies the stored secrets from `--from` to `--to`, leaves them in `--from` as they were, and sets `--to` as the configured backend itself (`Backend config updated to:`), so it needs no `backend set` before it.

What `backend set` checks before it switches differs by backend, and a refusal exits 1. The configured backend was read after the `1password` refusal and was unchanged:

| `backend set` | In the run |
|---|---|
| `1password` | Refused with no `op` program on `PATH`: `Cannot use 1Password backend: 1Password CLI (op) not found.` |
| `keychain` | Refused under `SECRETLESS_OS_KEYCHAIN=off`, with that variable named in the message |
| `gcp-sm` | Refused with no GCP credentials found: `Cannot use GCP Secret Manager backend:` and the two ways to supply them |
| `vault` | Refused with `VAULT_ADDR` and `VAULT_TOKEN` unset: `Cannot use Vault backend: VAULT_ADDR and VAULT_TOKEN must be set.` With both set it was accepted, exit 0, although nothing was listening at the address, and the next `secret list` failed with `Error: fetch failed` |
| `local` | Accepted |

`migrate` to a backend whose program is missing copies nothing and leaves the configured backend unchanged: with no `op`, the example above printed `Destination backend "1password" is not reachable` and exited 1. A `migrate` whose writes fail is different, and still sets `--to` as the configured backend. With nothing listening at `VAULT_ADDR`, `migrate --from local --to vault` printed `Migrated: 0 secret(s)`, `Failed: 1 secret(s)` and `Backend config updated to: vault`, and exited 1. The secret was still in the encrypted file, and `backend set local` selected that file again.

`--from` takes the store the secrets are in before the switch: the backend `npx secretless-ai backend` prints as `Current:`, with `keychain` for `keychain-macos` or `keychain-linux`. With no backend configured, secrets go to the OS keychain where one is available (macOS Keychain, or Linux Secret Service when `secret-tool` is installed), as in the example, and otherwise to the encrypted file (`--from local`). Once any backend is configured, `--from local` reads the encrypted file, not the keychain.

Set `SECRETLESS_OS_KEYCHAIN=off` to refuse every call to the macOS Keychain and Linux Secret Service CLIs; reads and writes through those backends then fail with an error instead of prompting, and nothing is read from or written to another store. The value is exactly `off`, in lowercase: `OFF`, `0` or `false` leave the OS keychain reachable.

The switch does not change which backend is the default. In the run, on macOS with no backend configured, `backend` still named `keychain-macos` on its `Current:` line, and `secret set` exited 1 with `/usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.` and `Nothing was read from or written to any store.` To store secrets with the switch on, select another backend, such as `backend set local`. A command that has no call to make does not fail: the keychain backend lists names from an index file under `~/.secretless-ai`, so with nothing stored `secret list` printed `No secrets stored.` and exited 0.

To seed a new machine from a team's shared backend, `secret sync` copies the names a project's `.secretless` manifest requires (or the names given with `--only K1,K2`) into this machine's store. It prints names only, and leaves a local value that differs as it is unless `--force` is given:

```bash
npx secretless-ai secret sync --from 1password --dry-run  # one row per name: what a run would do, nothing written
npx secretless-ai secret sync --from 1password            # copy the required names of ./.secretless
npx secretless-ai setup --check                           # confirm nothing required is missing
```

These lines are for a project folder that holds a `.secretless` manifest. In a folder with none, `npx secretless-ai secret sync --from 1password --dry-run` exits 2 and `npx secretless-ai secret sync --from 1password` exits 2: each prints `No .secretless manifest in this directory, so no names were chosen to sync.` and reads and writes nothing, whether or not `op` is installed. There `npx secretless-ai setup --check` exits 1 with `FAIL: No .secretless manifest to check against.`, since it has no list of required names.

`secret sync` prints one row for each name. These are the rows the run printed, with a stand-in for a shared `vault` backend as `--from`:

| Row | On a dry run | The name is |
|---|---|---|
| `created` | `would create` | in the shared backend and not stored on this machine |
| `updated` | `would update` | stored on this machine with a different value, and `--force` was given |
| `unchanged` | `unchanged` | stored on this machine with the same value |
| `conflict` | `conflict` | stored on this machine with a different value, which is left as is |
| `kept` | `kept` | not in the shared backend, and stored on this machine |
| `not found` | `not found` | not in the shared backend and not stored on this machine |

The tool has one more row, `failed`, for a name it could not read or store. No run printed it.

A sync with a `conflict` or a `not found` row exited 1, on a dry run as well, and printed a `Fix:` line for each: `secret sync --from vault --only NAME --force` for a conflict, `secret set NAME` for a name that was not found. A sync whose rows were all `unchanged` and `kept` exited 0 and ended with `Verify:  npx secretless-ai setup --check`. A `--from` that names this machine's own store is refused, exit 2.

`setup --check` reads this machine's store and the environment. It printed `PASS: All required secrets are configured.` and exited 0 when each required name was stored, and also when the one name that was not stored was set in the environment, which it listed under `From environment (not stored):`. With a required name in neither place it listed the name under `Missing secrets:` and exited 1.

To write a stored secret to Azure Key Vault, HashiCorp Vault or GCP Secret Manager for a deployment, see [Push secrets to a cloud secret store](managing-secrets.md#push-secrets-to-a-cloud-secret-store).

### What was run and what was not

The run used no account and no credential of any service, had no 1Password CLI, no `vault` program and no `gcloud` on its `PATH`, and made no call to the OS keychain. The `VAULT_TOKEN` it set was a value made at run time for the stand-in named below. The [capture](captures/storage-backends.txt) says how it was set up.

| Line of this section | In the run |
|---|---|
| `npx secretless-ai backend set 1password` | Run as written, as far as the refusal: no `op` program |
| `npx secretless-ai migrate --from keychain --to 1password` | Run as written, as far as the refusal: no `op` program. Nothing was read from the keychain |
| `npx secretless-ai backend` | Run in full |
| `npx secretless-ai secret sync --from 1password --dry-run` | Run as written, as far as the refusal: no `op` program |
| `npx secretless-ai secret sync --from 1password` | Run as written, as far as the refusal: no `op` program |
| `npx secretless-ai setup --check` | Run in full, failing and passing |
| `backend set` with `local`, `keychain`, `vault` and `gcp-sm` | Run: `local` accepted, `vault` refused and then accepted, the other two refused |
| `migrate --from local --to vault`, and `secret sync --from vault` with `--dry-run`, `--only` and `--force` | Run in full against a stand-in on `127.0.0.1` that answers the Vault KV v2 requests the tool sends. It is not HashiCorp Vault |

Not run:

- Anything with a 1Password, HashiCorp Vault or GCP account, so no line above with `1password` went past its refusal, and what the tool prints when `op` is installed and not signed in was not seen.
- Anything that calls the OS keychain: storing or reading a secret in it, `migrate --from keychain` with secrets in it, and `SECRETLESS_OS_KEYCHAIN` set to `OFF`, `0` or `false`, which would have reached this machine's real keychain. With nothing in the keychain there was no stored value to read, so under `SECRETLESS_OS_KEYCHAIN=off` the run saw a write refused and saw no read refused.
- Linux: the Secret Service backend, and the default backend with and without `secret-tool` installed. The run was on macOS, where the default was `keychain-macos`.
- The Storage column of the table: the run did not inspect how a backend stores a value.

## NanoMind integration

Optional integration with [NanoMind](https://github.com/opena2a-org/nanomind) for enhanced security analysis:

```bash
npm install @nanomind/guard @nanomind/engine  # optional
```

- **MCP injection screening.** `protect-mcp` screens env-var values for prompt-injection patterns and warns when suspicious content is detected.
- **Generated scan context.** `scan --explain` prints a detailed view of each finding without NanoMind: the pattern that matched, the inputs to its confidence score, the path rule that applied, and Fix and Verify commands. It can also add a model-written note beside each finding, off by default and enabled with `SECRETLESS_NANOMIND_EXPLAIN=1`. The note needs the engine's local model and runtime, which installing `@nanomind/engine` does not download. It is off because the local engine does not yet produce explanations worth showing: over 30 measured runs, none were usable and several asserted things about the credential that were not true. Verified remediation always comes from the finding itself, never from the model.

Both features gracefully degrade when NanoMind packages are not installed.

## What it does not cover

For Cursor, GitHub Copilot, Windsurf and Cline, nothing enforces the instruction file, and it has no effect unless the tool loads that file. For Aider, no hook enforces `.aiderignore`, and Secretless does not check that Aider applies it.

The hook and the deny rules check a command before it runs and cannot see what it prints, so a command whose own output is a credential puts that value in AI context. In Claude Code the PostToolUse check warns after such a command runs: see [What the guard cannot see](managing-secrets.md#what-the-guard-cannot-see).
