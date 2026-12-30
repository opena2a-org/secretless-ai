# Commands

The scan command, MCP server protection, the flags for triaging findings, exit codes, what a command started by `run --only` finds in its environment, the flags of the other commands, and running Secretless through `opena2a-cli`. Commands for stored secrets are in [Store and use secrets](managing-secrets.md).

## Scan for hardcoded credentials

```bash
npx secretless-ai scan
```

`scan` reads the project's source files, key files and the config files it recognizes by name, and exits 1 when it finds a credential. [What a directory scan opens](scanning.md#what-a-directory-scan-opens) names the files it reads, and [Triage helpers](#triage-helpers) lists the flags that narrow a scan.

Four more flags change what `scan` reads or shows:

- `scan --history` scans shell history for credentials instead of files.
- `scan --include-tests` includes test files in the source scan. Without it, a directory scan lists a test file as `test file (--include-tests)` and does not read it, and lists a test directory once, as `test directory (--include-tests)`, and does not enter it.
- `scan --max-file-size <size>` sets the per-file size cap, such as `20mb` or `500kb`. A file over the cap is reported as skipped for size.
- `scan --show-placeholders` shows the values hidden as placeholders. Without it, a scan counts them on a `looked like a placeholder` line and exits by the rest; with it, each one is a finding and the scan exits 1.

## MCP server protection

MCP client configs often hold API keys in plaintext JSON. Any assistant that can read files on your machine can read them. Secretless encrypts them.

```bash
npx secretless-ai protect-mcp
```

```
  Secretless MCP Protection

  Scanned 1 client(s)

  + claude-desktop/browserbase
      BROWSERBASE_API_KEY (encrypted)
  + claude-desktop/github
      GITHUB_PERSONAL_ACCESS_TOKEN (encrypted)
  + claude-desktop/stripe
      STRIPE_SECRET_KEY (encrypted)

  3 secret(s) encrypted across 3 server(s).

  Protected servers start as before.
  Run `npx secretless-ai mcp-status` to check status anytime.
  Run `npx secretless-ai mcp-unprotect` to restore originals.
```

Scans the configs of Claude Desktop, Cursor, Claude Code, VS Code, and Windsurf in your home directory, and `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp.json` and `mcp.json` in the current directory. Secrets move to your configured backend. Non-secret env vars (URLs, regions) stay untouched.

Of the project-level configs, `protect-mcp` rewrites `.mcp.json` only. It writes this machine's wrapper path into each config it rewrites, and a project-level config is usually committed, so it lists the others as not checked and leaves them as they are; `mcp-status` shows their servers. When either command finds no config, it lists every path it looked in.

```bash
npx secretless-ai protect-mcp --backend 1password   # store MCP secrets in 1Password
npx secretless-ai mcp-status                        # show which servers are protected
npx secretless-ai mcp-unprotect                     # restore original configs from backup
```

`protect-mcp` exits 1 when it cannot reach the backend it is to store the secrets in: it names the reason and leaves every config as it was. With `--backend 1password` it exits 1 while the 1Password CLI (`op`) is not installed or not signed in.

## Triage helpers

```bash
npx secretless-ai scan --min-confidence 0.85   # high-confidence findings only
npx secretless-ai scan --max-files 20000       # raise the per-walk file cap (default 5000)
npx secretless-ai ignore scripts/seed.js       # stop scan reading a path; it is reported as excluded (exit 1)
npx secretless-ai ignore --pattern 'seed/**/*.ts'
npx secretless-ai diff main                    # audit secretless-managed file changes vs a git ref (exit 2 outside a git repository)
npx secretless-ai scan --json                  # machine-readable findings for CI
npx secretless-ai scan --format sarif > secretless.sarif   # the same findings as SARIF 2.1.0, for GitHub code scanning
npx secretless-ai scan --check-validity        # ask each credential's issuer whether it still accepts it (opt-in)
npx secretless-ai status --json                # protection state for CI (gate on summary.verdict)
```

`ignore` narrows what `scan` reads: it appends a gitignore-style line to `.secretlessignore` in the current directory, and `scan` stops reading the paths that line matches. It reports each one it would have read as excluded by `.secretlessignore` and exits 1, because an excluded path is not known to be clean; `npx secretless-ai scan --no-ignore` reads them. `ignore` says after writing a line whether `scan` will exit 1 for it: a line that matches only files `scan` does not open, such as `.txt` files, changes nothing in `scan`. A false positive is handled in the value, not with `ignore`: remove or rewrite it (the finding's own `Fix:`), use `--min-confidence` when its confidence is low, or give a sample value a placeholder word such as `example`, `placeholder` or `fake`, which `scan` hides (the full list is `PLACEHOLDER_INDICATORS` in [`src/patterns.ts`](https://github.com/opena2a-org/secretless-ai/blob/main/src/patterns.ts)); there is no allow-list for a single finding.

`diff` exits 0 whether or not a managed file changed. It exits 2 when it has nothing to compare with: outside a git repository, in one with no commits, or when the repository does not have the ref, such as `main` where the branch has another name. It also exits 2 when `git` is not on the PATH, and the message is then `Not a git repository` too.

`scan` renders a `Confidence: high (0.92)` line under every finding. The score combines pattern specificity, value entropy, value length, and path tier. Findings in a file under a `test-fixtures` folder are tagged `(looks like a test fixture)`, and so are, with `--no-ignore`, findings whose path matches the default-ignore list, so they stay visible without being re-suppressed. In `--json` the tag is `looksLikeFixture: true`; it changes no count, severity or exit code.

`scan --check-validity` asks the provider that issued each found credential whether it still accepts it, and prints `Validity: live`, `rejected`, `unknown` or `not checked` under the finding (`validity` on each finding and `summary.validity` in `--json`). It is off by default, and without it no credential is sent anywhere. With it, the matched value goes over HTTPS to that provider's own API and to no other host: GitHub (app installation tokens included), GitLab, Anthropic, OpenAI, OpenRouter, Fireworks AI, Groq, Hugging Face, Replicate, Google OAuth access tokens, Slack (tokens and webhook URLs), Discord (bot tokens and webhook URLs), Telegram, SendGrid, npm, DigitalOcean, Heroku, Netlify, Stripe and Linear credentials are checked, and `scan --help` lists the endpoint for each. An AWS key is checked as a pair: the access key ID and the secret access key found with it in one file make one GetCallerIdentity request to sts.amazonaws.com signed with the secret (Signature Version 4), so the key ID and the signature are sent and the secret is not. A file is paired when its findings hold one of each, or several of each that, taken in line order two at a time, are each one key ID and one secret. A key ID and a secret found on one line, which the scan reports as two findings, both count, and are never split between two pairs. A key ID paired with different secrets, or a secret paired with different key IDs, in the scanned files is sent with none of them. A token from a self-managed GitHub or GitLab instance still goes to api.github.com or gitlab.com, which did not issue it, and a key from the AWS China or GovCloud partition still goes to sts.amazonaws.com, whose partition did not issue it. A webhook URL is itself the credential: its path goes to the host that serves it, and nothing else from it. A Discord webhook URL is fetched with GET, the webhook's read-only endpoint, at discord.com whether the URL named discord.com or discordapp.com; a Slack webhook URL is sent a POST whose body is `{}`, a message with no text, which Slack refuses before posting anything. Other types, such as connection strings, private keys and AWS STS temporary keys, read `not checked`, and nothing is sent for them. An OpenAI project key value is not sent either when it is shorter than 132 characters or the scan found a `-` or `_` right after it: the key can hold `-` or `_`, where the pattern stops, so such a value may be only the part before one, and the finding says so. `live` means the host answered 200 (or, for a Slack webhook, that hooks.slack.com refused the empty message with 400 `no_text` rather than refusing the URL), `rejected` that it answered 401 (Slack states a rejection in the body of a 200, Google's tokeninfo in the body of a 400, Discord's webhook endpoint as 404 Unknown Webhook, hooks.slack.com as 403 `invalid_token` or 404 `no_service` or `no_team`, and AWS STS as 403 `InvalidClientTokenId` or `SignatureDoesNotMatch`), and `unknown` any other answer or none, a `SignatureDoesNotMatch` that names the request time among them; the answer changes neither the severity nor the exit code.

### Exit codes and scan coverage

Exit codes: `0` clean, `1` credentials found (or an incomplete scan, or a `scan`, `status` or `verify` target that is missing or cannot be opened, or a `clean` that met a transcript file or directory it could not read or a symbolic link it does not follow, each of which it lists, or an `init` that left a tool not configured, or a `verify` that found no API key in the environment to check, or a `protect-mcp` that could not reach its backend, or a `run --only` given a name that is not in the store), `2` the command line was refused and nothing ran, such as an unknown command or subcommand, a command given none of the arguments it needs, an argument `clean`, `doctor` or `init` does not take, a backend type, `backend purge` prefix or cache duration it does not take, a `rules test` pattern it does not take, one backend given to `migrate` as both `--from` and `--to`, or a flag it could not bind. `diff` also exits `2` when it has no git ref to compare with, and `run` exits with the code of the command it started, whatever that is. Gate CI on `2` separately: it means the tool did not answer the question, not that the answer was clean.

A scan that stops at the file cap, or cannot open a path, exits 1 and says `No credentials found in the files scanned` rather than `No hardcoded credentials found`; `summary.truncated` and `summary.unreadable` carry the same signal in `--json`. An unrecognised flag, or a flag without a value it can use, is refused with exit 2 before anything runs, rather than partly ignored; `feedback`, `diff` and `mcp-status` instead warn about an unrecognised flag and continue. [Scan coverage and exit codes](scanning.md) says what a directory scan opens, which gaps fail a build and which do not, and shows a sample `--json` summary.

## What a command started by `run --only` receives

```bash
npx secretless-ai run --only NAME -- cmd
```

When `NAME` is not in the store, `run` exits 1 and does not start `cmd`. It also exits 1 when the stored value is on the command line of `cmd`, or when `cmd` cannot be started. Otherwise it exits with the exit code of `cmd`.

With `--only`, `run` and `env` read only the named entries, on every backend: a listing of names that returns no value settles which entries are meant, and the store is asked for the value of each of those and of no other, so an entry it refuses stops the command only when `--only` names it.

`cmd` starts with a copy of the calling shell's environment, changed as follows:

- **The named secret** is set to its stored value. If the shell already exports a variable with that name, the stored value replaces it.
- **The other stored secrets** are not added. If the shell exports a variable with the name of one of them, `cmd` does not receive that variable, whatever its value, and one line on standard error names it.
- **Credential variables the shell exports that are not in the store** are passed on. `--only` compares names with the store and does not judge whether a variable looks like a credential, so an exported `OTHER_TOKEN` that was never stored reaches `cmd`, and no message says so. To keep it out, remove it for that one command: `env -u OTHER_TOKEN npx secretless-ai run --only NAME -- cmd`.

The calling shell keeps its own variables in every case. [The captured run](captures/run-only.txt) shows each case with three stored test secrets and one exported variable that is not stored; for the first point, the shell exports the named secret as an empty variable. The run prints whether each name is set, never a value.

`run` takes two more flags:

- `run --allow-argv -- cmd` starts `cmd` even when a secret value is on its command line, where process listings (`ps`) show it.
- `run --profile <name> -- cmd` reads the secrets of that [profile](glossary.md#profile), a named store. A profile that is not defined is refused with exit 1, and `cmd` is not started.

## Flags of the other commands

Every command answers `--help` with its own flags and runs nothing; a subcommand answers with the help of its command. Each line below says what one flag does. [Scan coverage and exit codes](scanning.md), [Store and use secrets](managing-secrets.md) and [How it works](how-it-works.md) say more about some of them.

- `--version`, given in place of a command, prints the version.
- `init --no-watch` leaves the transcript watcher as it is, without asking to install it.
- `verify --all` lists every known env var, not only the summary.
- `scan-staged --no-ignore` disables `.secretlessignore` and the default-ignore list.
- `scan-staged --allow-skipped` reports staged content that was not scanned without failing on it. A secret found in what was scanned still exits 1.
- `clean --last` cleans only the most recent session of each project.
- `clean-history --dry-run` previews without modifying: it writes nothing, and counts the files that would change and the lines that would be redacted.
- `env --profile <name>` exports the secrets of that [profile](glossary.md#profile). A profile that is not defined is refused with exit 1.
- `doctor --fix` applies the shell profile fixes `doctor` finds. It does not change the git credential files `doctor` reports.
- `import --detect` finds the `.env` files in the current directory and imports them.
- `import <bundle> --force` replaces the names already in this machine's store. It applies to a bundle only, not to a `.env` file.
- `setup --backend <type>` checks or stores in that backend instead of the configured one: `local`, `keychain`, `1password`, `vault` or `gcp-sm`. Another type is refused with exit 2.
- `secret set <NAME> --no-shell-hook` leaves the shell profile as it is, without asking to add the hook.
- `secret set <NAME> --from-clipboard --keep-clipboard` leaves the value in the clipboard instead of clearing it once it is stored.
- `secret list --all-profiles` lists the names each profile holds, and exits 1 when a profile cannot be read.
- `secret list --profile <name>` uses the store of that profile. The other `secret` subcommands take the flag too.
- `secret sync --manifest <file>` copies the required names of that `.secretless` file.
- `watch start --dir <path>` and `watch install --dir <path>` watch that directory besides the default. The flag is repeatable.
- `hook --check-only` is the session check, for a PreToolUse hook to run. It prints nothing and exits 0 while the session is warm, or was never warmed.
- `warm --ttl <duration>` sets the session TTL, as `300`, `5m`, `1h` or `1d`.
- `warm --no-broker` skips auto-starting the broker daemon.
- `warm` reads every stored secret into the encrypted cache, so the session that follows asks the store for nothing, and says how that went on its `Cache:` line. `3 secrets preloaded` is the count the store answered for. `nothing stored (the store answered and holds no entry)` is an empty store. `NOT preloaded:` is followed by the first line of the store's own reason, and the command exits 1 after it has printed the session and the broker lines: the session is warm, and the first read of a secret would meet the same refusal. Under the report it prints what the store said next, which for the macOS Keychain is the cause and the `security unlock-keychain` command. Where the store answered for `secret/` and refused `mcp/`, or the other way round, the line gives both counts, as `2 secrets preloaded, 1 NOT preloaded:`, a `Not read:` line names the entries, and the exit code is 1; where the store cannot name them, the line says `not preloaded: all under mcp/`. A store that answers a read with some entries left out, as Vault does for a token that may list a key and not read it, is reported the same way, with those entries on the `Not read:` line and its reason for the first; when it answers for none, the line is `NOT preloaded:`. The `local` backend, chosen with `backend set local`, needs no preload and prints `no preload needed (the local backend asks for no prompt)`, exit 0. With no backend configured the store is the OS keychain where there is one, and it is preloaded and reported as the keychain backend is. Run on a session that is warm already, `warm` prints `Session is already warm.` and its expiry, authenticates nothing and starts no broker, and still runs the preload and prints the `Cache:` line, with exit 1 for a refusal: what the cache holds is served from it, so the store is asked only for what an earlier run could not read. That run opens the store only for a session that is warm by the TTL it was authenticated with, and it writes no cache TTL. `--ttl` on such a run changes which session this command calls already warm, as before, and nothing else: on a session whose own TTL has ended, `warm --ttl 30d` prints `Session is already warm.` and `Cache:        not preloaded: the session's own TTL has ended, so no store was opened`, reads nothing and exits 0. `warm` without `--ttl` authenticates again there, and preloads.
- `rules test <pattern> --env` tests the pattern as an environment variable rule.
- `rules test <pattern> --file` tests the pattern as a file rule.
- `rules test <pattern> --bash` tests the pattern as a bash command rule.
- `backend purge --prefix mcp` and `backend purge --prefix secret` limit the purge to one kind of entry.
- `backend purge --yes` deletes the entries. Without `--yes`, `backend purge` counts them by kind, deletes nothing and prints the command that does.

`broker start` takes these:

- `broker start --port <port>` sets the HTTP port (default 19421).
- `broker start --grant-file <path>` names the grant file, which turns on `POST /grant`. `broker check`, `broker connect` and `broker issuer export` take `--grant-file <path>` too, for the grant file they read or change.
- `broker start --agent-atx <path>` names the agent credential file, which turns on `/g/<grant>/`.
- `broker start --policy-file <path>` names the policy file, which turns on `POST /resolve`.
- `broker start --no-resolve` keeps `POST /resolve` off: the default policy file is not read.
- `broker start --aim-url <url>` gives the AIM server URL for identity verification.
- `--aim-token` gives `broker start` the bearer token for AIM auth. Prefer the `SECRETLESS_AIM_TOKEN` environment variable: a flag value shows in `ps` and in shell history.

The other `broker` subcommands take these:

- `broker try --replay-refusal` replays the refusal of the stand-in token endpoint.
- `broker check <id> --grant <grant://name>` names the grant to check, when the provider has several.
- `broker check <id> --path <path>` gives the path of the audience the GET is made on (default `/`).
- `broker connect <id> --grant <grant://name>` names the grant the new binding is for.
- `broker connect <id> --token-endpoint <url>` gives the URL of the new provider's OAuth token endpoint.
- `broker connect <id> --client-id <id>` gives the client id the provider registered for the broker.
- `broker connect <id> --trust-class <class>` names the capability an agent must hold for the grant.
- `broker connect <id> --min-trust-level <n>` sets the lowest trust level the grant admits.
- `broker connect <id> --oasb-level <floor>` sets the lowest OASB level the grant admits, such as `'>=L2'`.
- `broker connect <id> --scope <scope>` names the scope the broker asks the provider for.
- `broker connect <id> --audience <url>` gives the origin of the API the token is for.
- `broker connect <id> --ttl <seconds>` sets the longest life of a credential under the grant.
- `broker issuer export --out <dir>` names the folder the two files, the discovery document and the key set, are written under.
- `broker issuer export --no-previous` leaves the previous key out of the key set.

`vault` takes these:

- `vault init --name <name>` names the agent identity `vault init` creates (default `secretless-agent`), which it prints on its `Agent:` line. An identity that already exists keeps its name, and `vault init` prints that `--name` was not applied.
- `--env <VAR>`, on `vault register` and `vault rotate`, reads the value from an environment variable, which keeps it out of shell history and the process list.
- `--value` gives the value as an argument of `vault register` or `vault rotate`, which shell history keeps. Omit it to be prompted.
- `vault register <namespace> --description <desc>` records a description of the namespace.
- `vault register <namespace> --operations <ops>` takes the operations, comma-separated: `read`, `write`, `delete`, `admin`.
- `vault register <namespace> --url-patterns <pats>` takes the URL patterns, comma-separated.
- `vault exec <namespace> --env-name <VAR>` names the env var the command receives the credential in (default: the namespace in upper case with each dash turned into an underscore, so `aws-prod` is received as `AWS_PROD`).
- `vault audit --limit <n>` sets the most audit events to show, the latest ones (default 50).
- `vault audit --since <ISO-date>` shows the audit events after that timestamp.
- `vault audit --namespace <ns>` shows the audit events of one namespace.
- `vault migrate --env-file <path>` migrates from a `.env` file.
- `vault migrate --dry-run` previews the migration without writing.

## Using with opena2a-cli

[`opena2a-cli`](https://github.com/opena2a-org/opena2a) is the unified CLI for the OpenA2A security toolchain. `opena2a secrets` runs the secretless-ai release opena2a-cli depends on, which can be older than the one this page describes: opena2a-cli 0.10.13 depends on `secretless-ai@^0.14.1`, so `opena2a secrets` runs 0.14.x, which has no `secret push`, `secret sync`, `git-credential` or `telemetry` command. For those, run `npx secretless-ai` directly. `npm view opena2a-cli dependencies.secretless-ai` prints the range the latest opena2a-cli depends on.

```bash
npm install -g opena2a-cli
opena2a review          # full security dashboard
opena2a secrets init    # initialize secretless protection
```
