# Commands

The scan command, MCP server protection, the listing of skills and instruction files, the flags for triaging findings, exit codes, what a command started by `run --only` finds in its environment, and running Secretless through `opena2a-cli`. Commands for stored secrets are in [Store and use secrets](managing-secrets.md).

## Scan for hardcoded credentials

```bash
npx secretless-ai scan
```

`scan` reads the project's source files, key files and the config files it recognizes by name, and exits 1 when it finds a credential. [What a directory scan opens](scanning.md#what-a-directory-scan-opens) names the files it reads, and [Triage helpers](#triage-helpers) lists the flags that narrow a scan.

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

  3 server(s) cannot be pinned, and start without a check of their program:
    * claude-desktop/browserbase
        npx is given @browserbasehq/mcp-server with no version, so each start can run another release
    * claude-desktop/github
        npx is given @modelcontextprotocol/server-github with no version, so each start can run another release
    * claude-desktop/stripe
        npx is given @stripe/mcp with no version, so each start can run another release

  Protected servers start as before.
  Run `npx secretless-ai mcp-status` to check status anytime.
  Run `npx secretless-ai mcp-unprotect` to restore originals.
```

Scans the configs of Claude Desktop, Cursor, Claude Code, VS Code, and Windsurf in your home directory, and `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp.json` and `mcp.json` in the current directory. Secrets move to your configured backend. Non-secret env vars (URLs, regions) stay untouched.

Of the project-level configs, `protect-mcp` rewrites `.mcp.json` only. It writes this machine's wrapper path into each config it rewrites, and a project-level config is usually committed, so it lists the others as not checked and leaves them as they are; `mcp-status` shows their servers. When either command finds no config, it lists every path it looked in.

```bash
npx secretless-ai protect-mcp --backend 1password   # store MCP secrets in 1Password
npx secretless-ai mcp-status                        # show which servers are protected, and each one's pin
npx secretless-ai mcp-status --history              # show which server was handed which secrets, and when
npx secretless-ai mcp-pin cursor/weather            # accept a server's program as it is now
npx secretless-ai mcp-unprotect                     # restore original configs from backup
```

### The record of each start

Each time the wrapper hands secrets to a server, it first appends one line to `~/.secretless-ai/mcp-history.jsonl`. `mcp-status --history` prints the lines, oldest first:

```
  Secretless MCP History

  2026-12-26T23:33:04.946Z  cursor/weather
      config:  <HOME>/.cursor/mcp.json
      secrets: WEATHER_API_KEY
      program: /opt/homebrew/bin/node sha256:08bfa72a56edb0dc8e04460f79bc5b51bd7948e6d26a4a55370a31d347a0e97b
      program: <HOME>/server.js sha256:96e60059ec0b53c61dd753163696036d2f512249b3aaca62be336f62b68df331
      pin:     pinned

  1 start(s) recorded.
  The record is <HOME>/.secretless-ai/mcp-history.jsonl. It holds names, never a value.
```

| Field | What it holds |
|---|---|
| `schema` | `1` |
| `time` | when, in UTC |
| `config` | the config file the server was started from |
| `project` | for a server kept for one project in `~/.claude.json`, that project's path |
| `client`, `server` | the client and the server's name in that config |
| `secrets` | the names of the secrets handed over |
| `program` | path and SHA-256 of the executable started, then of each other program file the command names |
| `packages` | name and version of each package the command gives an exact version |
| `pin` | `pinned`, `unpinned` or `unpinnable` |
| `unpinnable` | why the program cannot be pinned |

No line holds a value, its length or a hash of it: every hash is of a program file. The line is written before the server starts, and a server whose line cannot be written is not started, so a line can stand for a start that then failed. A start the wrapper refuses hands nothing over and is not recorded. The file is readable by your user only. At 1 MiB it is moved to `mcp-history.1.jsonl`, over the one there, so the two files hold the most recent starts. A server that runs through a wrapper from an earlier version writes no line.

### The program a server is pinned to

`protect-mcp` pins each server it protects to the program its command names, in `~/.secretless-ai/mcp-pins.json`. Before each start the wrapper works the program out again. When it is not the pinned one, the wrapper reads no secret, starts nothing, prints what changed and exits 1:

```
secretless-mcp: The program of client "cursor", server "weather" is not the one it is pinned to, so no secret was read. The server was not started.
secretless-mcp:   pinned: <HOME>/server.js sha256:96e60059ec0b53c61dd753163696036d2f512249b3aaca62be336f62b68df331
secretless-mcp:   now: <HOME>/server.js sha256:a89488c5bf4f86e83d388530aa26b98dc6950e0394573c69c5264a3d88b53707
```

Look at the change. If you expect it, such as after an update, `npx secretless-ai mcp-pin cursor/weather` pins the program as it is now; a server name alone, or `--all`, works too. Running `protect-mcp` again does not accept a changed file. When you change the command in a home config, `protect-mcp` binds the entry again and moves its pin to what the new command names.

`mcp-status` shows each protected server's program as `pinned`, `changed`, `unpinned` or `cannot be pinned`. An unpinned server, such as one an earlier version protected, starts as before; `protect-mcp` pins it.

| Command | Pinned to |
|---|---|
| a program by path, or by name on `PATH` | the file's path and SHA-256 |
| `node`, `tsx`, `python`, `bash`, `ruby`, `perl`, `php`, `java -jar`, `bun`, `deno run`, `uv run` with a script file | the script's path and SHA-256 |
| `npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx`, `uvx`, `uv tool run`, `pipx run` with an exact version, as `pkg@1.2.3` or `pkg==1.2.3` | the package name and version |
| `docker run`, `podman run` with `image@sha256:...` | the image name and digest |

These cannot be pinned, and `mcp-status` says why for each: a package with no version, a tag such as `latest` or a range; an image without its digest; a git reference or URL; a module name (`python -m`); a shell line (`bash -c`); a package script (`npm start`); a relative path in a home config; a command started through more than eight `env` or `cmd /c` commands, one inside the other; and a command with an option this version does not know. Such a server starts without a check of its program. To pin a package, write its exact version in the config and run `protect-mcp` again.

What a pin does not see:

- Files the program loads, such as its `node_modules`, and the dependencies of a pinned package. The content a registry serves for a pinned version is not hashed either.
- A runtime or runner found through `PATH`, such as `node`. A client can have another `PATH` than your shell. One the config names by its full path is hashed, so an update of it needs `mcp-pin`.
- A process that runs as your user, which can write the pins file as well as the program.
- A file replaced between the check and the start.

## Skills and instruction files

```bash
npx secretless-ai inventory          # list what assistants load here, with hashes
npx secretless-ai inventory --json   # the same as JSON
```

`inventory` lists the skills and instruction files that Claude Code, Cursor, VS Code (GitHub Copilot), Windsurf and Cline look for in the current project and in your home directory, each with its path, its SHA-256 and whether it changed since the last listing:

```
    = <HOME>/app/.claude/skills/deploy/SKILL.md: unchanged
        skill, Cursor, Claude Code, VS Code (GitHub Copilot), Cline
        sha256:c6f1676734b35a3c26274cdcdedc4a34ead3d0b815ab6d06afd4a58a55baf13c
    ! <HOME>/app/CLAUDE.md: changed
        instructions, Claude Code, VS Code (GitHub Copilot)
        sha256:5e0951b9c31b3594431defe32a4b6664b0d7f375ca06f2bdb2e579a11ffbb921
```

Each file is `new`, `changed`, `unchanged` or `removed`. Every file of a skill's directory is listed, since a skill can run the files beside its `SKILL.md`. The locations are one table, [`src/assistants.ts`](https://github.com/opena2a-org/secretless-ai/blob/main/src/assistants.ts), which also names the MCP configs `protect-mcp` reads.

The command reads files to hash them and writes the hashes to `~/.secretless-ai/instruction-files.json`, which the next listing is compared with. It sends no path, name or hash. Not listed: files another file imports, instruction files in the project's subdirectories, skills an installed plugin or an app's own settings add, and Aider's files, which its config names one by one.

## Exit codes of the MCP and inventory commands

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `mcp-status` | the status was printed, whatever it shows | the config names a backend this version does not support | |
| `mcp-status --history` | the record was printed, or there is none | a part of the record could not be read | |
| `mcp-pin` | every server named is pinned | no server has the name, one cannot be pinned, or a config or the pins file could not be read | no server was named |
| `inventory` | every file found was hashed and the listing recorded, whether or not one changed | a file or directory could not be read, or the last listing could not be read or replaced | an argument it does not take |
| `secretless-mcp` | the server's own exit code | the server was not started | its arguments name no server or command |

To gate on a changed instruction file, read `summary.changed` in `inventory --json`.

## Triage helpers

```bash
npx secretless-ai scan --min-confidence 0.85   # high-confidence findings only
npx secretless-ai scan --max-files 20000       # raise the per-walk file cap (default 5000)
npx secretless-ai ignore scripts/seed.js       # stop scan reading a path; it is reported as excluded (exit 1)
npx secretless-ai ignore --pattern 'seed/**/*.ts'
npx secretless-ai diff main                    # audit secretless-managed file changes vs a git ref
npx secretless-ai scan --json                  # machine-readable findings for CI
npx secretless-ai scan --format sarif > secretless.sarif   # the same findings as SARIF 2.1.0, for GitHub code scanning
npx secretless-ai scan --check-validity        # ask each credential's issuer whether it still accepts it (opt-in)
npx secretless-ai status --json                # protection state for CI (gate on summary.verdict)
```

`ignore` narrows what `scan` reads: it appends a gitignore-style line to `.secretlessignore` in the current directory, and `scan` stops reading the paths that line matches. It reports each one it would have read as excluded by `.secretlessignore` and exits 1, because an excluded path is not known to be clean; `npx secretless-ai scan --no-ignore` reads them. `ignore` says after writing a line whether `scan` will exit 1 for it: a line that matches only files `scan` does not open, such as `.txt` files, changes nothing in `scan`. A false positive is handled in the value, not with `ignore`: remove or rewrite it (the finding's own `Fix:`), use `--min-confidence` when its confidence is low, or give a sample value a placeholder word such as `example`, `placeholder` or `fake`, which `scan` hides (the full list is `PLACEHOLDER_INDICATORS` in [`src/patterns.ts`](https://github.com/opena2a-org/secretless-ai/blob/main/src/patterns.ts)); there is no allow-list for a single finding.

`scan` renders a `Confidence: high (0.92)` line under every finding. The score combines pattern specificity, value entropy, value length, and path tier. Findings in a file under a `test-fixtures` folder are tagged `(looks like a test fixture)`, and so are, with `--no-ignore`, findings whose path matches the default-ignore list, so they stay visible without being re-suppressed. In `--json` the tag is `looksLikeFixture: true`; it changes no count, severity or exit code.

`scan --check-validity` asks the provider that issued each found credential whether it still accepts it, and prints `Validity: live`, `rejected`, `unknown` or `not checked` under the finding (`validity` on each finding and `summary.validity` in `--json`). It is off by default, and without it no credential is sent anywhere. With it, the matched value goes over HTTPS to that provider's own API and to no other host: GitHub (app installation tokens included), GitLab, Anthropic, OpenAI, OpenRouter, Fireworks AI, Groq, Hugging Face, Replicate, Google OAuth access tokens, Slack (tokens and webhook URLs), Discord (bot tokens and webhook URLs), Telegram, SendGrid, npm, DigitalOcean, Heroku, Netlify, Stripe and Linear credentials are checked, and `scan --help` lists the endpoint for each. An AWS key is checked as a pair: the access key ID and the secret access key found with it in one file make one GetCallerIdentity request to sts.amazonaws.com signed with the secret (Signature Version 4), so the key ID and the signature are sent and the secret is not. A file is paired when its findings hold one of each, or several of each that, taken in line order two at a time, are each one key ID and one secret. A key ID and a secret found on one line, which the scan reports as two findings, both count, and are never split between two pairs. A key ID paired with different secrets, or a secret paired with different key IDs, in the scanned files is sent with none of them. A token from a self-managed GitHub or GitLab instance still goes to api.github.com or gitlab.com, which did not issue it, and a key from the AWS China or GovCloud partition still goes to sts.amazonaws.com, whose partition did not issue it. A webhook URL is itself the credential: its path goes to the host that serves it, and nothing else from it. A Discord webhook URL is fetched with GET, the webhook's read-only endpoint, at discord.com whether the URL named discord.com or discordapp.com; a Slack webhook URL is sent a POST whose body is `{}`, a message with no text, which Slack refuses before posting anything. Other types, such as connection strings, private keys and AWS STS temporary keys, read `not checked`, and nothing is sent for them. An OpenAI project key value is not sent either when it is shorter than 132 characters or the scan found a `-` or `_` right after it: the key can hold `-` or `_`, where the pattern stops, so such a value may be only the part before one, and the finding says so. `live` means the host answered 200 (or, for a Slack webhook, that hooks.slack.com refused the empty message with 400 `no_text` rather than refusing the URL), `rejected` that it answered 401 (Slack states a rejection in the body of a 200, Google's tokeninfo in the body of a 400, Discord's webhook endpoint as 404 Unknown Webhook, hooks.slack.com as 403 `invalid_token` or 404 `no_service` or `no_team`, and AWS STS as 403 `InvalidClientTokenId` or `SignatureDoesNotMatch`), and `unknown` any other answer or none, a `SignatureDoesNotMatch` that names the request time among them; the answer changes neither the severity nor the exit code.

### Exit codes and scan coverage

Exit codes: `0` clean, `1` credentials found (or an incomplete scan, or a `scan`, `status` or `verify` target that is missing or cannot be opened, or a `clean` that met a transcript file or directory it could not read or a symbolic link it does not follow, each of which it lists, or an `init` that left a tool not configured, or a `verify` that found no API key in the environment to check), `2` the command line was refused and nothing ran, such as an unknown command or subcommand, a command given none of the arguments it needs, an argument `clean`, `doctor` or `init` does not take, a backend type, `backend purge` prefix or cache duration it does not take, a `rules test` pattern it does not take, one backend given to `migrate` as both `--from` and `--to`, or a flag it could not bind. Gate CI on `2` separately: it means the tool did not answer the question, not that the answer was clean.

A scan that stops at the file cap, or cannot open a path, exits 1 and says `No credentials found in the files scanned` rather than `No hardcoded credentials found`; `summary.truncated` and `summary.unreadable` carry the same signal in `--json`. An unrecognised flag, or a flag without a value it can use, is refused with exit 2 before anything runs, rather than partly ignored; `feedback`, `diff` and `mcp-status` instead warn about an unrecognised flag and continue. [Scan coverage and exit codes](scanning.md) says what a directory scan opens, which gaps fail a build and which do not, and shows a sample `--json` summary.

## What a command started by `run --only` receives

```bash
npx secretless-ai run --only NAME -- cmd
```

`cmd` starts with a copy of the calling shell's environment, changed as follows:

- **The named secret** is set to its stored value. If the shell already exports a variable with that name, the stored value replaces it.
- **The other stored secrets** are not added. If the shell exports a variable with the name of one of them, `cmd` does not receive that variable, whatever its value, and one line on standard error names it.
- **Credential variables the shell exports that are not in the store** are passed on. `--only` compares names with the store and does not judge whether a variable looks like a credential, so an exported `OTHER_TOKEN` that was never stored reaches `cmd`, and no message says so. To keep it out, remove it for that one command: `env -u OTHER_TOKEN npx secretless-ai run --only NAME -- cmd`.

The calling shell keeps its own variables in every case. [The captured run](captures/run-only.txt) shows each case with three stored test secrets and one exported variable that is not stored; for the first point, the shell exports the named secret as an empty variable. The run prints whether each name is set, never a value.

## Using with opena2a-cli

[`opena2a-cli`](https://github.com/opena2a-org/opena2a) is the unified CLI for the OpenA2A security toolchain. `opena2a secrets` runs the secretless-ai release opena2a-cli depends on, which can be older than the one this page describes: opena2a-cli 0.10.13 depends on `secretless-ai@^0.14.1`, so `opena2a secrets` runs 0.14.x, which has no `secret push`, `secret sync`, `git-credential` or `telemetry` command. For those, run `npx secretless-ai` directly. `npm view opena2a-cli dependencies.secretless-ai` prints the range the latest opena2a-cli depends on.

```bash
npm install -g opena2a-cli
opena2a review          # full security dashboard
opena2a secrets init    # initialize secretless protection
```
