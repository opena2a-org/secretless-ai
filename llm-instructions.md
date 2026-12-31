# Working on this repository with a coding assistant

This page is for a coding assistant, or a person using one, that has opened a clone of this repository to change it. To use the installed tool in another project, read the [assistant guide](docs/llm-instructions.md) instead.

## What this repository is

Secretless stores API keys outside your project files and sets up Claude Code, Cursor, GitHub Copilot, Windsurf, Cline and Aider not to read credential files. In Claude Code a hook and deny rules enforce that. This repository holds the TypeScript source of the `secretless-ai` npm package, its tests and its documentation; the [README](README.md) says what the tool does for a user.

## Set up, build and test

Node.js 20.19.0 or later is required (`engines` in [package.json](package.json) says `>=20.19.0`). From the root of the clone:

```bash
npm ci           # install the versions package-lock.json pins
npm run build    # compile src with tsc
npm test         # build, check the Markdown, then run every test
```

To run one test file, build first, because many tests start the compiled CLI and `vitest` alone does not rebuild it:

```bash
npm run build
npx vitest run src/scan.test.ts
```

Two parts of the full run can be run alone:

- `npm run check:docs` runs [scripts/check-docs-prose.mjs](scripts/check-docs-prose.mjs), which refuses dashes used as punctuation in tracked Markdown files. `npm test` runs it before the tests.
- `npm run typecheck` checks the types of the source and the test files with [tsconfig.test.json](tsconfig.test.json). The build leaves test files out; [src/test-typecheck.test.ts](src/test-typecheck.test.ts) makes a type error in one fail `npm test`.

`SECRETLESS_OS_KEYCHAIN=off` keeps a run away from the OS keychain. With it set, the tool refuses to start the keychain programs (`/usr/bin/security` on macOS, `secret-tool` on Linux) so a read or write of the keychain fails with an error that names the variable, and the check for whether a keychain is available answers no. Only the exact value `off` counts. The switch is in [src/backends/bounded-child.ts](src/backends/bounded-child.ts).

[vitest.config.ts](vitest.config.ts) sets it for every test, with `OPENA2A_TELEMETRY=off` so that no usage event is sent. A test that gives a child process an environment of its own passes both itself, as [src/mcp-status-project-configs.test.ts](src/mcp-status-project-configs.test.ts) does. Set both yourself when you run the compiled CLI by hand to try a change.

## Where things are

Commands and entry points:

- [src/cli.ts](src/cli.ts): the entry point of `secretless-ai`; it dispatches each command.
- [src/commands](src/commands): the command implementations, such as [core.ts](src/commands/core.ts) (`init`, `scan`, `status`, `verify`, `doctor`), [secrets.ts](src/commands/secrets.ts) (`secret`) and [env-run.ts](src/commands/env-run.ts) (`run`, `env`, `import`).
- [src/argv.ts](src/argv.ts): the parsing of the command line, applied once at the entry point.
- [src/command-help.ts](src/command-help.ts): the help of each command; [src/commands/help.ts](src/commands/help.ts) holds the top-level help.
- [src/index.ts](src/index.ts): what the package exports as a library.

Storing and using secrets:

- [src/backends](src/backends): the storage backends (local encrypted file, macOS and Linux keychains, 1Password, HashiCorp Vault, GCP Secret Manager), with the interface in [types.ts](src/backends/types.ts) and the choice between them in [factory.ts](src/backends/factory.ts).
- [src/secret-store.ts](src/secret-store.ts): create, read, list and delete for the secrets a user stores.
- [src/run.ts](src/run.ts): runs a command with secrets in its environment.
- [src/broker](src/broker): the local daemon that mediates credential access, its policy engine and its audit log; [src/broker/cpi](src/broker/cpi) holds the credential provider interface and the token exchange.
- [src/mcp](src/mcp): finds MCP client configs, moves their plaintext secrets into a store and rewrites the config; [src/mcp-wrapper.ts](src/mcp-wrapper.ts) is the `secretless-mcp` program that then starts each server.

Scanning and patterns:

- [src/scan.ts](src/scan.ts): scans a project's files for hardcoded credentials.
- [src/scan-staged.ts](src/scan-staged.ts): scans staged files for the pre-commit hook that [src/git-hook.ts](src/git-hook.ts) installs.
- [src/history.ts](src/history.ts) and [src/transcript.ts](src/transcript.ts): scan and redact shell history and saved transcripts.
- [src/patterns.ts](src/patterns.ts): the credential patterns, more specific prefixes first. They are read from the installed `@opena2a/credential-patterns` package when the tool starts ([src/shared-catalog.ts](src/shared-catalog.ts)); the file writes out only the patterns that package does not hold, each with the reason. [src/no-duplicate-patterns.test.ts](src/no-duplicate-patterns.test.ts) fails when one of those repeats a pattern of the package.
- [src/secretlessignore.ts](src/secretlessignore.ts): the paths a scan skips.

Init and the guard hook:

- [src/init.ts](src/init.ts): detects the AI tools in a project and writes their protections. The text of the guard hook is generated here, by `generateClaudeHookScript`.
- [src/custom-rules.ts](src/custom-rules.ts): turns a project's `.secretless-rules.yaml` into deny rules and hook patterns.
- [src/prompt-check.ts](src/prompt-check.ts): refuses a prompt that carries a credential or a stored secret's value.
- [src/fixtures](src/fixtures): the recorded guard hook, the commands it is tried on and its verdict for each.

Scripts and documentation:

- [scripts](scripts): the Markdown check, the review of the packed package that a release runs, [release-artifact-review.mjs](scripts/release-artifact-review.mjs), the generator of the dependency list, [generate-sbom.mjs](scripts/generate-sbom.mjs), and the drawing of the picture under Quick start in the README, [draw-first-run.mjs](scripts/draw-first-run.mjs).
- [docs](docs): the user documentation; [docs/README.md](docs/README.md) says what question each page answers.
- [docs/captures](docs/captures) and [docs/vhs](docs/vhs): recorded output and the recorded walkthrough that the pages show.

### Tests

A test sits beside its source: `name.test.ts` beside `name.ts`. A test of behaviour that crosses files is named after the behaviour. Helpers that tests share end in `.test-support.ts`.

These tests hold the README and the docs to what the tool does, so a change to a command, its output or a page can fail them:

- [src/docs-commands.test.ts](src/docs-commands.test.ts): the commands the README and docs name are ones the CLI accepts.
- [src/docs-sample-output.test.ts](src/docs-sample-output.test.ts): sample output in the README and guides is compared with what the command prints.
- [src/docs-install-commands.test.ts](src/docs-install-commands.test.ts): each command of [Install](docs/install.md) that starts the tool is run in a fresh project, and a non-zero exit is one the page states.
- [src/first-run-checklist.test.ts](src/first-run-checklist.test.ts): each check of the [first-run checklist](docs/first-run-checklist.md) is run after `init` and prints the lines the page shows.
- [src/readme-budget.test.ts](src/readme-budget.test.ts): the README stays within its length, and relative links and anchors in it and the docs resolve.
- [src/readme-scan-claims.test.ts](src/readme-scan-claims.test.ts), [src/readme-tier-claims.test.ts](src/readme-tier-claims.test.ts) and [src/readme-value-claims.test.ts](src/readme-value-claims.test.ts): what the pages say about scan coverage, `vault exec` and the handling of values.
- [src/docs-shared-backends.test.ts](src/docs-shared-backends.test.ts) and [src/docs-mcp-exposure.test.ts](src/docs-mcp-exposure.test.ts): what the guides say about shared backends and MCP configs.
- [src/package-description.test.ts](src/package-description.test.ts): the description in [package.json](package.json) is the README's opening paragraph.
- [src/recording-sidecar.test.ts](src/recording-sidecar.test.ts) and [src/tape-commands.test.ts](src/tape-commands.test.ts): the recorded walkthrough shows a build no older than the last release and types commands the CLI runs.

## Rules a change keeps

- A test value that looks like a credential (a key, a token, a password, a connection string) is made at run time, for example by joining fragments, and never written as a literal. [src/source-literal-guard.test.ts](src/source-literal-guard.test.ts) checks this for the pattern tests.
- A real credential of the machine is never printed, logged, committed or read to make a test pass.
- A change to the guard hook records the hook's new bytes and updates the snapshot of its verdicts, with the two commands [CONTRIBUTING.md](CONTRIBUTING.md) gives. Read the diff of the four recorded files: it shows the change to the hook and every command it now refuses or allows. A change that only moves code leaves all four as they are.
- A change to the version or to [package-lock.json](package-lock.json) is followed by `node scripts/generate-sbom.mjs`, which writes [src/sbom.cdx.json](src/sbom.cdx.json) again: the list of dependencies the archive ships as `dist/sbom.cdx.json`. [src/sbom-listed.test.ts](src/sbom-listed.test.ts) fails until it is.
- Every commit of a contribution carries a `Signed-off-by` line, which `git commit -s` adds. It certifies the [Developer Certificate of Origin](CONTRIBUTING.md#sign-your-work), so the person contributing decides to sign, not the assistant.
- Contributions are accepted under the Apache License 2.0, the repository's [LICENSE](LICENSE).
- A security issue is reported privately, never in a public issue.

## Running secretless-ai for a user

An assistant asked to set up or use Secretless for someone runs these commands. The [assistant guide](docs/llm-instructions.md) gives the exit codes of each and the rest of what the tool does.

```bash
npx secretless-ai init          # set up the protections for the AI tools of a project
npx secretless-ai verify        # check that keys are usable and hidden from AI context; exits 1 when no API key is set in the environment
npx secretless-ai status        # show the protection status of the project
npx secretless-ai scan          # look for hardcoded credentials in the project's files
npx secretless-ai secret set NAME                    # store a secret: on a terminal the prompt hides the input; exits 1 when there is no terminal and no value is piped in
npx secretless-ai secret set NAME --from-clipboard   # store a key copied from a web page, then clear the clipboard
npx secretless-ai import .env   # store the lines of an existing .env as secrets; exits 1 when the project has no .env
npx secretless-ai secret list   # list the names of the stored secrets
npx secretless-ai run --only NAME -- <command>       # run one command with the named secret in its environment; exits 1 when NAME is not stored
```

With `--json` a command prints one JSON document in place of the terminal layout, which an assistant reads more reliably: `npx secretless-ai scan --json`, `npx secretless-ai status --json`, `npx secretless-ai secret list --json`, `npx secretless-ai secret show NAME --json`, which exits 1 when NAME is not stored and never prints the value, and `npx secretless-ai inventory --json`, which holds paths and hashes and nothing of a file's content. [JSON output](docs/json-output.md) names the fields of each. No other command takes the flag.

In a project where nothing is stored yet, a command whose comment states an exit 1 ends that way. The tool is not broken, and running the same command again gives the same exit. Do this instead:

- `verify`: read its output. `AI context: clean` with `WARN No API keys found in env vars.` means that no credential was found there and only a key variable is missing. Carry on: `run --only` gives a stored secret to a command without the variable being set. When the output says `FAIL Credentials found in AI context or transcripts`, tell the person which files it names.
- `secret set NAME`: ask the person to run it in their own terminal, where it prompts for the value. Nothing was stored.
- `import .env`: nothing was imported. Ask the person where their keys are: they import a file of another name by its path, or store each key with `secret set NAME`.
- `run --only NAME -- <command>`: the command was not started. Look for the name in the output of `secret list`, and ask the person to store it when it is not there. Once the secret is stored, `run` exits with the exit code of the command it started.

The README states each of these rules, and an assistant keeps them:

- A secret is referred to by its name, such as `STRIPE_SECRET_KEY`. Commands and AI tools see the name, and the value goes to the process that uses it.
- The person is never asked to paste a value into the chat. They run `secret set NAME` in their own terminal and type or paste the value at the hidden prompt, or copy the key and add `--from-clipboard`.
- `secret set NAME=VALUE` is never written, because the value lands in shell history. The tool stores such a value all the same, after a line that says shell history keeps it.
- `secret list` prints names only. Values are never printed.

### Every other command

Each line says what the command does and whether an assistant may run it on its own. "Leave it to the user" means that the assistant names the command and the person decides and runs it in their own terminal. `npx secretless-ai <command> --help` prints the flags of each.

An assistant may run these as written. The forms a line leaves to the user are not covered by that:

- `npx secretless-ai doctor`: diagnoses shell profile issues and plaintext git credential files; names and line numbers are printed, never values. An assistant may run it. It exits 1 when a key in a shell profile does not reach subprocesses or a profile holds a secret in plain text. Leave `doctor --fix` to the user, because it changes a shell profile.
- `npx secretless-ai clean --dry-run`: scans AI transcripts for credentials and reports them without redacting. An assistant may run it; when it finds one it reads the stored values to compare, so a keychain can ask the person to unlock it. It exits 1 when a transcript could not be read. Leave `clean` without `--dry-run` to the user, because it rewrites the transcripts.
- `npx secretless-ai watch status`: says whether the watcher that monitors transcripts in real time is running, and which directories it covers. An assistant may run it. Leave `watch start`, `stop`, `install` and `uninstall` to the user: `install` starts a background process, on macOS also at each login.
- `npx secretless-ai setup --check`: checks for missing required secrets of the project's manifest without prompting. An assistant may run it. It exits 1 when a required secret is missing or the project has no manifest. Leave `setup` without `--check` to the user, because it prompts for each value.
- `npx secretless-ai rules`: lists the custom deny rules of the project. An assistant may run it, and `rules test` with a pattern. Leave `rules init` to the user, because it creates the rules file.
- `npx secretless-ai hook status`: says whether the pre-commit secret scanner is installed. An assistant may run it. Leave `hook install` and `hook uninstall` to the user, because they change what each commit runs.
- `npx secretless-ai scan-staged`: scans the files staged for commit, as the pre-commit hook does. An assistant may run it. It exits 2 when it is run outside a git repository, and exits 1 when it finds a credential or staged content was not scanned.
- `npx secretless-ai scan-history`: scans shell history for credentials and masks what it prints of them. An assistant may run it. It exits 1 when it finds one.
- `npx secretless-ai clean-history --dry-run`: counts the shell history files and lines that redacting credentials would change, and writes nothing. An assistant may run it. Leave `clean-history` without `--dry-run` to the user, because it rewrites shell history.
- `npx secretless-ai mcp-status`: shows the MCP protection status. An assistant may run it.
- `npx secretless-ai inventory`: lists the skills and instruction files assistants load here, with their hashes, and says which are new or changed since the last listing. An assistant may run it. The files are read and hashed, and nothing of them is sent. It exits 1 when a file could not be hashed and compared.
- `npx secretless-ai backend`: shows the secret storage backend in use. An assistant may run it. Leave `backend set` and `backend purge` to the user: they change where secrets are stored, and delete them.
- `npx secretless-ai cache`: shows the status of the secret cache, which reduces OS auth prompts for the keychain and 1Password. An assistant may run it. Leave `cache ttl` and `cache clear` to the user, because they change how often those prompts appear.
- `npx secretless-ai scope list`: lists the stored baselines of the permissions an agent uses. An assistant may run it. Leave `scope discover` and `scope check` to the user, because they use a stored credential to ask its provider, and `scope reset`, because it clears a baseline.
- `npx secretless-ai broker status`: shows whether the credential broker daemon is running. An assistant may run it. Leave every other `broker` command to the user, `start`, `stop` and `connect` among them, because they decide what agents can reach.
- `npx secretless-ai install status`: says whether the broker is installed as a login daemon (macOS). An assistant may run it. Leave `install` and `install uninstall` to the user, because they change what starts at login.
- `npx secretless-ai vault list`: lists the credentials of the identity vault, metadata only. An assistant may run it. It exits 1 when the vault is not initialized. Leave the commands that change the vault to the user, such as `vault init`, `register`, `rotate` and `revoke`: `register` and `rotate` prompt for a value.
- `npx secretless-ai telemetry status`: shows the usage telemetry setting and the one action that would change it. An assistant may run it. Leave `telemetry on` and `telemetry off` to the user, because the choice is theirs.
- `npx secretless-ai diff`: shows how the files Secretless manages have changed against a git ref (default HEAD). An assistant may run it. It exits 2 when there is nothing to compare with: outside a git repository, or in one with no commits.
- `npx secretless-ai feedback`: prints the links to star the project, file an issue or join the discussion. An assistant may run it.

Leave these to the user:

- `npx secretless-ai env`: outputs an export statement with the value of each stored secret, for a shell profile to read. An assistant never runs it; it uses `run --only NAME` instead. It exits 1 when an AI agent runtime is detected.
- `npx secretless-ai export --out keys.secretless-bundle`: writes secrets to an encrypted bundle, to move them to another machine. Leave it to the user, because it asks twice for a passphrase at a prompt. It exits 1 when there is no terminal to ask on and no passphrase is set in the environment.
- `npx secretless-ai migrate --from local --to vault`: migrates secrets between backends. Leave it to the user, because it copies every stored secret and changes the configured backend. It exits 1 when a backend cannot be reached, as with `vault` while `VAULT_ADDR` and `VAULT_TOKEN` are not set.
- `npx secretless-ai git-credential install --host HOST --name NAME`: serves a stored token to git over HTTPS, instead of a plaintext credential file. Leave it to the user, because it changes the global git config. It exits 1 when git is not on the PATH.
- `npx secretless-ai protect-mcp`: encrypts the secrets of MCP servers. Leave it to the user, because it moves the secrets to the configured backend and rewrites the MCP configs, those in the home directory included.
- `npx secretless-ai mcp-unprotect`: restores the original MCP configs. Leave it to the user, because it puts the plaintext secrets back in them.
- `npx secretless-ai mcp-pin --all`: pins each protected MCP server to its program as it is now. Leave it to the user, because it accepts a program that changed, and the user has to look at the change first. It exits 1 when no protected server was found or one cannot be pinned.
- `npx secretless-ai ignore --pattern '*.golden.txt'`: appends a path or glob to the ignore file of the project, so the scanner skips what it matches and reports it as excluded. Leave it to the user, because a skipped file is not known to be clean.
- `npx secretless-ai trust`: trusts the repository's own Secretless file, so the profile it names is followed. Leave it to the user, because it decides which store commands use. It exits 1 when the repository has no such file.
- `npx secretless-ai warm --no-broker`: warms the biometric session (Touch ID on macOS). Leave it to the user, because it can ask for their fingerprint. Without `--no-broker` it also starts the broker daemon. Its `Cache:` line says how the preload of the stored secrets went: a count, `nothing stored`, or `NOT preloaded:` with the store's reason, and it exits 1 for the last. Run again on a warm session it prints `Session is already warm.` and the `Cache:` line again, so it is the command to run after the store was unlocked. Run it without `--ttl` then: a run that authenticates nothing opens the store only while the session's own TTL lasts, and says `not preloaded: the session's own TTL has ended, so no store was opened` otherwise.

[src/llm-instructions-commands.test.ts](src/llm-instructions-commands.test.ts) fails when a `secretless-ai` command or flag written on this page is one the built CLI does not have. [src/llm-instructions-walk.test.ts](src/llm-instructions-walk.test.ts) runs the commands in a fresh project and fails when one exits non-zero and the comment beside it does not state that exit and when it happens. [src/llm-instructions-coverage.test.ts](src/llm-instructions-coverage.test.ts) fails when the built CLI has a command this page does not name. [src/llm-instructions-json.test.ts](src/llm-instructions-json.test.ts) fails when a command whose `--help` lists `--json` is not shown with it here.

## Read next

- [CONTRIBUTING.md](CONTRIBUTING.md): how to contribute, with the full text of the sign-off.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.
- [Instructions for coding assistants](docs/llm-instructions.md): how an assistant uses the installed tool and handles secrets.
