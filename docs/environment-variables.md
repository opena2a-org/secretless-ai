# Environment variables

Which environment variables does Secretless read, and what does each one change? This page lists every one the shipped code reads: the code under `src`, the hook scripts `init` writes into a project, and the npm packages the commands load.

How to read it:

- **Credential** marks a variable whose value is a secret. The page names the command that reads it and gives no example value.
- **Source:** marks a line taken from the code, with the file named, because no local run shown here proves it. Every output was printed by the CLI built from this repository, version 0.23.1, in a temporary home folder with a `local` store unless the text says otherwise. `/Users/you` stands for that folder. The runs used `node dist/cli.js`; the page writes `npx secretless-ai`.
- Where a cell says "empty is unset", `NAME=` behaves as if the variable were not there. Where it does not, the cell says what an empty value does.
- For a variable that is a switch, [A value this page does not list](#a-value-this-page-does-not-list) says what a value outside its listed ones does.

To set a variable for one command, put it in front: `SECRETLESS_PROFILE=team npx secretless-ai secret list`. No variable names a backend: `backend set` stores it, as [Storage backends](use-cases/storage-backends.md) shows, and `SECRETLESS_PROFILE` picks a profile, which names one.

## Storage backend and keychain

| Variable | What it changes | Values | Unset |
| --- | --- | --- | --- |
| `SECRETLESS_OS_KEYCHAIN` | Whether Secretless may start the macOS Keychain and Linux Secret Service programs (`security`, `secret-tool`) | Only `off`, in lower case, refuses them. Any other value, an empty one included, changes nothing. Source: `src/backends/bounded-child.ts` | They are started when a command needs them |
| `SECRETLESS_PROFILE` | The [named profile](use-cases/named-profiles.md) whose store a command reads and writes. `run`, `env` and `secret` follow it, and there `--profile` wins over it. So do the commands listed under the profile sample below, which take no `--profile` | A profile defined in `~/.secretless-ai/config.json`; any other name is an error. Empty is unset | A trusted `profile:` line, then `defaultProfile`, then the configured backend |
| `SECRETLESS_OP_TIMEOUT_MS` | How long one call to the 1Password CLI (`op`) may take | Milliseconds, a number above 0. Anything else, an empty value included, is ignored | 30000. Source: `src/backends/onepassword.ts` |
| `OP_SERVICE_ACCOUNT_TOKEN` | **Credential.** `status` and `verify` report the 1Password identity as a service account. With the `1password` backend, commands that use secrets keep cached values apart by a SHA-256 of the token. `op` is started with the same environment | Empty is unset | `OP_ACCOUNT` is looked at next |
| `OP_ACCOUNT` | The 1Password account `status` and `verify` name, and the one cached values are kept apart by. `op` is started with the same environment | An account name. Empty is unset | `status` says `the account the op CLI is signed in to` (source: `src/resolved-settings.ts`) |
| `SECRETLESS_EXPORT_PASSPHRASE` | **Credential.** The passphrase of a bundle, read by `export`, and by `import` when the file is a bundle | Empty is unset | Asked for in a terminal; without one the command exits 1 |
| `SSH_CONNECTION`, `SSH_TTY`, `SSH_CLIENT` | When macOS refuses the login keychain, the message says you are signed in over SSH and names the unlock command. On macOS, `doctor` and `verify` also ask the keychain whether it answers | Any one that is not empty counts. Source: `src/backends/keychain-refusal.ts`, `src/doctor.ts` | The message says the keychain is locked or its dialog was dismissed |

See the keychain switch, with no backend configured on macOS: `SECRETLESS_OS_KEYCHAIN=off npx secretless-ai secret set DEMO_WORD`, with a value piped in, exited 1.

```
  Error: /usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.

  Nothing was read from or written to any store.

  Verify:  printenv SECRETLESS_OS_KEYCHAIN
  Fix:     unset SECRETLESS_OS_KEYCHAIN
```

See the profile: `SECRETLESS_PROFILE=team npx secretless-ai secret list`, with no profile defined, exited 1.

```
  Error: Profile "team", named by SECRETLESS_PROFILE, is not defined in /Users/you/.secretless-ai/config.json. No profile is defined. Nothing was read or written.
```

The variable reaches more commands than the `--profile` flag, which only `run`, `env` and `secret` take. Each of these opens the store of the profile the variable names. With the same undefined `team`, each exited 1 and printed the sentence above:

- `export`, and `import` of a bundle or of a `.env` file.
- `setup`, unless `--backend` names a store for the run. With `--backend local`, `setup --check` did not print the sentence.
- `git-credential get`, which first printed `could not read DEMO_NAME for example.com, so git was given no credential.`
- `vault migrate`, unless `--env-file` names a file to read in place of the store.
- `broker start`, when a policy file turns `POST /resolve` on, as `--policy-file` does. The broker opens the store once, when it starts, and its resolver looks for credentials there. With the undefined `team` it was not started.

`doctor` opens that store too, to count what it holds when it finds no API key. With the undefined `team` it exited 0 and said `The secret store could not be read, so what it holds was not checked.` A program that uses the library gets the same store from `resolveRef` for a `secret://local/NAME` reference (source: `src/phantom/resolver.ts`).

See the 1Password limit: `SECRETLESS_OP_TIMEOUT_MS=1000 npx secretless-ai secret list`, with the `1password` backend and a stand-in `op` that never answers in time, exited 1.

```
  Error: 1Password did not respond within 1s (op vault list).
  This usually means an approval prompt is waiting, or the desktop app is not running.
  Verify: op account get
  Fix:    open the 1Password app, unlock it, and retry
  Adjust: SECRETLESS_OP_TIMEOUT_MS=60000
```

See the 1Password account: `OP_ACCOUNT=team-demo npx secretless-ai status`, with the `1password` backend, printed this among its `Resolved` rows.

```
  Identity  1Password account team-demo (env: OP_ACCOUNT)
```

See the passphrase rule: `npx secretless-ai export --out team.secretless-bundle`, with no terminal and the variable unset, exited 1.

```
  No passphrase. Run this in a terminal to be prompted, or set SECRETLESS_EXPORT_PASSPHRASE.
  A passphrase is never accepted as an argument.
  Nothing was exported.
```

## Telemetry

[Run with telemetry off](use-cases/telemetry-off.md) walks through the first two with their output, and the README's [Telemetry](../README.md#telemetry) section lists what an event holds. The last three are read by the `@opena2a/telemetry` package, in `dist/config.js`.

| Variable | What it changes | Values | Unset |
| --- | --- | --- | --- |
| `OPENA2A_TELEMETRY` | Turns telemetry off for the run | `off`, `0`, `false` or `no`, in any letter case. Any other value, an empty one or one with spaces around it included, does not turn it off, and no value turns it on | The stored setting (`telemetry on` or `telemetry off`) decides; with none stored it is on |
| `DO_NOT_TRACK` | Turns telemetry off for the run | Anything except an empty value, `0` and `false`, in any letter case, spaces ignored | As above |
| `XDG_CONFIG_HOME` | The folder of the setting file, `$XDG_CONFIG_HOME/opena2a/telemetry.json`. `status` and `doctor` also look for a plaintext git credential file in its `git` folder (source: `src/git-credential-files.ts`) | A folder. Empty is unset | `~/.config` |
| `OPENA2A_TELEMETRY_DEBUG` | Prints each usage event to stderr as JSON. The event is still sent, and nothing is printed while telemetry is off | `print`, in any letter case. Any other value does nothing | Nothing is printed |
| `OPENA2A_TELEMETRY_URL` | The address events are sent to | A URL, used as given. Source: an empty value is used too, and no event is then delivered | The OpenA2A Registry address in the package |
| `npm_config_cache` | The npm cache folder whose path and age go into the hash that makes a new `install_id`. `npx` and `npm` set it themselves | A folder. Source: a folder that does not exist, or an empty value, gives a random id | `~/.npm` |

`npx secretless-ai telemetry status` shows the state and why. `OPENA2A_TELEMETRY=off XDG_CONFIG_HOME=/tmp/xdg-demo npx secretless-ai telemetry status` printed:

```
secretless-ai telemetry
  state:       off
  install_id:  none (one is created on the first run with telemetry on)
  config:      /tmp/xdg-demo/opena2a/telemetry.json
  policy:      https://opena2a.org/telemetry

  toggle: unset OPENA2A_TELEMETRY

  Off for this run: OPENA2A_TELEMETRY is set to turn it off. Unset OPENA2A_TELEMETRY to turn it on.
```

With telemetry on, `OPENA2A_TELEMETRY_DEBUG=print npx secretless-ai backend` ended with this line on stderr. For this run `OPENA2A_TELEMETRY_URL` named a closed port on this machine, so the event went nowhere. The id is replaced with a placeholder.

```
[opena2a:telemetry] {"tool":"secretless-ai","version":"0.23.1","install_id":"<install_id>","event":"command","platform":"darwin","node_major":26,"name":"backend","success":true,"duration_ms":3}
```

## CI and test-runner detection

While any of these is set, no usage event is sent, whatever the telemetry setting is. An empty value, `false` and `0` count as unset, in any letter case, spaces ignored. The list is `AUTOMATED_RUN_VARIABLES` in [src/telemetry-gate.ts](../src/telemetry-gate.ts).

- **CI services:** `CI`, `CONTINUOUS_INTEGRATION`, `GITHUB_ACTIONS`, `GITLAB_CI`, `CIRCLECI`, `TRAVIS`, `BUILDKITE`, `BITBUCKET_BUILD_NUMBER`, `DRONE`, `APPVEYOR`, `JENKINS_URL`, `TEAMCITY_VERSION`, `TF_BUILD`, `CODEBUILD_BUILD_ID`.
- **Test runners:** `VITEST`, `VITEST_WORKER_ID`, `JEST_WORKER_ID`, `NODE_TEST_CONTEXT`.

`CI=true npx secretless-ai telemetry status` ended with:

```
  Off for this run: CI is set, and no usage event is sent from CI or a test runner.
```

These change telemetry, and some also change colour (see [Output](#output)). They do not change what a command checks or its exit code. For a job that gets its secrets as environment variables, see `setup --check` under [Names you choose](#names-you-choose).

## The command prefix in printed commands

`SECRETLESS_CLI_PREFIX` is for a program that runs Secretless under a command of its own. It replaces `npx secretless-ai`, or `secretless-ai`, in the usage, `Fix:` and next-step lines built from the prefix. It also drops the `Secretless v<version>` line at the top of `init` and of the help (source: `src/commands/core.ts`, `src/commands/help.ts`, `src/command-help.ts`).

- **Values:** any text, used as given. An empty value is not treated as unset: it leaves the lines with no command name.
- **Unset:** the lines name `npx secretless-ai` or `secretless-ai`.

`SECRETLESS_CLI_PREFIX="opena2a secrets" npx secretless-ai secret push NOPE --to vault`, for a name that is not stored, ended with:

```
  Verify:  opena2a secrets secret list
  Fix:     opena2a secrets secret set NOPE
```

Without the variable, the same two lines named `npx secretless-ai`.

Not every line uses the prefix. With the same value set, the rows of `status`, the `Create one:` line of `rules` and the `Fix:` line of `run --only` for a name that is not stored still named `secretless-ai`.

## Broker

`broker start` reads these when it starts, so a change takes effect at the next start.

| Variable | What it changes | Values | Unset |
| --- | --- | --- | --- |
| `SECRETLESS_AIM_TOKEN` | **Credential.** The bearer token `broker start` sends to the AIM server that `--aim-url` names. Without `--aim-url` it is not used. Source: `src/broker/daemon.ts`, `src/broker/server.ts` | A token | No token is sent |
| `SECRETLESS_BROKER_DECISION_EVENTS` | The file `broker start` appends its [decision events](use-cases/broker-decision-events.md) to | A file path. Empty is unset. A file that cannot be opened stops the start | No events are written |
| `AIM_API_KEY` | **Credential.** No command reads it. A program that builds the exported `CredentialEventEmitter` with an AIM audit URL sends it there as a bearer token. Source: `src/broker/events.ts` | A key. Empty is unset | The events are sent without it |

The `--aim-token` flag wins over `SECRETLESS_AIM_TOKEN`. Prefer the variable: a flag value shows in `ps` and in shell history.

`SECRETLESS_BROKER_DECISION_EVENTS=/tmp npx secretless-ai broker start`, where `/tmp` is a folder and not a file, exited 1:

```
  Error: Decision events file /tmp cannot be opened for writing (EISDIR). The broker was not started: a file that was named and cannot be written is not the same as none.
  Fix:    name a file in a directory you can write to, or unset the setting to write no decision events
```

The broker's `POST /resolve` can also fall back to a variable named after the credential: see [Names you choose](#names-you-choose).

## Cloud secret stores

### HashiCorp Vault

| Variable | What it changes | Values | Unset |
| --- | --- | --- | --- |
| `VAULT_ADDR` | The server the `vault` backend, `secret push --to vault`, and `scope discover` and `scope check` of a Vault token talk to | A URL. Empty is unset | The command is refused |
| `VAULT_TOKEN` | **Credential.** Read by every command that uses the `vault` backend, by `backend set vault`, by `migrate` to or from `vault` and by `secret push --to vault`. `scope discover` and `scope check` use the stored token they are asked about instead | Empty is unset | The command is refused |
| `VAULT_NAMESPACE` | Only which cached values belong together. Secretless does not send it to Vault. Source: `src/backends/vault.ts` | A namespace name | Counts as an empty name |

`npx secretless-ai backend set vault`, with neither variable set, exited 1:

```
  Cannot use Vault backend: VAULT_ADDR and VAULT_TOKEN must be set.
```

With both set, `npx secretless-ai backend` shows the address and not the token:

```
  Vault:        configured (https://vault.example.com)
```

### Google Cloud

`GOOGLE_APPLICATION_CREDENTIALS` is the path of a service account key file. The path is not a secret; the file is a **credential**. It is read by every command that uses the `gcp-sm` backend, by `secret push --to gcp-sm`, and by `backend`, `status` and `verify`, which report on it.

- **Values:** a file path. An empty value, or a path with no file, is passed over.
- **Unset:** the gcloud file `~/.config/gcloud/application_default_credentials.json` is used if it exists.
- The file's `project_id` is the project when neither `.secretless` nor `~/.secretless-ai/config.json` names one (source: `src/backends/gcp-project.ts`).

`npx secretless-ai backend` printed the first line with the variable naming a file, and the second with it naming none:

```
  GCP SM:       available (Service account key found)
  GCP SM:       unavailable (Run `gcloud auth application-default login` or set GOOGLE_APPLICATION_CREDENTIALS)
```

### AWS

`scope discover` and `scope check` read these for a stored AWS access key ID, and so does the broker for a rule with `scopeCheck`. AWS is not a storage backend. Source for this table: `src/scope/index.ts` and `src/scope/aws.ts`; a run needs an AWS account.

| Variable | What it changes | Values | Unset |
| --- | --- | --- | --- |
| `AWS_ACCESS_KEY_ID` | A check only. The stored key ID signs the requests, and a different one here is refused before any request | A key ID. Empty is unset | No check is made |
| `AWS_SECRET_ACCESS_KEY` | **Credential.** Signs the requests | Empty is unset | The command is refused |
| `AWS_SESSION_TOKEN` | **Credential.** Sent with the requests, for temporary keys | Empty is unset | Not sent |

### Azure Key Vault

Only `secret push --to azure-kv` reads these. It tries the variables of a service principal or workload identity first, then a managed identity, then the signed-in Azure CLI. Source for this table: `src/backends/azure-kv.ts`; a run needs an Azure account.

| Variable | What it changes | Values | Unset |
| --- | --- | --- | --- |
| `AZURE_TENANT_ID` | The tenant asked for a token | A tenant ID. Empty is unset | The managed identity is tried |
| `AZURE_CLIENT_ID` | The application that signs in, and the managed identity to use when there is more than one | A client ID. Empty is unset | The managed identity is tried, without naming one |
| `AZURE_CLIENT_SECRET` | **Credential.** Signs the service principal in. Wins over the token file | Empty is unset | The token file is used |
| `AZURE_FEDERATED_TOKEN_FILE` | The path of a workload identity token. The file is a **credential** | A file path. Empty is unset | With no client secret either, the managed identity is tried |
| `AZURE_AUTHORITY_HOST` | The sign-in host | An `https` host. Any other value is refused, an empty one included | `https://login.microsoftonline.com` |
| `IDENTITY_ENDPOINT` | The local address that gives out managed identity tokens. App Service, Functions and Container Apps set it | An `http` or `https` URL. Used only with `IDENTITY_HEADER`. Empty is unset | The metadata service of a virtual machine is tried |
| `IDENTITY_HEADER` | **Credential.** The header value that endpoint asks for | Empty is unset | As above |

## AI agent detection

`env`, `export` and `secret get --force` print or write secret values, so they refuse to run inside an AI coding agent. They look for `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CURSOR_TRACE_ID` and `AIDER_MODEL`, which the agents set. Any value counts, `0` and `false` included. Empty is unset. With none set, the commands follow their other rules.

`CLAUDECODE=1 npx secretless-ai env` exited 1:

```
  Refused: 'secretless-ai env' exports every stored secret as plaintext.
  An AI agent runtime is set (CLAUDECODE), so this output would enter the agent's context.
```

`CLAUDE_CONFIG_DIR` is the folder Claude Code keeps its files in. `clean`, `status`, `verify` and the transcript watcher read transcripts from its `projects` folder. Empty is unset, and unset means `~/.claude`. It moves the transcripts only: `verify` still reads `~/.claude/settings.json` (source: `src/verify.ts`). With it naming a folder that holds one transcript, `npx secretless-ai clean --dry-run` printed:

```
  Scanned: 1 files in 0.0s
  No credentials found. Transcripts are clean.
```

`CLAUDE_PROJECT_DIR` is in the hook commands `init` writes to `.claude/settings.json`: `"$CLAUDE_PROJECT_DIR"/.claude/hooks/secretless-guard.sh` and the same for `secretless-output-check.cjs`. The shell that runs the hook fills it in, and Claude Code sets it. The two scripts read no variable of yours. The guard script finds the programs it runs on `PATH`.

## Home folder, user and shell

Your system sets these. They matter in a container or a wrapper script, where one may be missing or different.

| Variable | What it changes | Values | Unset |
| --- | --- | --- | --- |
| `HOME` | Where `~/.secretless-ai`, `~/.claude`, `~/.aim`, `~/.opena2a` and the other files under `~` are. It is also part of the key that encrypts the `local` store | A folder. An empty value is used as given: `HOME= npx secretless-ai backend set local` wrote `.secretless-ai` into the current folder | `USERPROFILE`, then `/tmp`, for the store and its config; Node's answer for the rest. Source: `src/backends/local.ts` |
| `USERPROFILE` | The home folder on Windows, and wherever `HOME` is unset | A folder | As above |
| `USER` | Part of the key that encrypts the `local` store, the value cache and the MCP backups | A user name. An empty value is used as given | The word `default` (source: `src/backends/local.ts`, `src/backends/cache.ts`, `src/mcp/rewrite.ts`) |
| `SHELL` | Which shell profiles `doctor` and `init` check. Off macOS, also the file `secret set` offers its hook in. On macOS that file is `~/.zshenv` whatever the value is | A path that ends in `zsh` or `bash`. For any other value, an empty one included, `doctor` and `init` check zsh files on macOS and bash files elsewhere. For the hook off macOS: `~/.zshenv` when the value ends in `/zsh`, `~/.bashrc` for any other (source: `src/env.ts`) | The same as any other value |
| `PATH` | Where `op`, `git`, `node`, `az`, `secret-tool` and the clipboard programs are found. The command of a protected MCP server is looked for there too when its program is pinned and compared, and under `Path`, the name Windows gives the variable. Source: `src/env.ts`, `src/backends/factory.ts`, `src/clipboard.ts`, `src/mcp/program.ts` | A list of folders | They are not found |
| `PATHEXT` | On Windows, the file endings tried when looking for `op`. Source: `src/backends/factory.ts` | A list such as `.EXE;.CMD`. Empty is unset | `.EXE` |
| `TMPDIR`, `TMP`, `TEMP` | The folder for temporary files, as Node chooses it: `broker try` works there, and a write to 1Password passes through a file there (source: `src/broker/try.ts`, `src/backends/onepassword.ts`) | A folder that exists | `/tmp` on macOS and Linux |
| `WAYLAND_DISPLAY` | On Linux, `secret set --from-clipboard` tries `wl-paste` before `xclip` and `xsel`. Source: `src/clipboard.ts` | Any value. Empty is unset | `xclip` and `xsel` are tried first |

A `local` store opens only with the `HOME` and `USER` it was written with. `USER=other npx secretless-ai secret list` exited 1, and its error began:

```
  Error: The local secret store could not be decrypted.
```

`SHELL=/bin/bash npx secretless-ai doctor`, on macOS, listed these profiles, and with `SHELL=/bin/zsh` it listed `~/.zshenv`, `~/.zshrc` and `~/.zprofile`:

```
  Shell profiles:
    - ~/.bashrc (RECOMMENDED): not found
    - ~/.bash_profile (login-only): not found
    - ~/.profile (login-only): not found
```

The hook `secret set` offers does not follow `SHELL` on macOS. `SHELL=/bin/bash npx secretless-ai secret set DEMO_WORD`, on macOS with a value piped in and no terminal, named `~/.zshenv`, as it did with `SHELL=/bin/zsh` and with `SHELL` unset:

```
  Shell profile not changed: there is no terminal to ask on before editing ~/.zshenv.
```

`diff` ignores eight git variables, so that it always reads the repository you are in: `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_INDEX_FILE`, `GIT_PREFIX`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES` and `GIT_NAMESPACE`. Source: `src/commands/diff.ts`.

## Output

| Variable | What it changes | Values | Unset |
| --- | --- | --- | --- |
| `NO_COLOR` | Turns colour off in `scan`, `verify` and the other commands that print in colour, but not in `telemetry` and `--version` | Any value, an empty one included | Colour is on in a terminal and off in a pipe |
| `FORCE_COLOR` | Colour in `telemetry` and `--version` only | `0` or `false` turns it off. `1` to `3`, `true` or an empty value turns it on, in a pipe too | Decided from the terminal |
| `SECRETLESS_DEBUG` | Prints the stack trace of an error that ends a command, where the command does not print the error itself. `git-credential get` also says why it did not answer a request (source: `src/cli.ts`, `src/commands/git-credential.ts`) | Any value, `0` included. Empty is unset | The message alone |
| `SECRETLESS_NANOMIND_EXPLAIN` | `scan --explain` adds a [model-written note](how-it-works.md) to each finding | Only `1` | No note is added |

The `chalk` package colours the output of `telemetry` and `--version`. In a terminal it also reads `TERM`, `COLORTERM`, `TERM_PROGRAM`, `TERM_PROGRAM_VERSION`, `AGENT_NAME`, `CI_NAME`, `GITEA_ACTIONS` and some of the CI variables above, to choose how many colours to use. Source: `source/vendor/supports-color/index.js` in that package.

`SECRETLESS_NANOMIND_EXPLAIN=1 npx secretless-ai scan --explain`, with the engine's model not downloaded, printed this before the findings:

```
  Generated context (SECRETLESS_NANOMIND_EXPLAIN=1) is not shown: @nanomind/engine is installed, but its local model is missing.
```

## A value this page does not list

Some variables above are switches: each has a few values that turn something on or off. What does a value outside those do, such as `SECRETLESS_OS_KEYCHAIN=OFF` in capitals, or `SECRETLESS_NANOMIND_EXPLAIN=true` in place of `1`? No variable refuses one: the command runs and prints no warning about it. Each row says what the built CLI did with the values under Tried: the listed value in another letter case where the letter case matters, a common synonym such as `0`, `false`, `no`, `1` or `true`, and a word the tool cannot know.

| Variable | An unlisted value is | Tried |
| --- | --- | --- |
| `SECRETLESS_OS_KEYCHAIN` | Treated as unset. **The keychain programs are still started**: only `off` in lower case refuses them, and a command that needs the keychain reaches for it as if the variable were not there | `SECRETLESS_OS_KEYCHAIN=OFF`, `SECRETLESS_OS_KEYCHAIN=Off`, `SECRETLESS_OS_KEYCHAIN=0`, `SECRETLESS_OS_KEYCHAIN=false`, `SECRETLESS_OS_KEYCHAIN=no`, `SECRETLESS_OS_KEYCHAIN=maybe` |
| `OPENA2A_TELEMETRY` | Treated as unset. **Telemetry stays on** unless the stored setting or another variable turns it off. `off`, `0`, `false` and `no` are listed, in any letter case, and each turns it off | `OPENA2A_TELEMETRY=disabled`, `OPENA2A_TELEMETRY=none`, `OPENA2A_TELEMETRY=1`, `OPENA2A_TELEMETRY=true`, `OPENA2A_TELEMETRY=maybe` |
| `DO_NOT_TRACK` | Treated as `DO_NOT_TRACK=1`. Telemetry is off for the run, for `no` and `off` too: only an empty value, `0` and `false` leave it on | `DO_NOT_TRACK=no`, `DO_NOT_TRACK=off`, `DO_NOT_TRACK=NO`, `DO_NOT_TRACK=maybe` |
| `OPENA2A_TELEMETRY_DEBUG` | Treated as unset. Nothing is printed, and the event is still sent | `OPENA2A_TELEMETRY_DEBUG=1`, `OPENA2A_TELEMETRY_DEBUG=true`, `OPENA2A_TELEMETRY_DEBUG=on`, `OPENA2A_TELEMETRY_DEBUG=maybe` |
| `CI`, and each other variable of [CI and test-runner detection](#ci-and-test-runner-detection) | Treated as `CI=true`. The variable counts as set and no usage event is sent, for `no` and `off` too: only an empty value, `0` and `false` count as unset | `CI=no`, `CI=off`, `CI=maybe` |
| `FORCE_COLOR` | Treated as `FORCE_COLOR=1` when `TERM` names a terminal with colour: `telemetry` and `--version` are coloured, in a pipe too. **A word meant to turn colour off, such as `no` or `off`, turns it on there**, and so does `false` in capitals. When `TERM` is not set, treated as unset | `FORCE_COLOR=FALSE`, `FORCE_COLOR=TRUE`, `FORCE_COLOR=no`, `FORCE_COLOR=off`, `FORCE_COLOR=yes`, `FORCE_COLOR=maybe` |
| `SECRETLESS_DEBUG` | Treated as `SECRETLESS_DEBUG=1`. **A word meant to turn the debug output off turns it on**: only an empty value, or no variable, leaves it off | `SECRETLESS_DEBUG=0`, `SECRETLESS_DEBUG=false`, `SECRETLESS_DEBUG=no`, `SECRETLESS_DEBUG=off`, `SECRETLESS_DEBUG=maybe` |
| `SECRETLESS_NANOMIND_EXPLAIN` | Treated as unset. No note is added, and `scan --explain` says nothing of it | `SECRETLESS_NANOMIND_EXPLAIN=true`, `SECRETLESS_NANOMIND_EXPLAIN=yes`, `SECRETLESS_NANOMIND_EXPLAIN=on`, `SECRETLESS_NANOMIND_EXPLAIN=2`, `SECRETLESS_NANOMIND_EXPLAIN=maybe` |
| `CLAUDECODE`, and the other three variables of [AI agent detection](#ai-agent-detection) | Treated as `CLAUDECODE=1`. `env`, `export` and `secret get --force` still refuse to run: only an empty value counts as unset | `CLAUDECODE=0`, `CLAUDECODE=false`, `CLAUDECODE=no`, `CLAUDECODE=maybe` |

In four rows a value a person might write to turn something off leaves it on. They are `SECRETLESS_OS_KEYCHAIN`, where the keychain programs are still started; `OPENA2A_TELEMETRY`, for a word outside its four, such as `disabled`; and `FORCE_COLOR` and `SECRETLESS_DEBUG`, where the output changes. `OPENA2A_TELEMETRY` does turn telemetry off for `0`, `false` and `no`, as it does for `off`. To be sure of a switch, write the value its own table lists, in the letter case shown, and check it: `npx secretless-ai telemetry status` names the variable that turned telemetry off, and the keychain refusal names `SECRETLESS_OS_KEYCHAIN=off`.

`NO_COLOR`, `SSH_CONNECTION`, `SSH_TTY`, `SSH_CLIENT` and `WAYLAND_DISPLAY` are not in the table, because no run here can show them: they need a terminal, a keychain that refused, or a Linux clipboard. Source: each counts for any value that is not empty, `0`, `false` and `no` included, and `NO_COLOR` counts when it is empty too (`src/commands/colors.ts`, `src/backends/keychain-refusal.ts`, `src/clipboard.ts`).

## API key names Secretless looks for

`verify`, `doctor` and `init` check whether these names are set. They report names and never values. Each may carry a **credential**, or the path of one. Empty is unset. With none set, `verify` exits 1 and prints `WARN No API keys found in env vars.`

`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `REPLICATE_API_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `PERPLEXITY_API_KEY`, `FIREWORKS_API_KEY`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `GOOGLE_APPLICATION_CREDENTIALS`, `DIGITALOCEAN_TOKEN`, `HEROKU_API_KEY`, `FLY_API_TOKEN`, `NETLIFY_AUTH_TOKEN`, `AZURE_API_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `SLACK_TOKEN`, `SLACK_WEBHOOK_URL`, `SLACK_APP_TOKEN`, `TELEGRAM_BOT_TOKEN`, `DISCORD_BOT_TOKEN`, `DISCORD_WEBHOOK_URL`, `TWILIO_API_KEY`, `SENDGRID_API_KEY`, `GITHUB_TOKEN`, `GITLAB_TOKEN`, `NPM_TOKEN`, `PYPI_API_TOKEN`, `DOCKER_TOKEN`, `BITBUCKET_TOKEN`, `STRIPE_SECRET_KEY`, `STRIPE_RESTRICTED_KEY`, `STRIPE_WEBHOOK_SECRET`, `SQUARE_ACCESS_TOKEN`, `MONGODB_URI`, `DATABASE_URL`, `REDIS_URL`, `GOOGLE_API_KEY`, `GOOGLE_ACCESS_TOKEN`, `PRIVATE_KEY`, `FIREBASE_SERVER_KEY`, `NEW_RELIC_API_KEY`, `SENTRY_AUTH_TOKEN`, `GRAFANA_API_KEY`, `LINEAR_API_KEY`.

`npx secretless-ai verify --all` prints the list with `+` for a name that is set and `-` for one that is not. The list comes from the credential patterns in `src/patterns.ts` and the `@opena2a/credential-patterns` package.

## Names you choose

Some commands read a variable whose name you give them. Each may carry a **credential**.

- **`setup`** reads each name in the project's `.secretless` file. A name that is set counts as present, though it is not stored. Empty is unset.
- **`vault register` and `vault rotate`** read the variable that `--env` names. One that is unset or empty is an error.
- **`run --only`** looks for the names of stored secrets you did not ask for, and leaves those variables out of the command's environment. It does not compare values. Source: `src/run.ts`.
- **`broker start`**: `POST /resolve` looks for a credential in the store, then among the MCP secrets, then in a variable of that name in the broker's environment. An empty variable counts as found. Source: `src/broker/resolver.ts`.
- **A program that uses the library**: `resolveRef` reads the variable a `secret://env/NAME` reference names. No command does. Source: `src/phantom/resolver.ts`.

With a `.secretless` file that lists `DEMO_API_NAME` and `OTHER_NAME`, `DEMO_API_NAME=<value> npx secretless-ai setup --check` exited 1 and printed these lines among others:

```
  Satisfied: 1 secret(s) (1 from environment)
  Missing:   1 required

  From environment (not stored):
    - DEMO_API_NAME

  Missing secrets:
    - OTHER_NAME
```

`npx secretless-ai vault register demo --env NOT_SET_NAME`, run after `npx secretless-ai vault init`, exited 1:

```
  Error: Environment variable NOT_SET_NAME is not set
```

In a home folder where `vault init` was not run, the same command exited 1 and printed `Error: Vault not initialized. Run:` in place of that line.

The programs Secretless starts, such as the command after `run --`, `op`, `git`, `az` and an MCP server, get its environment too and may read variables of their own. Those are not on this page.
