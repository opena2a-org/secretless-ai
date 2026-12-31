# Secretless documentation

The pages in this folder, in the order a new user reads them. Each line says what question the page answers.

## Start here

- [Getting started](getting-started.md): how do I take a project from nothing to a first command that receives a stored secret, and what do I see at each step when it worked?
- [First-run checklist](first-run-checklist.md): after `init`, which six checks do I run, in which order, and which line and exit code from each confirms the setup works?
- [Install](install.md): how do I run Secretless with `npx`, install it from npm or Homebrew, or build it from source, and how do I check what a release installed?
- [Troubleshooting](troubleshooting.md): what does a message I meet on a first run mean, and which command fixes it?
- [Glossary](glossary.md): what do the words `init`, `status` and these pages use mean (Protected, Advisory only, Enforced, Configured, guard hook, deny patterns, prompt-submit hook, transcript watcher, backend, shell profile hook, instruction files, tier-1 telemetry, `install_id`), and which page says more about each?

## Using Secretless

- [Commands](commands.md): how do I run the scan command, protect MCP servers, triage findings, read exit codes and run Secretless through `opena2a-cli`?
- [Scan coverage and exit codes](scanning.md): what does a scan open, which gaps fail a build, and how is a command line the tool cannot bind refused?
- [Exit codes](exit-codes.md): which exit code does each command return, under which condition, and with which line of output?
- [Store and use secrets](managing-secrets.md): how do I put a key in a storage backend, use it by name, record what it is for, move it to another machine, track it after an exposure, hand it to git and push it to a cloud secret store?

## How it works

- [How it works](how-it-works.md): what does Secretless do (scan, migrate, gate and broker), and what are its layers, supported tools, storage backends and the things it does not cover?
- [Limits](limits.md): before I rely on Secretless, what does it not protect, what can I do about each limit, and which page explains it?
- [Cryptography inventory](cryptography-inventory.md): where does the code sign, verify, encrypt, decrypt, hash, derive a key or make random bytes, with which algorithm and parameters, what does each use protect, and does the data it produces name the algorithm?

## Use cases

- [Use cases](USE-CASES.md): which step-by-step guide fits my workflow, and which one should I start with?

The guides themselves are in [use-cases/](use-cases/):

- [I want to keep my API keys out of AI tools](use-cases/protect-my-credentials.md): how do I stop AI coding tools from reading the credential files in my project?
- [init exited 1 and named a path it refused](use-cases/init-refused-path.md): what do the `Not configured:` lines mean when `init` refuses an instruction file path, which steps clear the refusal, and which command confirms the project is set up?
- [verify reports a problem](use-cases/verify-reports-a-problem.md): what does each failing line of `verify` mean (`WARN`, `FAIL`, `NOT CHECKED`, `Directory not found`), which command fixes it, which output confirms the fix, and which checks does `verify` leave to `status`?
- [Claude Code was blocked from a file or a command](use-cases/claude-code-blocked.md): what does a `Secretless: blocked` message from the guard hook mean, how do I give the command the secret by name instead, and how do I confirm the project is still protected?
- [A credential reached a Claude Code transcript](use-cases/transcript-credential.md): how do I check whether a saved transcript holds a credential, redact it with `clean`, turn on the watcher that redacts later ones, and what is left for me to do, such as rotating the key?
- [I want to protect MCP server credentials](use-cases/secure-mcp-configs.md): how do I protect the API keys that MCP client configs hold in plaintext JSON?
- [Protect an MCP config, check it, undo it](use-cases/protect-mcp-config.md): what does each step print when I move a plaintext key out of one MCP config, check the result and put the file back?
- [An MCP server will not start after its config was protected](use-cases/mcp-server-not-starting.md): how do I run the protected entry's command by hand to see the message my AI tool hides, what does each `secretless-mcp:` message mean, which command fixes it and which confirms the fix?
- [I already have a vault](use-cases/bring-your-own-vault.md): how do I point Secretless at the HashiCorp Vault, GCP Secret Manager or 1Password I already run?
- [I want to migrate from .env files](use-cases/migrate-from-dotenv.md): how do I import my `.env` contents into encrypted storage and block AI tools from reading the files?
- [Move a project off its .env file](use-cases/import-env.md): what does `import .env` print and leave in the file, how do I list the stored names, run one command with one of them, read the error for a name that is not stored, and undo the import?
- [I want to set up secretless for my team](use-cases/team-setup.md): how does every team member resolve secrets from the same shared backend?
- [Storage backends](use-cases/storage-backends.md): how do I see which backend is in use, switch it, and read the refusal or "not read" line for a backend this version does not support?
- [Named profiles](use-cases/named-profiles.md): how do I choose which store a command uses, list the names in every profile, and read a miss that says another profile holds the name?
- [Store a secret where there is no terminal](use-cases/store-secret-without-terminal.md): how do I store a secret from a CI job, a container build or a script, which form works with the value piped in, what do `secret set`, `--from-clipboard` and `import` print and exit with when nobody can answer a prompt, and why is `NAME=VALUE` the form to avoid?
- [Move secrets to another machine](use-cases/move-secrets.md): how do I take the secrets one machine stores to a second machine with `export` and `import`, what do I carry between them, what must never be pasted or committed, and which line confirms each step?
- [Run the broker](use-cases/run-broker.md): how do I run the local daemon that mediates credential access for one or more agents under policy rules?
- [broker start was refused: the policy file is malformed](use-cases/broker-policy-refused.md): what does `Failed to load policies from` mean, how do I correct the policy file, which line confirms the fix, and is there anything to clean up first?
- [Point an agent's API base URL at the broker](use-cases/broker-proxy.md): how does an agent keep calling its API the way it always has while the broker adds a short-lived scoped token?
- [Connect the broker to your identity provider: the token exchange](use-cases/broker-exchange.md): how does the grant file name my token endpoint, how does the broker prove it is the client I registered, and what do I see when the token endpoint says yes or no?
- [Add a provider and its binding to the grant file](use-cases/broker-connect.md): how do I add one exchange provider and one binding to my grant file with one command, and never leave a file the broker would refuse?
- [Broker terms](use-cases/broker-terms.md): what do grant file, binding, exchange provider, adapter, client assertion, refusal code, issuer, proxy route and policy file mean in the broker pages, and which page shows each in use?
- [Check an exchange provider before you rely on it](use-cases/broker-check.md): does one exchange provider of my grant file work against its real token endpoint and the real API?
- [Publish the broker's discovery document and key set](use-cases/broker-issuer-export.md): what does a verifier need to check the signature on the assertions the broker signs?
- [Write the broker's decisions as `gen_ai.tool.call.decision` events](use-cases/broker-decision-events.md): how do I get each allowed or refused call as one event in a file, what does an event hold, and which names come from a proposal that may change?
- [Grants checked against AIM](use-cases/broker-aim-grants.md): why is every grant refused after I turned AIM on, how do I recognise each case in my terminal and audit log, and what fixes it?
- [Run with telemetry off](use-cases/telemetry-off.md): how do I make sure Secretless sends no usage data, with `OPENA2A_TELEMETRY=off`, `DO_NOT_TRACK`, `telemetry off` or CI, and which `telemetry status` line confirms it?
- [The shell profile hook](use-cases/shell-profile-hook.md): which `secret set` runs add a hook to `~/.zshenv` or `~/.bashrc` that exports every stored secret, what lines it writes, how do I check for it, how do I remove it, and what do I use if I decline it?
- [Run doctor](use-cases/run-doctor.md): when do I run `doctor`, what does each line it prints about my shell profiles and git credential files mean, which command fixes each problem it reports, and what does a clean run look like after?
- [Remove Secretless from a machine](use-cases/remove-from-machine.md): how do I see what is stored, delete the stored secrets, and remove what Secretless left outside my projects (the shell profile hook, the telemetry setting file, login items, git configuration, `~/.secretless-ai`) and the package itself?

## Recordings

- [The recorded walkthrough of init and verify](vhs/README.md): what do `init` and `verify` print in a project that already holds an assistant's folder, and how is the recording made?

## For coding assistants

- [Instructions for coding assistants](llm-instructions.md): what is the tool for, which rules does an AI coding assistant follow around secrets, which commands do the common jobs, and where are things in this repository?
