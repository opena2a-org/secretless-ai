# Commands

The scan command, MCP server protection, what `status` prints for a project, the listing of skills and instruction files, the flags for triaging findings, exit codes, what a command started by `run --only` finds in its environment, the flags of the other commands, and running Secretless through `opena2a-cli`. Commands for stored secrets are in [Store and use secrets](managing-secrets.md).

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

`protect-mcp` exits 1 when it cannot reach the backend it is to store the secrets in: it names the reason and leaves every config as it was. With `--backend 1password` it exits 1 while the 1Password CLI (`op`) is not installed or not signed in.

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
secretless-mcp: Look at what changed. If you expect it, run ''<node>' '<repo>/dist/cli.js' mcp-pin cursor/weather' to pin the program as it is now.
```

The last line names the build that printed it, here a source build. Look at the change: `mcp-status` prints the same `pinned:` and `now:` lines under `program changed since it was pinned:`. If you expect it, such as after an update, `npx secretless-ai mcp-pin cursor/weather` pins the program as it is now; a server name alone works too, and `mcp-pin --all` pins every protected server. `mcp-pin` exits 1 when no server in the configs `protect-mcp` rewrites has the name. Running `protect-mcp` again does not accept a changed file. When you change the command in a home config, `protect-mcp` binds the entry again and moves its pin to what the new command names.

`mcp-status` shows each protected server's program as `pinned`, `changed`, `unpinned` or `cannot be pinned`. An unpinned server, such as one an earlier version protected, starts as before; `protect-mcp` pins it.

| Command | Pinned to |
|---|---|
| a program by path, or by name on `PATH`, with no arguments | the file's path and SHA-256 |
| `node`, `tsx`, `python`, `bash`, `ruby`, `perl`, `php`, `java -jar`, `bun`, `deno run`, `uv run` with a script file | the script's path and SHA-256 |
| `npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx`, `uvx`, `uv tool run`, `pipx run` with an exact version, as `pkg@1.2.3` or `pkg==1.2.3` | the package name and version |
| `docker run`, `podman run` with `image@sha256:...` | the image name and digest |

`program pinned` is said only when every word of the command was read, and each program the words name is a hashed file, or a package or image at one exact version. What was not read is not taken as harmless: the server is shown as `cannot be pinned`, with the reason.

The words after a script, a package, a jar or an image are read too:

- The word after `--`, or after `NAME=value` words, is a command, whatever it is: `npx -y cross-env@7.0.3 MODE=x npx -y pkg` is not pinned, and with `pkg@1.2.3` both packages are.
- Elsewhere a word that is the name of a runtime or runner in the table, or `env` or `cmd`, or a path to an executable file, is a command: `node /abs/wrapper.js npx -y pkg` is not pinned. A word that directly follows an option is that option's value, so `npx -y pkg@1.2.3 --runtime node` is pinned. An option written as `--name=value` holds its value, and the word after it is read.
- A script named `npx`, `npm`, `pnpm`, `yarn` or `pipx`, with or without an extension or a `-cli` ending, as `node /abs/npx-cli.js -y pkg`, and a package with the name of a runtime or runner in the table, as `npx -y pnpm@9.0.0 dlx pkg`, are read as that runner.
- After `-p`, `--package`, `--from` or `--spec` the first plain word is the command that runs. The name of a runtime or runner, or a path, is read as a command; another name is a program of the packages named and is pinned by them. A `NAME=value` word or a `--` in that place is not the program: the word after it is a command, as in the first line, so `npx -p a@1.0.0 MODE=x dnx Pkg` is not pinned.
- For `docker run` and `podman run` the words after the image and the value of `--entrypoint` are the container's command, read the same way: `docker run -i image@sha256:... npx -y pkg` is not pinned. A file they name is inside the image and is not hashed.

These cannot be pinned, and `mcp-status` says why for each:

- a package with no version, a tag such as `latest` or a range; an image without its digest; a git reference or URL
- a module name (`python -m`); a package script (`npm start`); a relative path in a home config
- a shell line (`bash -c`), and code in the arguments (`node -e`, `python -c`, `php -r`, `--eval`), also when the runtime is named by its full path
- `uv run` or `uvx` with `--with` and no exact version, or with `--with-editable` or `--with-requirements`
- a program that is not in the table and is given an argument, as `my-server --port 1`, `go run pkg@latest`, `dnx Pkg --yes` or `op run -- npx -y pkg`: it may be a runner, and its arguments are not read. This holds too for such a command found among the words of another
- an argument that holds a space and begins with the name of a runtime, a runner, or a path to an executable file, as `--stdio "npx -y pkg"`. This holds wherever the argument stands: after `--` or `NAME=value` words, among the words of a command found, and in the command of a container, as `docker run -i image@sha256:... -- "npx -y pkg"`
- `-p`, `--package`, `--from` or `--spec` with no command after it
- a command with an option this version does not know
- a command started through more than eight `env` or `cmd /c` commands, one inside the other, or one that names more than eight commands, one inside the other

Such a server starts without a check of its program. To pin a package, write its exact version in the config and run `protect-mcp` again. A local program that takes arguments is not pinned in this version.

What a pin does not see:

- Files the program loads, such as its `node_modules`, and the dependencies of a pinned package. The content a registry serves for a pinned version is not hashed either.
- A runtime or runner found through `PATH`, such as `node`. A client can have another `PATH` than your shell. One the config names by its full path is hashed, so an update of it needs `mcp-pin`.
- What a pinned program fetches or starts by itself when it runs.
- What a word of its own arguments means to a program beyond the rules above, an option's value included: `npx -y pkg@1.2.3 --exec other-tool` is pinned to `pkg@1.2.3`.
- What the server's environment makes a runtime load, such as `NODE_OPTIONS` or `PYTHONPATH`.
- A directory or file of this machine that `docker run` mounts with `-v` or `--mount`: `mcp-status` says on a `not compared` line that the container is given one.
- A process that runs as your user, which can write the pins file as well as the program.
- A file replaced between the check and the start.

### What `mcp-status` prints for each server and config

`mcp-status` starts no server and changes no config. For an entry whose wrapper checks bindings, it runs the checks that wrapper runs before a start, from the directory you run it in. It prints text only, and refuses `--json`. The lines under a config are explained here; the ones after the last config count them and repeat what to run.

`+` marks a server the wrapper starts from this directory. `!` marks a secret in plaintext or a program that changed. `*` marks a server that is not protected and has no secret in its `env`. `?` marks everything else, such as a protected server that does not start. A line can be made of parts: a state, then `but` and a reason, then whether the wrapper starts the server. Look up each part. `<command>` stands for the build that printed the line, and a path, a name, an error code such as `ENOENT` or an error's own words are in `<...>` too. The backticks the tool prints around a command are left out.

The state of a server or a config:

| It prints | What it means, and what to do |
|---|---|
| `EXPOSED (<n> plaintext secret(s))` | The server's `env` holds that many secrets as plain text in the config, by the rule `scan` uses. An empty value, a placeholder and a whole value such as `${NAME}` are not counted. Only `env` was looked at: a secret in the server's arguments is not counted. A protected server whose `env` was given a secret is shown this way too, and its binding and program are then not shown. In a config in your home directory or a project's `.mcp.json`, run `npx secretless-ai protect-mcp`: it moves the secrets to your backend, and names each one it leaves and why. In another project-level config, move each value out of the file and rotate it, then run `npx secretless-ai mcp-status` again. |
| `clean (no secrets in env)` | The server is not protected, and no secret in plaintext was found in its `env`. Its arguments and its program were not checked. Nothing to run. |
| `protected and bound` | The entry runs through the wrapper, carries the binding stored for it, and has the command and arguments it was bound with. On a `+` line the other checks passed too: the directory, the program where it is pinned, and that a secret is stored. The lines under it are about the program. Whether the service still takes the secret was not checked. Nothing to run on a `+` line; on another one, the reason after `but` says what stops the server. |
| `protected, not bound` | The entry runs through the wrapper, and no binding was found for the names it reads its secrets by. An earlier version protected it, the secrets are in another backend or gone, or its arguments stop the wrapper before it reads a store. The line under it says what `npx secretless-ai protect-mcp` does. That command does not bring back secrets the store no longer holds: `npx secretless-ai mcp-unprotect` restores the config from its backup, and `npx secretless-ai protect-mcp` then protects it again. |
| `runs through the wrapper from a config protect-mcp does not rewrite, so it is never bound` | The entry is in a project-level config other than `.mcp.json`, and no binding is stored for the names it reads by. It does not start from there. To run the server, add it with its values to the project's `.mcp.json` or to a config in your home directory, and run `npx secretless-ai protect-mcp`. |
| `carries the binding of the entry for <entry>` | The binding in this entry belongs to the server and file named, so this entry is a copy of that one, or the same one after its project moved. When it is a copy, remove it unless it should start with those secrets. For a project that moved, `npx secretless-ai protect-mcp` binds the entry again where the project is now. |
| `the secrets it reads are bound to the entry for <entry>` | The names this entry reads its secrets by belong to the server and file named, and this entry does not carry that binding. The wrapper gives it nothing. Remove it, or add the server again under a new name with its values and run `npx secretless-ai protect-mcp`. When the entry named is no longer in its config, the line under this one says whether `protect-mcp` binds this one in its place. |
| `protected, but it does not carry the binding stored for it` | The entry is the one its secrets are bound to, and the `--binding` id in its arguments is missing or is another one. In a config in your home directory, `npx secretless-ai protect-mcp` writes the id back. It leaves an entry of a project's `.mcp.json` as it is: if the entry is yours, `npx secretless-ai mcp-unprotect` restores it with its values in `env`, and `protect-mcp` then protects it again. |
| `protected, but its command or arguments changed since it was bound` | What the entry starts, the part after `--`, is not what it was bound with. If you did not make the change, find out what did first. If you did, `npx secretless-ai protect-mcp` binds an entry of a config in your home directory again. It leaves one of a project's `.mcp.json`: there, `npx secretless-ai mcp-unprotect` restores the entry with its values in `env`; make the change in it, then run `protect-mcp`. |
| `the secrets it reads were bound by protect-mcp on another machine, or on this one before ~/.secretless-ai was replaced` | Only for a backend several machines read: 1Password, Vault or GCP Secret Manager. The binding there does not carry the id of this `~/.secretless-ai`, or that id could not be read, which a line after the configs then says. `protect-mcp` and `mcp-unprotect` on this machine leave that binding as it is. To run the server here, add it again under a new name with its own values and run `npx secretless-ai protect-mcp`. |
| `protected, but it runs through a wrapper that does not check its binding` | The wrapper the entry names is from an earlier version, which checks neither the binding nor the program. `mcp-status` therefore does not say whether it starts the server. `npx secretless-ai protect-mcp` moves the entry to this version's wrapper where the end of the line says so. |
| `protected, but it runs through a wrapper whose version could not be read` | The entry names the wrapper without a full path, by a path that is not there, or by one that states no version. What that wrapper checks is not known, and `mcp-status` does not say whether it starts the server. `npx secretless-ai protect-mcp` moves the entry to this version's wrapper where the end of the line says so. |
| `<command> protect-mcp re-points it to this version's wrapper` | How a line about another wrapper ends when `npx secretless-ai protect-mcp` changes the entry to start this version's wrapper. Run it, and the entry's binding and program are checked from then on. |
| `protect-mcp does not rewrite this config, so it does not re-point it` | How that line ends in a project-level config other than `.mcp.json`. To run the server through this version, add it with its values to the project's `.mcp.json` or to a config in your home directory, and run `npx secretless-ai protect-mcp`. |
| `this build's own version could not be read, so protect-mcp does not re-point it` | How that line ends when the `secretless-ai` you ran cannot tell its own version, so it cannot tell which wrapper is newer. Install `secretless-ai` again, then run `npx secretless-ai mcp-status`. |
| `protected, but its binding was not read: backend <name> is not supported by this version, so the wrapper does not start it` | `~/.secretless-ai/config.json` names a backend this version does not have, so this entry's binding was not read. `npx secretless-ai backend set local` names one it has. When a newer version wrote the config, install that version instead. |
| `protected, but its binding could not be read (<reason>), so the wrapper does not start it` | A check of the entry ended in an error, and the reason is the error's own. It can be the store, such as an encrypted file that cannot be decrypted under this account, or the file of pinned programs, which the reason then names: the binding is not at fault there. Resolve what the reason names, then run `npx secretless-ai mcp-status` again. [Failed to load secrets](use-cases/mcp-server-not-starting.md#failed-to-load-secrets-the-store-could-not-be-decrypted) has the steps for a store that cannot be decrypted. |
| `<part> not checked: <reason>` | A part of the server's entry could not be read, so no secret was looked for in it, and the server is not shown as clean or protected. The part is `entry`, `env`, `env value <name>` or `env values <names>`, and the reason is `not a JSON object`, `not a string` or `not strings`. A server is a JSON object, and its `env` is a JSON object of string values. Correct it, then run `npx secretless-ai mcp-status` again. |
| `not checked: <reason>` | Under a config, with no server's name before it: the config could not be read, so its servers and the secrets in them were not looked at. The reason is `could not be read`, `could not be read (<code>)`, `not valid JSON`, `not valid JSON (line <line>, column <column>)`, `not a JSON object`, `its MCP server list is not a JSON object` or `its projects value is not a JSON object`. For `~/.claude.json` it can be one project's part of the file, which the heading names. Correct the file, then run `npx secretless-ai mcp-status` again. |

Whether the wrapper starts the server, and why not:

| It prints | What it means, and what to do |
|---|---|
| `so the wrapper does not start it`, `and the wrapper does not start it`, `<state> and the wrapper does not start it` | A start from this directory is refused before the server gets a secret. The words before it say why, except after the state for another machine, where that state is not the reason. After you act on them, run `npx secretless-ai mcp-status` again. |
| `<state>, but <reason>, so the wrapper does not start it` | The state is as it says, and a later check refuses the start: the reason is one of those below. After you act on it, run `npx secretless-ai mcp-status` again. |
| `so the wrapper starts it with that entry's secrets` | This entry is a copy that starts, and it is given the secrets of the entry the line names. Remove it unless you want that. `npx secretless-ai protect-mcp` can stop a copy: the line under it says whether it does. |
| `and the wrapper starts it with the secrets stored for that binding` | The entry carries a binding that was made for an entry in another place, on another machine or by an earlier `~/.secretless-ai`, and starts with its secrets. Remove it unless you want that. To give the server its own, add it under a new name with its values and run `npx secretless-ai protect-mcp`. |
| `<state>, but its program is not the one it is pinned to, so the wrapper does not start it` | The program the entry's command names is not the one recorded for it. The lines under it show what changed. If you expect the change, `npx secretless-ai mcp-pin <client>/<server>` pins the program as it is now. |
| `no secret is stored for the pair it reads` | The entry's binding is stored, and none of its secrets are, as after a removal that stopped part way. `npx secretless-ai mcp-unprotect` restores the config from its backup, and `npx secretless-ai protect-mcp` protects it again. |
| `its command or arguments are not the ones that entry was bound with` | This entry is a copy of the one the line names, and starts something else. The secrets are given only to the command they were bound with. Remove the copy, or add the server under a new name with its values and run `npx secretless-ai protect-mcp`. |
| `its binding is to the project in <dir>, and this directory is <dir>` | An entry of a project's `.mcp.json` starts only in that project's directory or below it, and this directory is another one, so this entry is a copy. In the project's own directory, `npx secretless-ai mcp-status` shows the entry it is a copy of. Remove the copy, or add the server under a new name with its values and run `npx secretless-ai protect-mcp`. |
| `its binding is to the project in <dir>, which is not on this machine`, `its binding is to the project in <dir>, and <file> is not on this machine` | The project's directory, or the `.mcp.json` in it, was moved, renamed or deleted after the entry was bound. Put it back, or run `npx secretless-ai protect-mcp` where the project is now: it binds the entry again when the line under it says so. |
| `its binding is to the project in <dir>, and <file> could not be read (<code>)` | The project's directory or its `.mcp.json` is there and could not be opened, so whether this is the bound entry is not known. Make it readable by your user, then run `npx secretless-ai mcp-status` again. |
| `this directory could not be resolved (<code>)` | The path of the directory `mcp-status` was run in could not be followed to the directory itself, so the entry's place was not checked. Run `npx secretless-ai mcp-status` in a directory your user can read. In a directory that was deleted, the command ends with an error and prints no server. |
| `its binding also appears in <file>` | A project-level config found from this directory, in it or above it, holds this entry's binding id, and the wrapper does not start the entry where a copy is found. For an entry of a config in your home directory, run `npx secretless-ai protect-mcp` here: it replaces the binding, so the copy no longer starts. Then remove the copy. For a project's entry, remove the copy: `protect-mcp` does not replace a project's binding. |
| `<file> could not be checked for a copy of its binding (<reason>)` | A project-level config found from this directory may hold a copy, and could not be looked at. The reason is `it could not be read (<code>)` or `it is larger than <n> bytes`. Make the file readable by your user, make it smaller or remove it, then run `npx secretless-ai mcp-status` again. |

What `protect-mcp` would do with the entry's binding, on a line under the server. `mcp-status` works it out and does none of it:

| It prints | What it means, and what to do |
|---|---|
| `<command> protect-mcp binds it.` | `npx secretless-ai protect-mcp` stores a binding for this entry and writes its id into the entry. It stores no secret that is not in the entry's `env`, so where the store no longer holds the secrets the server still does not start: run `npx secretless-ai mcp-unprotect` first. |
| `<command> protect-mcp binds it again with its command as it is now.` | The command or arguments changed. `npx secretless-ai protect-mcp` takes them as they are now, so look at the change before you run it. |
| `<command> protect-mcp writes its binding into it again.` | The entry lost the id of its binding. `npx secretless-ai protect-mcp` writes the stored one back, and binds the command as it is now, so look at the command before you run it. |
| `<command> protect-mcp leaves it not bound: <reason>` | `npx secretless-ai protect-mcp` does not bind this entry, for the reason given. For an entry of a project's `.mcp.json` whose command or binding id changed, if the entry is yours, `npx secretless-ai mcp-unprotect` restores it with its values in `env`, and `npx secretless-ai protect-mcp` protects it again. For an entry whose secrets belong to another one, add the server under a new name with its values. |
| `<command> protect-mcp reports it as a copy of <entry> and writes nothing for it.` | `npx secretless-ai protect-mcp` names the copy and changes neither entry. Remove this entry, or add the server under a new name with its values and run `protect-mcp`. |
| `<command> protect-mcp replaces the binding of <entry>; this entry then no longer starts.` | This entry is a copy of one in a config in your home directory. `npx secretless-ai protect-mcp` gives that entry a new binding id, which this copy does not carry. The entry named starts as before. Remove the copy after it. |

The program a protected server starts, on lines under it:

| It prints | What it means, and what to do |
|---|---|
| `program pinned: <program>` | The program the command names is the pinned one. There is a line for each thing the pin covers: a file, by its path and SHA-256, or a package or image, by its name and exact version or digest. The pin covers what is on these lines and nothing else: not the files a script loads, and not the content of a package. Nothing to run. |
| `not compared: <parts>` | The parts of the command the pin does not cover, such as `node, found through PATH` or the files a container is given. A change to one of them is not noticed. A runtime named by its full path in the config is hashed. Nothing to run. |
| `program changed since it was pinned:` | The program the command names is not the pinned one. The lines under it are `pinned: <program>` and `now: <program>`, a pair for each file or package that differs, or on the `now:` line why the program can no longer be pinned. Look at what changed. If you expect it, `npx secretless-ai mcp-pin <client>/<server>` pins the program as it is now. |
| `program unpinned: <command> protect-mcp pins it` | The program can be pinned and no pin is recorded for it, as for a server an earlier version protected, or after the pins file was removed. It was not compared with anything. `npx secretless-ai protect-mcp` pins it as it is now, so look at the program first. |
| `program cannot be pinned: <reason>` | The command does not name one exact program, so its program is not checked before a start. [The program a server is pinned to](#the-program-a-server-is-pinned-to) lists the commands this holds for. For a package, write its exact version in the config and run `npx secretless-ai protect-mcp`. |
| `program not compared: <reason>` | `~/.secretless-ai/mcp-pins.json` is there and could not be read, or does not hold a list of pins, so whether the program changed is not known, and no bound server starts. Look at the file. To pin every server as it is now, remove it and run `npx secretless-ai protect-mcp`. |
| `program not compared: what its command starts could not be worked out (<error>)` | An error stopped the reading of this server's command, and only the error's kind is shown, since its message could quote an argument. The servers after it are still reported. Look at the entry's command and arguments in its config, then run `npx secretless-ai mcp-status` again. |

`mcp-status --history` prints how the program compared at each start, on the `pin:` line. A start refused for a changed program handed nothing over, and is not in the record:

| It prints | What it means, and what to do |
|---|---|
| `pin: pinned` | At that start the program the command named was the one recorded for the server. Nothing to run. |
| `pin: unpinned` | No pin was recorded for the server then, so its program was compared with nothing. `npx secretless-ai mcp-status` shows whether it has one now. |
| `pin: unpinnable` | The command did not name one exact program, for the reason after it, so nothing was compared. For a package, write its exact version in the config and run `npx secretless-ai protect-mcp`. |

### When the wrapper does not start a server

A protected entry starts the wrapper, `secretless-mcp`, and the wrapper starts the server. First it checks its own arguments, the store, the entry's binding, the place it was started in and the pinned program, in that order. When a check fails, it starts nothing, prints why on standard error, which your AI tool keeps in its MCP log, and exits 1, or 2 where the table says so. Every line it prints begins `secretless-mcp: `, which the table leaves out.

In the table, `<client>` and `<server>` are the names in the entry's args and `<backend>` is the store the wrapper read. `<file>`, `<dir>`, `<code>` and `<reason>` stand for a path, an error code such as `ENOENT`, and an error's own words. A line that tells you to run a command names the build that printed it, shown as `<command>`: a source build prints `'<node>' '<repo>/dist/cli.js'`, and the last column writes `npx secretless-ai`. [An MCP server will not start after its config was protected](use-cases/mcp-server-not-starting.md) shows how to print these lines yourself when the MCP log is hard to find, and walks through the common ones.

| The line | What it means | What resolves it |
|---|---|---|
| `Usage: secretless-mcp --server <name> --client <client> -- <command> [args...]` | The entry's args hold no `--` with a command after it, so there is nothing to start. Exit 2. | Write `--` and the server's command back at the end of the entry's args. With the command it had, the entry starts as before. In a config in your home directory, `npx secretless-ai mcp-unprotect` then `npx secretless-ai protect-mcp` also resolves it: the first restores the entry and the second protects it again. In a project's `.mcp.json` those two leave the entry unprotected, with its values in `env`, unless you write the args back first: `mcp-unprotect` deletes the stored secrets only of an entry whose args it can read, and `protect-mcp` protects a `.mcp.json` entry only when no secret is stored under its name. |
| `--server must be given a non-empty value. The server was not started.` | `--server` or `--client` in the entry's args has an empty value, so the wrapper cannot tell whose secrets to read. The line names the flag, or both, and the usage line follows it. Exit 2. | Write the name back: `--server` takes the entry's name in its config, and `--client` the name `npx secretless-ai mcp-status` prints before the config's path. With the names it had, the entry starts as before. In a config in your home directory, `npx secretless-ai mcp-unprotect` then `npx secretless-ai protect-mcp` also resolves it. In a project's `.mcp.json` those two leave the entry unprotected, with its values in `env`, unless you write the name back first, as in the row above. |
| `Unknown backend: <name>. Use 'local', 'keychain', '1password', 'vault', or 'gcp-sm'.` | The entry's args give `--backend` a name the wrapper does not take. Exit 2. | Correct the name in the entry's args, or take the flag and its value out. The wrapper then reads the backend `npx secretless-ai backend` shows. |
| `Backend "<name>" is not supported by secretless-ai <version>.` | `~/.secretless-ai/config.json` names a backend this version does not have. The lines after it give the installed version and the first version that supports the backend, and the last one is `The server was not started.` | `npx secretless-ai backend set local` names a backend this version has. When a newer version wrote the config, install that version instead. |
| `Vault directory not found: <dir>` | The backend is the encrypted file, and its directory is not there. The client started the wrapper with another `HOME` than `protect-mcp` ran with, or the directory was deleted. | Under another `HOME`, start the client as the account that ran `protect-mcp`. After a deletion the stored secrets are gone: `npx secretless-ai mcp-unprotect` restores the config, and `npx secretless-ai protect-mcp` protects it again. |
| `The config entry for client "<client>", server "<server>" is not bound to its stored secrets, so no secret was read. The server was not started.` | The entry's args carry no `--binding` id that `protect-mcp` wrote. An earlier version protected the entry, the id was edited out, or the entry came with a repository. | `npx secretless-ai mcp-status` says under the entry what `protect-mcp` does with it. In a config in your home directory, `npx secretless-ai protect-mcp` writes the binding into the entry again. Where it names an entry of a project's `.mcp.json` as `not bound`, as it does for one whose id was edited out, and the entry is yours, `npx secretless-ai mcp-unprotect` restores it with its values in `env`, and `protect-mcp` then protects it again. |
| `No binding for client "<client>", server "<server>" is stored in the <backend> backend, so no secret was read. The server was not started.` | The store the wrapper read holds no binding for the pair. The names in the entry changed, or the secrets are in another backend or under another account. The next line lists the pairs that store does hold, by name. | `npx secretless-ai mcp-status` names the backend it reads on its `Backend:` line. When the secrets are in another backend, `npx secretless-ai backend set <name>` selects that one again. Under another account, start the client as the account that ran `protect-mcp`. When the names changed, write them back in the entry's args: the next line lists each pair the store holds as `<client>/<server>`, and with its own pair the entry starts as before. When the store no longer holds the secrets, `npx secretless-ai mcp-unprotect` restores the config from its backup, and `npx secretless-ai protect-mcp` protects it again. `protect-mcp` alone does not bring the secrets back. In a config in your home directory, those two also resolve changed names. In a project's `.mcp.json` they leave the entry unprotected, with its values in `env`, unless you write the names back first. |
| `The binding in the config entry for client "<client>", server "<server>" does not match the one stored for its secrets, which belongs to <entry>, so no secret was read. The server was not started.` | The secrets stored for the pair are bound to another entry, which the line names with its config file. This entry is a copy of that one, or an older form of it. | `npx secretless-ai mcp-status` says under the entry what `protect-mcp` does with it. When the line names this entry's own file, and that is a config in your home directory, `npx secretless-ai protect-mcp` writes the stored binding into the entry again. In a project's `.mcp.json`, `protect-mcp` leaves the entry not bound: `npx secretless-ai mcp-unprotect` restores it with its values in `env`, and `protect-mcp` then protects it again. When the line names another entry, this one is a copy: remove it, or add the server again under a new name with its values and run `protect-mcp`. |
| `The command or arguments in the config entry for client "<client>", server "<server>" are not the ones its stored secrets were bound to, so no secret was read. The server was not started.` | The part of the entry after `--` changed since `protect-mcp` bound it. | `npx secretless-ai mcp-status` shows the entry as changed. If you did not make the change, find out what did first. If you did, and the entry is in a config in your home directory, `npx secretless-ai protect-mcp` binds it again with its command as it is now. `protect-mcp` leaves an entry of a project's `.mcp.json` not bound, and says so. There, `npx secretless-ai mcp-unprotect` restores the entry with its values in `env`; make the change in the restored entry, then run `protect-mcp`. |
| `The secrets stored for client "<client>", server "<server>" are bound to the project in <dir>, and this entry was started in <dir>, so no secret was read. The server was not started.` | The entry is in a project's `.mcp.json`, and such an entry starts only in the project's directory or below it. The client started it somewhere else. | Start the client in the project's directory. Run there, `npx secretless-ai mcp-status` shows the entry as `protected and bound`, and `npx secretless-ai protect-mcp`, which the line that follows also names, has nothing to bind. |
| `The secrets stored for client "<client>", server "<server>" are bound to the project in <dir>, and <file> could not be resolved (<code>), so no secret was read. The server was not started.` | The project's directory or its `.mcp.json` is not where it was when `protect-mcp` bound the entry: it was moved, renamed or deleted. | Put it back, or bind the entry where the project is now: there, `npx secretless-ai mcp-status` says the binding is to a project that is not on this machine, and `npx secretless-ai protect-mcp` binds the entry again. |
| `The directory the entry for client "<client>", server "<server>" was started in could not be resolved (<code>), so no secret was read. The server was not started.` | The directory the wrapper was started in is gone or cannot be read, so it cannot tell which project it is in. | Restart the client in a directory that exists. The line that follows names `npx secretless-ai mcp-status` and `npx secretless-ai protect-mcp`, and neither brings the directory back. |
| `The binding of the secrets stored for client "<client>", server "<server>" also appears in <file>, and a bound entry starts only from the config protect-mcp bound it in, so no secret was read. The server was not started. Remove that copy.` | The entry is a project's, and another project-level config found from the start directory holds its binding id. A copy would be handed the same secrets, so neither starts. | Remove the copied entry from `<file>`, and the entry starts again. Run in the copy's directory, `npx secretless-ai mcp-status` names the copy, and `npx secretless-ai protect-mcp` reports it and writes nothing: it does not replace a project's binding. |
| `The binding of the secrets stored for client "<client>", server "<server>" also appears in <file>, and a bound entry starts only from the config protect-mcp bound it in, so no secret was read. The server was not started. Run '<command> protect-mcp' in <dir>: it replaces the binding, so no copy found from there starts. Then remove that copy.` | The same for an entry of a config in your home directory: a project-level config found from the start directory holds its binding id. | Run `npx secretless-ai protect-mcp` in `<dir>`, then remove the copied entry from `<file>`, in that order: removing the copy first leaves the binding as it was. `npx secretless-ai mcp-status` shows which entries are bound. |
| `<file> could not be checked for a copy of the binding of the secrets stored for client "<client>", server "<server>" (<reason>), so no secret was read. The server was not started.` | A project-level config found from the start directory could not be read, or is larger than 1048576 bytes, so the wrapper cannot tell whether it holds a copy of the binding. | Make `<file>` readable by your user, or remove it. The line that follows names `npx secretless-ai mcp-status` and `npx secretless-ai protect-mcp`, and neither changes that file. |
| `The program of client "<client>", server "<server>" is not the one it is pinned to, so no secret was read. The server was not started.` | The program the entry's command names is not the one recorded for it. The lines after it say what changed, as `pinned:` and `now:`. See [The program a server is pinned to](#the-program-a-server-is-pinned-to). | `npx secretless-ai mcp-status` shows the change again. If you expect it, `npx secretless-ai mcp-pin <client>/<server>` pins the program as it is now. |
| `<file> holds the pinned programs, and <reason>, so whether the program changed is not known. The server was not started.` | `~/.secretless-ai/mcp-pins.json` is there and cannot be used: it cannot be read, or it does not hold a list of pins. No protected server starts until it can. | Look at the file. To pin every server again, remove it and run `npx secretless-ai protect-mcp`. |
| `Failed to load secrets for <client>/<server>: <reason>` | The store could not be read. The reason is the store's own, such as an encrypted file that cannot be decrypted under this account, and it is printed on one line with `\n` where it has line breaks. | Resolve what the reason names: [Failed to load secrets](use-cases/mcp-server-not-starting.md#failed-to-load-secrets-the-store-could-not-be-decrypted) has the steps for a store that cannot be decrypted. `npx secretless-ai mcp-unprotect` restores the original configs. |
| `No secrets are stored for client "<client>", server "<server>" in the <backend> backend. The server was not started.` | The entry is bound, and the store holds none of its secrets, as after a removal that stopped part way. The wrapper does not start a server without its credentials. The next line lists the pairs the store holds. | `npx secretless-ai mcp-unprotect` restores your configs from their backups, and `npx secretless-ai protect-mcp` protects them again. `npx secretless-ai mcp-status` lists the protected servers. |
| `The record of this start could not be written in <dir> (<reason>), so no secret was handed over. The server was not started.` | The wrapper could not append its line to `~/.secretless-ai/mcp-history.jsonl`, and it hands over no secret without one. | Make that file and its directory writable by your user. `npx secretless-ai mcp-status --history` then prints the starts recorded. |
| `Failed to start <program>: <reason>` | Every check passed and the secrets were read, and the server's own command could not be started, as with `ENOENT` when the program is not on the client's `PATH`. | Install the program, or put its directory on the `PATH` the client starts with. To name it by its full path instead, run `npx secretless-ai mcp-unprotect`, which restores the original config, change the command there, and run `npx secretless-ai protect-mcp`. A change made in the protected entry is a changed command, as in the row for `The command or arguments`: `protect-mcp` binds it again in a config in your home directory, and not in a project's `.mcp.json`. |

Two things are not a refusal. `secretless-mcp --help` and `secretless-mcp --version` print the usage and the wrapper's version, start no server and exit 0. A flag the wrapper does not know is ignored with `Warning: ignoring unknown flag --bogus.`, and the server starts.

## Project protection status

`npx secretless-ai status` says what stands between an AI tool and the credential files of the current project. It prints observations, each marked `✓` or `⚠`, and then one line with the verdict. A `⚠` row names the command to run after `→`. `status` exits 0 whatever the verdict: a script reads `summary.verdict` in `npx secretless-ai status --json`. It exits 1 when the project directory is missing or cannot be opened, and when the config names a backend this version does not support.

In a project holding a `.claude/` directory, after `npx secretless-ai init`, with the backend set to `local`:

```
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

In a project holding a `.cursor/` directory, after the same command, the last line is:

```
  Advisory only: instructions for Cursor, which nothing enforces (6 observations need attention)
```

In the tables below, `<n>` is a count. When it is 1 the noun after it is singular, as in `1 exposed secret not yet rotated`.

### The verdict

| Verdict | What it means, and what to run |
|---|---|
| `Protected` | Claude Code applies a guard hook or deny patterns in this project. A settings file runs the guard script, or the script is on disk and `.claude/settings.json` holds deny patterns, or `~/.claude/settings.json` holds a Secretless setup that reaches the project. It covers Claude Code only. A guard script that was edited still counts and has a `⚠` row of its own, so read those too. Nothing to run for the verdict itself. |
| `Protected by user-level settings in ~/.claude/settings.json` | The same, and the project has no setup of its own: the protection comes from the settings file in your home directory, so it does not reach a teammate who clones the project. `npx secretless-ai init` in the project gives it its own setup. |
| `Advisory only: instructions for <tools>, which nothing enforces` | Only instruction files were found. The tools named are asked not to read credential files, and nothing stops one that does. For a tool other than Claude Code this is as far as `init` goes. If you use Claude Code here, `mkdir -p .claude` and then `npx secretless-ai init` adds the hook and deny patterns, and the verdict becomes `Protected`. |
| `Ignore file only: .aiderignore for <tools>, which no hook enforces` | Aider is given a list of paths to leave out. Aider reads the list itself, no hook enforces it, and Secretless does not check that Aider applies it. If you use Claude Code here too, `mkdir -p .claude` and then `npx secretless-ai init` makes the verdict `Protected`. |
| ``Not enforced: the guard script is on disk and no settings file runs it. Run `secretless-ai init` to wire it`` | `.claude/hooks/secretless-guard.sh` is there, but Claude Code never runs it, `.claude/settings.json` holds no deny pattern, and no instruction or ignore file was found. Nothing guards the credential files. `npx secretless-ai init` adds the settings that run the script. |
| ``Not protected. Run `secretless-ai init` to install hooks.`` | Nothing Secretless sets up was found: no guard script, instruction file or ignore file, and no user-level settings that cover the project. Deny patterns in `.claude/settings.json` without the guard script are not counted. `npx secretless-ai init` sets up Claude Code, and any other tool it finds. |
| ``Not protected. Run `secretless-ai init` to configure <tools>. Hooks are installed for Claude Code only.`` | The same, in a project where the tools named were found and Claude Code was not. `npx secretless-ai init` writes the instruction or ignore file for each, and the verdict becomes `Advisory only` or `Ignore file only`. |
| ``Not protected. Fix the JSON in .claude/settings.json, then run `secretless-ai init`.`` | The project's settings file is not a JSON object, so what it applies is not known, and nothing else found is counted. Correct the file first, because `init` does not change one it cannot read, and then run `npx secretless-ai init`. |

What can follow the verdict on the same line:

| Ending | What it means, and what to run |
|---|---|
| `— Clean` | After `Protected`: no observation is marked `⚠`. Nothing to run. |
| `(<n> observations need attention)` | That many rows are marked `⚠`. They do not change the verdict before them. Run the command each row names, then `npx secretless-ai status` again. |
| `(<n> unblocked credentials need review)` | The project's files hold that many credentials. This takes the place of the count of `⚠` rows, so there can be more rows to read. `npx secretless-ai scan` names each file and line. |

`npx secretless-ai status --json` has the same answer in two fields:

| Field | What it means, and what to run |
|---|---|
| `"verdict": "protected-clean"` | In `summary`: the text output reads `Protected — Clean`, with no row marked `⚠`. Nothing to run. |
| `"verdict": "protected-warnings"` | In `summary`: something is set up, and at least one row is marked `⚠`. The text output reads `Protected`, `Ignore file only` or `Not enforced`, so read `enforcement` with it. `npx secretless-ai status` lists the rows. |
| `"verdict": "not-protected"` | In `summary`: the text output reads `Not protected` or `Advisory only`. `npx secretless-ai init` sets the project up; one set up through instruction files alone stays here. |
| `"enforcement": "hook"` | Claude Code applies the guard hook or deny patterns: the text output reads `Protected`. Nothing to run. |
| `"enforcement": "ignore-file"` | An ignore file is the strongest thing in place: the text output reads `Ignore file only`. Nothing to run for Aider, which has no hook. |
| `"enforcement": "advisory"` | Instruction files are the strongest thing in place: the text output reads `Advisory only`. Nothing to run for a tool other than Claude Code. |
| `"enforcement": "none"` | Nothing is enforced: the text output reads `Not protected` or `Not enforced`. Run `npx secretless-ai init`. |

### The Claude Code rows

These rows say what Claude Code runs in this project. In a project set up for another tool only, they describe what is not there for Claude Code, not a fault in that tool's setup, and the command after `→` then starts with `mkdir -p .claude`. Where a script lives in your home directory, the command is `npx secretless-ai init ~`.

| Row | What it means, and what to run |
|---|---|
| `✓ Claude Code hook installed (.claude/settings.json)`, `✓ Claude Code hook installed (.claude/settings.json — <n> deny patterns)` | The project's settings run the guard script, and the script is the one this version writes. The count is of the deny patterns in that file. Nothing to run. |
| `✓ Claude Code hook installed at user level (~/.claude/settings.json)`, `✓ Claude Code hook installed at user level (~/.claude/settings.json — <n> deny patterns)` | The settings in your home directory run a guard script that exists when Claude Code runs in this project, and it is the one this version writes. Nothing to run. |
| `✓ User-level deny patterns apply (~/.claude/settings.json — <n> deny patterns)` | The deny patterns in your home directory's settings apply in every project, this one included. The guard script those settings name does not run here. Nothing to run. |
| `⚠ Claude Code hook not installed` | No settings file runs the guard script here, and the script is not in the project. Run `npx secretless-ai init`. |
| `⚠ Claude Code hook not installed in this project (~/.claude/settings.json expects it here)` | The settings in your home directory run a guard script from each project's own `.claude/hooks/`, and this project has none. Run `npx secretless-ai init` in the project. |
| `⚠ Claude Code guard script not run: .claude/settings.json does not run it`, `⚠ Claude Code guard script not run: .claude/settings.json does not run it; <n> deny patterns apply` | The script is on disk and Claude Code never calls it. Deny patterns, where the row counts them, still apply. `npx secretless-ai init` adds the entry that runs it. |
| `⚠ Claude Code guard script differs from the one secretless-ai <version> writes: <file>` | The script Claude Code runs was edited, or another version wrote it, so it may allow what this version refuses. `npx secretless-ai init` writes it again and keeps a copy of the old one; for a script in your home directory it is `npx secretless-ai init ~`. |
| `⚠ Claude Code guard script could not be compared: <reason>` | Whether the script is the one this version writes is not known, for the reason given, such as a `.secretless-rules.yaml` that cannot be loaded. Resolve what the reason names, then run `npx secretless-ai init`, or `npx secretless-ai init ~` for a script in your home directory. |
| `⚠ .claude/settings.json does not parse — deny patterns and hook wiring cannot be read` | The project's settings file is not a JSON object, so the verdict is `Not protected`. The command in the row prints where the JSON breaks. Correct it, then run `npx secretless-ai init`. |
| `⚠ .claude/settings.json repeats "<key>", so only the last copy is in effect — the deny patterns cannot be read as configured` | A key is in the file twice, and Claude Code keeps the last one, so deny patterns in the first are lost. Merge the two by hand, then run `npx secretless-ai status` again. |
| `⚠ .claude/settings.json keys could not be checked for collisions: <reason> — the deny patterns cannot be read as configured` | The check for a repeated key did not run, for the reason given, so the deny patterns are not counted. Resolve what the reason names, then run `npx secretless-ai status` again. |
| `⚠ ~/.claude/settings.json does not parse — user-level deny patterns and hooks cannot be read` | The settings file in your home directory is not a JSON object, so nothing in it counts for this project. The command in the row prints where the JSON breaks. Correct it, then run `npx secretless-ai status` again. |
| `⚠ ~/.claude/settings.json repeats "<key>", so only the last copy is in effect — the user-level deny patterns cannot be read as configured` | A key is in your home directory's settings twice, and only the last one is in effect. Merge the two by hand, then run `npx secretless-ai status` again. |
| `⚠ ~/.claude/settings.json keys could not be checked for collisions: <reason> — the user-level deny patterns cannot be read as configured` | The check for a repeated key did not run on your home directory's settings, for the reason given. Resolve what the reason names, then run `npx secretless-ai status` again. |
| `✓ Output check hook installed (PostToolUse)`, `✓ Output check hook installed at user level (~/.claude/settings.json, PostToolUse)` | After each command Claude Code runs, a script looks for credentials in what it printed and warns about them. It is the one this version writes. Nothing to run. |
| `⚠ Output check hook not installed` | No settings file runs that script here, so a credential a command prints is not pointed out. Run `npx secretless-ai init`. |
| `⚠ Output check hook differs from the one secretless-ai <version> writes (its credential patterns may be out of date): <file>` | The script was edited, or another version wrote it, and it may miss credentials this version knows. `npx secretless-ai init` writes it again; for a script in your home directory it is `npx secretless-ai init ~`. |
| `⚠ Output check hook could not be compared: <reason>` | Whether the script is the one this version writes is not known, for the reason given. Resolve what the reason names, then run `npx secretless-ai init`, or `npx secretless-ai init ~` for a script in your home directory. |
| `✓ Stop hook installed (transcript redaction)`, `✓ Stop hook installed at user level (~/.claude/settings.json, transcript redaction)` | When Claude Code finishes a response, credentials in the latest saved transcripts are redacted. Nothing to run. |
| `⚠ Stop hook not installed (transcripts unredacted)` | No settings file runs that redaction, so a credential stays in a saved transcript until you run `clean` or the watcher redacts it. Run `npx secretless-ai init`. |
| `⚠ Stop hook installed, target missing (transcripts unredacted)` | The hook names a copy of Secretless, or of Node.js, that is gone, so it redacts nothing. The path is on the line under the row. `npx secretless-ai init` writes the hook for the copy that runs then. |
| `⚠ Stop hook installed at user level (~/.claude/settings.json), target missing (transcripts unredacted)` | The same, for the hook in your home directory's settings. Run `npx secretless-ai init ~`. |
| `✓ Prompt check installed (a credential in a prompt is refused before it is sent)`, `✓ Prompt check installed at user level (~/.claude/settings.json, a credential in a prompt is refused before it is sent)` | Claude Code runs each prompt through a check, and one that holds a credential is not sent. Nothing to run. |
| `⚠ Prompt check not installed (a credential in a prompt is sent, then redacted)`, `⚠ Prompt check not installed (a credential in a prompt is sent and is not redacted)` | No settings file runs that check, so a credential typed in a prompt is sent. The words in brackets say what happens to the saved transcript: the Stop hook or the watcher redacts it, or nothing does. Run `npx secretless-ai init`. |
| `⚠ Prompt check installed, target missing (a credential in a prompt is sent, then redacted)`, `⚠ Prompt check installed, target missing (a credential in a prompt is sent and is not redacted)` | The check names a copy of Secretless, or of Node.js, that is gone, so it refuses nothing. The path is on the line under the row. `npx secretless-ai init` writes the check for the copy that runs then. |
| `⚠ Prompt check installed at user level (~/.claude/settings.json), target missing (a credential in a prompt is sent, then redacted)`, `⚠ Prompt check installed at user level (~/.claude/settings.json), target missing (a credential in a prompt is sent and is not redacted)` | The same, for the check in your home directory's settings. Run `npx secretless-ai init ~`. |

### The rows for other tools and the project's files

| Row | What it means, and what to run |
|---|---|
| `✓ Tool instructions: <tools> (advisory, not enforced)` | The instruction file of each tool named carries the Secretless block. It is a request to the tool, and nothing checks that it is followed. Claude Code is listed here too, beside its hook. Nothing to run. |
| `✓ Ignore file: <tools> (.aiderignore, no hook enforces it)` | `.aiderignore` carries the Secretless block, and Aider reads it to leave those paths out. Nothing to run. |
| `✓ No credentials detected in scanned files` | The scan of the project found none in the files it reads. It does not read every file: [What a directory scan opens](scanning.md#what-a-directory-scan-opens) names them. Nothing to run. |
| `⚠ <n> credentials detected in project files` | The project's files hold credentials an AI tool could read. `npx secretless-ai scan` names each file and line. |

### The rows for the secret store

| Row | What it means, and what to run |
|---|---|
| `⚠ backend: <name> (unsupported by <version>)`, `secret store not read: backend <name> is not supported by this version; every secret command refuses it` | `~/.secretless-ai/config.json` names a backend this version does not have. The second text is on the line under the row, and `status` exits 1. Install a version that has the backend, or run `npx secretless-ai backend set local` to use the encrypted file on this machine. |
| `✓ GCP project <project> (named by <source>)`, `✓ GCP project <project> (from <source>)` | With the `gcp-sm` backend: the Google Cloud project secrets are read from, and what named it. `named by` is a `.secretless` file of the repository; `from` is a setting of this machine. Nothing to run. |
| `⚠ GCP project not set — gcp-sm cannot resolve any name` | With the `gcp-sm` backend: no project is named anywhere, so no secret can be read. Add `gcp.projectId: <project-id>` to `.secretless`, then run `npx secretless-ai status` again. |
| `⚠ <file> line <n>: <reason>` | With the `gcp-sm` backend: the `gcp.projectId` line of that `.secretless` file cannot be used, for the reason given, and no other project is used in its place. Correct the line, then run `npx secretless-ai status` again. |
| `⚠ <file> could not be read, so the GCP project it may name is unknown (<reason>)` | With the `gcp-sm` backend: that `.secretless` file is there and could not be opened. Make it readable by your user, then run `npx secretless-ai status` again. |
| `✓ Biometric session warm (expires <time>)` | With the OS keychain or 1Password: you confirmed it is you a short time ago, and the row says how long that lasts. Nothing to run. |
| `⚠ Biometric session expired (last auth <time>)` | That time ran out, so the next command that reads a secret can ask you again. `npx secretless-ai warm` asks now. |
| `⚠ Biometric session not initialized` | No such confirmation is on record. `npx secretless-ai warm` asks for one. |
| `⚠ Exposed-secret records could not be read` | The file that records exposed secrets cannot be used, so whether one still needs a new value is not known. `npx secretless-ai secret list --needs-rotation` names the file and the reason. |
| `⚠ <n> exposed secrets not yet rotated` | That many stored secrets were recorded as exposed and have not been given a new value since. `npx secretless-ai secret list --needs-rotation` names them. |

### The rows for this machine

These rows are the same in every project. The transcripts are the ones Claude Code saves in your home directory. `status` reads the three most recent only.

| Row | What it means, and what to run |
|---|---|
| `✓ Transcript watcher running`, `✓ Transcript watcher running (watching <dirs>)` | A background process redacts credentials in saved transcripts as they are written, in the directories named. Nothing to run. |
| `⚠ Transcript watcher not running` | No such process runs. The Stop hook, where it is installed, still redacts after each response. `npx secretless-ai watch install` starts the watcher. |
| `✓ Transcripts clean (<n> files scanned)` | Every saved transcript was read, and none holds a credential. Nothing to run. |
| `✓ No credentials in the <n> most recent transcripts (<n> found; the rest were not read)`, `✓ No credentials in the <n> recent transcripts that were read (<n> found; the rest were not read)` | The transcripts read hold no credential, and there are more that were not read. `npx secretless-ai clean --dry-run` reads them all and changes none. |
| `✓ No credentials in the <n> recent transcripts that were read` | The transcripts read hold no credential, and another path could not be read, which has a row of its own. Nothing to run for this row. |
| `⚠ <n> credentials in the <n> most recent transcripts`, `⚠ <n> credentials in the <n> recent transcripts that were read` | The transcripts read hold that many credentials. `npx secretless-ai clean` redacts them in every transcript. A redacted key was still exposed, so replace it at its provider. |
| `⚠ <n> transcript paths were not read, so not known to be clean` | That many transcript files or directories could not be opened, or are symbolic links, which are not followed. `npx secretless-ai clean --dry-run` names each one and why. |
| `⚠ <file>: <n> plaintext credential lines (lines <lines>)`, `⚠ <file>: <n> plaintext credential lines (lines <lines> and <n> more)` | A git credentials file in your home directory holds hosting tokens in plain text, on the lines given. `npx secretless-ai doctor` prints how to check it and how to move each token. |
| `⚠ <file>: <n> plaintext passwords (lines <lines>)`, `⚠ <file>: <n> plaintext passwords (lines <lines> and <n> more)` | The same for a `.netrc` file, which holds a password on each line given. `npx secretless-ai doctor` prints the steps. |
| `⚠ <file>: not read (<reason>)` | One of those files is there and could not be read, so whether it holds a credential is not known. `npx secretless-ai doctor` prints how to look at it. |
| `⚠ <setting>=store: git saves credentials in plaintext`, `⚠ <setting>=store in <file>: git saves credentials in plaintext` | A git setting makes git write each credential it uses to a plain text file. `npx secretless-ai doctor` prints how to remove the setting. |
| `✓ Broker running (PID <pid>, <time>)` | The broker, which hands secrets to programs by policy, is running, and the row says for how long. Nothing to run. |
| `⚠ Broker daemon not running` | The broker is installed to start at login on this Mac and is not running now. Run `npx secretless-ai broker start`. |
| `⚠ Broker daemon not installed` | The broker is not running and is not set to start at login. It is optional, and the verdict before the count does not depend on it. `npx secretless-ai install` sets it up on macOS; on another system `npx secretless-ai broker start` starts it. |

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

Each file is `new`, `changed`, `unchanged` or `removed`. Every file of a skill's directory is listed, those of a `.git` directory in it too, since a skill can run the files beside its `SKILL.md`. The locations are one table, [`src/assistants.ts`](https://github.com/opena2a-org/secretless-ai/blob/main/src/assistants.ts), which also names the MCP configs `protect-mcp` reads.

The command reads files to hash them and writes the hashes to `~/.secretless-ai/instruction-files.json`, which the next listing is compared with. It sends no path, name or hash. Not listed: files another file imports, instruction files in the project's subdirectories, skills an installed plugin or an app's own settings add, and Aider's files, which its config names one by one.

## Exit codes of the MCP and inventory commands

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `mcp-status` | the status was printed, whatever it shows | the config names a backend this version does not support | |
| `mcp-status --history` | the record was printed, or there is none | a part of the record could not be read | |
| `mcp-pin` | every server named is pinned | no server has the name, one cannot be pinned, or a config or the pins file could not be read | no server was named |
| `inventory` | every file found was hashed and the listing recorded, whether or not one changed | a file or directory could not be read, or the last listing could not be read or replaced | an argument it does not take |
| `secretless-mcp` | the server's own exit code | the server was not started | its arguments name no server or command, or a backend it does not take |

To gate on a changed instruction file, read `summary.changed` in `inventory --json`.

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
- `warm --ttl <duration>` sets the session TTL, as `300`, `5m`, `1h` or `1d`. A session lasts 8 hours at most, so a longer `--ttl` is cut to 8 hours: `warm --ttl 1d` prints `--ttl 1d is more than a session may last: cut to 8 hours.` and the session ends 8 hours later. The line is printed by a run that starts a session; a run on a session that is warm already starts none and does not print it.
- `warm --no-broker` skips auto-starting the broker daemon.
- `warm` reads every stored secret into the encrypted cache, so the session that follows asks the store for nothing, and says how that went on its `Cache:` line. `3 secrets preloaded` is the count the store answered for. `nothing stored (the store answered and holds no entry)` is an empty store. `NOT preloaded:` is followed by the first line of the store's own reason, and the command exits 1 after it has printed the session and the broker lines: the session is warm, and the first read of a secret would meet the same refusal. Under the report it prints what the store said next, which for the macOS Keychain is the cause and the `security unlock-keychain` command. Where the store answered for `secret/` and refused `mcp/`, or the other way round, the line gives both counts, as `2 secrets preloaded, 1 NOT preloaded:`, a `Not read:` line names the entries, and the exit code is 1; where the store cannot name them, the line says `not preloaded: all under mcp/`. A store that answers a read with some entries left out, as Vault does for a token that may list a key and not read it, is reported the same way, with those entries on the `Not read:` line and its reason for the first; when it answers for none, the line is `NOT preloaded:`. The `local` backend, chosen with `backend set local`, needs no preload and prints `no preload needed (the local backend asks for no prompt)`, exit 0. With no backend configured the store is the OS keychain where there is one, and it is preloaded and reported as the keychain backend is. Run on a session that is warm already, `warm` prints `Session is already warm.` and its expiry, authenticates nothing and starts no broker, and still runs the preload and prints the `Cache:` line, with exit 1 for a refusal: what the cache holds is served from it, so the store is asked only for what an earlier run could not read. That run opens the store only for a session that is warm by the TTL it was authenticated with, and it writes no cache TTL. `--ttl` on such a run changes which session this command calls already warm, as before, and nothing else: on a session whose own TTL has ended, `warm --ttl 30d` prints `Session is already warm.` and `Cache:        not preloaded: the session's own TTL has ended, so no store was opened`, reads nothing and exits 0. `warm` without `--ttl` authenticates again there, and preloads. On a Mac with Touch ID, in a remote shell, no prompt can be shown: `warm` starts no session there and reads nothing unless the session is warm already, and [Over SSH on macOS](troubleshooting.md#over-ssh-on-macos) shows what it prints.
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
