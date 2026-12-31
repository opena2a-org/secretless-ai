# Commands

The scan command, MCP server protection, the listing of skills and instruction files, the flags for triaging findings, exit codes, what a command started by `run --only` finds in its environment, the flags of the other commands, and running Secretless through `opena2a-cli`. Commands for stored secrets are in [Store and use secrets](managing-secrets.md).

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
