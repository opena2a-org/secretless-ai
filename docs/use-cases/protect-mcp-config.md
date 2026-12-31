# Protect an MCP config: move a plaintext key out, check it, undo it

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source))

An MCP client config often holds an API key in plain text, in the `env` of a server entry. `protect-mcp` moves that value into your storage backend and rewrites the entry so the server starts through the Secretless wrapper, which hands the key to the server when the client starts it. `mcp-status` shows which servers are protected, and `mcp-unprotect` puts the original file back. [Commands: MCP server protection](../commands.md#mcp-server-protection) lists the commands, and [Secure MCP configs](secure-mcp-configs.md) covers every client path and rule. This page runs them once, end to end, and shows what each one printed.

Every output block below is the real output of the source build at version 0.23.1, trimmed where long. The run used a new temporary home directory and a new temporary project, so no real MCP config, shell profile or keychain entry was read or changed. The temporary home is shown as `<HOME>`, the repository as `<repo>`, and the path of the `node` binary as `<node>`. A source build names itself that way when it prints a command. An installed package prints its own command instead.

## 1. Make a throwaway home and a sample config

Run these from the root of the repository, after `npm run build`. `sl` is a shell function that runs the built CLI with the throwaway home in place of yours. `SECRETLESS_OS_KEYCHAIN=off` keeps it away from the OS keychain, and `OPENA2A_TELEMETRY=off` turns telemetry off for the run:

```bash
export REPO="$PWD"
export SANDBOX="$(mktemp -d)"
mkdir -p "$SANDBOX/app" "$SANDBOX/.cursor"
sl() { (cd "$SANDBOX/app" && HOME="$SANDBOX" SECRETLESS_OS_KEYCHAIN=off OPENA2A_TELEMETRY=off node "$REPO/dist/cli.js" "$@"); }
```

Write a Cursor config with one server, `weather`, that holds a key and a region. The key here is made up at run time from random bytes, so no real key is written anywhere:

```bash
node -e '
const fs = require("fs");
const key = "wx" + "-" + require("crypto").randomBytes(16).toString("hex");
const config = { mcpServers: { weather: {
  command: "npx", args: ["-y", "weather-mcp-server"],
  env: { WEATHER_API_KEY: key, WEATHER_REGION: "eu-west" } } } };
fs.writeFileSync(process.argv[1], JSON.stringify(config, null, 2) + "\n");
' "$SANDBOX/.cursor/mcp.json"
```

The file now holds the key in plain text:

```json
{
  "mcpServers": {
    "weather": {
      "command": "npx",
      "args": [
        "-y",
        "weather-mcp-server"
      ],
      "env": {
        "WEATHER_API_KEY": "<your key>",
        "WEATHER_REGION": "eu-west"
      }
    }
  }
}
```

`mcp-status` lists the server as exposed:

```bash
sl mcp-status
```

```
  Secretless MCP Status

  Backend: keychain-macos

  cursor (<HOME>/.cursor/mcp.json)
    ! weather: EXPOSED (1 plaintext secret(s))

  Run `'<node>' '<repo>/dist/cli.js' protect-mcp` to encrypt exposed secrets.
```

On your own machine you skip this step: your client's config is already where `protect-mcp` looks, and the commands below are `npx secretless-ai mcp-status`, `npx secretless-ai protect-mcp` and `npx secretless-ai mcp-unprotect`.

## 2. Choose where the key goes

`Backend: keychain-macos` above is the default on macOS: with no backend configured, secrets go to the OS keychain where one is available. The throwaway home turned the keychain off, so a `protect-mcp` run at this point moves nothing (output trimmed):

```
  Secretless MCP Protection

  This step stores secrets in the macOS Keychain. No terminal is attached, so the run stops if the macOS Keychain does not answer within 0.5s.
  A run with no one to answer can store elsewhere: --backend 1password, --backend vault or --backend gcp-sm, or `'<node>' '<repo>/dist/cli.js' backend set local` first for the encrypted file.

  Scanned 1 client(s)

  No plaintext secrets were encrypted.

  cursor (<HOME>/.cursor/mcp.json)
    ? weather: secrets not moved: the binding could not be stored (/usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.); run `'<node>' '<repo>/dist/cli.js' protect-mcp` again once the store accepts writes

  1 server(s) have secrets in plaintext in their env that were not encrypted.
```

The config file is left as it was. So this run takes the line's own advice and selects the encrypted local file. On your own machine, keep the keychain or choose another backend, as [Storage backends](storage-backends.md) shows.

```bash
sl backend set local
```

```
  Backend set to: local

  Run `npx secretless-ai protect-mcp` to re-protect MCP servers with the new backend.
  Or use `npx secretless-ai migrate --from keychain --to local` to migrate existing secrets.
```

## 3. Protect the config

```bash
sl protect-mcp
```

```
  Secretless MCP Protection

  Scanned 1 client(s)

  + cursor/weather
      WEATHER_API_KEY (encrypted)

  1 secret(s) encrypted across 1 server(s).

  1 server(s) cannot be pinned, and start without a check of their program:
    * cursor/weather
        npx is given weather-mcp-server with no version, so each start can run another release

  Protected servers start as before.
  Run `'<node>' '<repo>/dist/cli.js' mcp-status` to check status anytime.
  Run `'<node>' '<repo>/dist/cli.js' mcp-unprotect` to restore originals.
```

`WEATHER_API_KEY` was moved. `WEATHER_REGION` is not a secret, so it stays in the file. The config names `weather-mcp-server` with no version, so there is no one program to pin the server to: [The program a server is pinned to](../commands.md#the-program-a-server-is-pinned-to) says what can be pinned.

## 4. Check the config file

```bash
cat "$SANDBOX/.cursor/mcp.json"
```

```json
{
  "mcpServers": {
    "weather": {
      "command": "<repo>/dist/mcp-wrapper.js",
      "args": [
        "--server",
        "weather",
        "--client",
        "cursor",
        "--binding",
        "<binding id>",
        "--",
        "npx",
        "-y",
        "weather-mcp-server"
      ],
      "env": {
        "WEATHER_REGION": "eu-west"
      }
    }
  }
}
```

The key is gone from the file. The entry's command is now the wrapper. `--server` and `--client` name the stored secrets it reads, `--binding` ties them to this entry, and the server's own command follows `--`. A search for the key's name finds nothing:

```bash
grep -c WEATHER_API_KEY "$SANDBOX/.cursor/mcp.json"
```

```
0
```

In this run, a search of the whole throwaway home for the key's value found it in no file: the stored value and the backup of the original file under `~/.secretless-ai` are both encrypted.

## 5. Check the status

```bash
sl mcp-status
```

```
  Secretless MCP Status

  Backend: local

  cursor (<HOME>/.cursor/mcp.json)
    + weather: protected and bound
        program cannot be pinned: npx is given weather-mcp-server with no version, so each start can run another release

  All protected servers use the local backend for secret storage.
```

`protected and bound` means the entry runs through the wrapper, no secret is left in its `env`, and the stored secret is bound to this entry and the command it starts. [Secure MCP configs: Step 3](secure-mcp-configs.md#step-3-check-mcp-status) lists the other states.

### A source build: the wrapper is not executable

The config names `<repo>/dist/mcp-wrapper.js` as the command the client runs. `npm run build` does not mark that file executable, and `protect-mcp` does not either:

```bash
ls -l dist/mcp-wrapper.js
```

```
-rw-r--r--  1 you  staff  22557 Dec 10 06:54 dist/mcp-wrapper.js
```

So a client that starts the protected entry from a source build is refused by the operating system, and the server does not start. Run as the config names it, the shell printed `permission denied: <repo>/dist/mcp-wrapper.js` and exit code 126. This run did not check a published install.

Started through `node`, the wrapper works. A second throwaway config, protected the same way, pointed `weather` at a stand-in server, `server.js`. The stand-in prints whether `WEATHER_API_KEY` is set and how long it is, never its value:

```bash
node "$REPO/dist/mcp-wrapper.js" --server weather --client cursor --binding <binding id> -- node "$SANDBOX/server.js"
```

```
WEATHER_API_KEY is set (40 characters)
```

With other arguments after `--`, the same stored secret is refused, and nothing is started (exit code 1):

```
secretless-mcp: The command or arguments in the config entry for client "cursor", server "weather" are not the ones its stored secrets were bound to, so no secret was read. The server was not started.
secretless-mcp: Run ''<node>' '<repo>/dist/cli.js' mcp-status' to see which config entries are bound, then ''<node>' '<repo>/dist/cli.js' protect-mcp' to bind the entries it protected.
```

## 6. Undo the protection

```bash
sl mcp-unprotect
```

```
  Secretless MCP Unprotect

  + Restored: <HOME>/.cursor/mcp.json
  - Deleted from the store: cursor/weather (1 name(s); the restored file holds the same values)

  Restored 1 config(s) to original state.
```

The file is back as it was in step 1, the key in plain text included, and the stored copy is deleted. `mcp-status` lists the server as `! weather: EXPOSED (1 plaintext secret(s))` again. `mcp-unprotect` writes back the whole file, so a change made to it after `protect-mcp` rewrote it is undone as well.

When you are done, remove the throwaway home with `rm -rf "$SANDBOX"`.

## When there is nothing to protect, or the tool refuses

**Run it again after it worked.** A second `protect-mcp` over the protected config:

```
  Secretless MCP Protection

  Scanned 1 client(s)

  No plaintext secrets found in MCP configs. Already clean.
```

**No config at all.** In a home and a project with no MCP config, `protect-mcp` and `mcp-status` list every path they looked in (`mcp-status` names the backend first):

```
  Secretless MCP Protection

  Looked in:
    ~/Library/Application Support/Claude/claude_desktop_config.json
    ~/.config/Claude/claude_desktop_config.json
    ~/.cursor/mcp.json
    ~/.claude.json
    ~/.claude/settings.json
    ~/.claude/settings.local.json
    ~/.vscode/mcp.json
    ~/.windsurf/mcp.json
    .mcp.json
    .cursor/mcp.json
    .vscode/mcp.json
    .windsurf/mcp.json
    mcp.json

  No MCP configurations found.
```

`mcp-unprotect` with nothing to restore prints `No backups found to restore.`

**A server name the store refuses.** The store takes a name of `A-Z`, `a-z`, `0-9`, `-` and `_` that is not empty and does not begin with `-`. With the server named `my.server`:

```
  Secretless MCP Protection

  Scanned 1 client(s)

  No plaintext secrets were encrypted.

  cursor (<HOME>/.cursor/mcp.json)
    ? my.server: not protected: the store refuses its name, since it holds a character other than A-Z, a-z, 0-9, - or _

  1 server(s) were not protected, so their secrets are still in plaintext.
  The store takes a server name that is not empty, holds only A-Z, a-z, 0-9, - and _, and does not begin with -.
  Rename each server listed above, then run `'<node>' '<repo>/dist/cli.js' protect-mcp` again.
```

The key stays in the file, and `mcp-status` still lists `! my.server: EXPOSED (1 plaintext secret(s))`. [Secure MCP configs](secure-mcp-configs.md#where-mcp-credentials-live) lists the other cases `protect-mcp` leaves as they are, such as two servers of one client with the same name.

**Exit code.** In every case on this page, the refusals included, `protect-mcp` exited 0. Read its output, or run `mcp-status`, to know whether a key was moved.

## What this does not cover

- **Project-level configs other than `.mcp.json`.** `protect-mcp` rewrites `.mcp.json` in the project, and lists `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp.json` and `mcp.json` there as not checked, because the wrapper path it writes belongs to one machine. `mcp-status` shows their servers.
- **Values that are not secrets, or not literal.** Non-secret names such as URLs and regions stay in the file. An empty value, a whole-value expansion the client fills in (`${NAME}`, `${env:NAME}`, `${input:ID}`) and a placeholder are not counted and stay too.
- **A key added later.** A secret added to the `env` of a protected server lists it as `EXPOSED` again. Run `protect-mcp` again to move it.
- **Other copies of the key.** `protect-mcp` moves the value out of this file. It does not change the key itself. When it cannot move a value, it says to move the value out of its file and rotate it.
- **Other machines.** The keychain and the encrypted local file belong to this machine. Each developer protects the configs on their own machine, as [Team setup](team-setup.md) describes.
- **`verify`.** `verify` reads the project-level MCP configs only. It does not read a config in your home directory: `mcp-status` does.

## Next steps

- [Secure MCP configs](secure-mcp-configs.md): every client path, the binding rules, and the other backends
- [Storage backends](storage-backends.md): choose where the moved keys are stored
- [Protect my credentials](protect-my-credentials.md): block AI tools from reading the other credential files in a project
