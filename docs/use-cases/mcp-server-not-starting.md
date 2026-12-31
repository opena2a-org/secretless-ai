# An MCP server will not start after its config was protected: each message and its fix

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, a config protected with `protect-mcp` ([Protect an MCP config, check it, undo it](protect-mcp-config.md)), a source build of this repository to reproduce the cases ([Install: From source](../install.md#from-source))

After `protect-mcp`, an MCP config entry no longer starts the server itself. It starts the Secretless wrapper, and the wrapper reads the stored secrets and then starts the server's own command, the part after `--`. When the wrapper cannot do that, it prints why on standard error and exits. Your AI tool usually shows only that the server failed, or that it has no tools, and hides what the wrapper printed. This page shows how to run the entry's command by hand to see the message, then gives each message we could produce, what it means, the command that fixes it and the command that confirms the fix.

Every output block below is the real output of the source build at version 0.23.1. Each case was run in a new temporary home directory with `SECRETLESS_OS_KEYCHAIN=off`, so no real MCP config, keychain entry or store was read or changed. The temporary home is shown as `<HOME>`, the repository as `<repo>`, the path of the `node` binary as `<node>` and the binding id `protect-mcp` wrote as `<binding id>`. A source build names itself as `'<node>' '<repo>/dist/cli.js'` when it prints a command. An installed package prints its own command instead.

## 1. Run the entry's command by hand

Your config file holds the command the AI tool runs. This shell function prints that command as one line you can run in a terminal, with the entry's `env` values in front of it. It reads the `mcpServers` object at the top of the file, as a Cursor config has it. For a config laid out another way, copy `command` and `args` by hand:

```bash
mcp_cmd() {
  node -e '
const [file, name] = process.argv.slice(1);
const e = JSON.parse(require("fs").readFileSync(file, "utf8")).mcpServers[name];
const q = s => "\x27" + String(s).split("\x27").join("\x27\\\x27\x27") + "\x27";
const env = Object.entries(e.env || {}).map(([k, v]) => k + "=" + q(v));
console.log([...env, ...[e.command, ...(e.args || [])].map(q)].join(" "));
' "$1" "$2"
}
```

Then print the command of one server and run it. Here the config is Cursor's and the server is `weather`:

```bash
CMD="$(mcp_cmd ~/.cursor/mcp.json weather)"
echo "$CMD"
eval "$CMD"; echo "exit code: $?"
```

```
WEATHER_REGION='eu-west' '<repo>/dist/mcp-wrapper.js' '--server' 'weather' '--client' 'cursor' '--binding' '<binding id>' '--' 'node' '<HOME>/server.js'
```

After `protect-mcp`, the entry's `env` holds only the values that are not secrets, such as `WEATHER_REGION` here. If an entry still holds a key in its `env`, `echo "$CMD"` prints it: do not paste that line anywhere.

When the wrapper starts the server, what follows is the server's own output, and the exit code is the server's. When it fails before that, the wrapper prints lines that begin `secretless-mcp:` and exits 1, or the shell refuses the command and prints its own line. Find that message in the sections below.

Run it in a terminal as the account your AI tool runs under. The client starts the command with its own `HOME`, `USER` and `PATH`. Three of the cases below came from a `HOME`, a `USER` or a `PATH` other than the one `protect-mcp` ran with.

## 2. The throwaway setup used for each case

To produce the cases yourself without touching your own config, make a throwaway home as [Protect an MCP config](protect-mcp-config.md#1-make-a-throwaway-home-and-a-sample-config) does, from the root of the repository after `npm run build`:

```bash
export REPO="$PWD"
export SANDBOX="$(mktemp -d)"
mkdir -p "$SANDBOX/app" "$SANDBOX/.cursor"
sl() { (cd "$SANDBOX/app" && HOME="$SANDBOX" SECRETLESS_OS_KEYCHAIN=off OPENA2A_TELEMETRY=off node "$REPO/dist/cli.js" "$@"); }
```

The server is a stand-in, `server.js`, that prints whether `WEATHER_API_KEY` is set and how long it is, never its value:

```bash
cat > "$SANDBOX/server.js" <<'EOF'
const v = process.env.WEATHER_API_KEY;
console.log(v ? `WEATHER_API_KEY is set (${v.length} characters)` : 'WEATHER_API_KEY is not set');
EOF
```

The config gives `weather` the command `node "$SANDBOX/server.js"` and a key made up at run time from random bytes, so no real key is written anywhere:

```bash
node -e '
const fs = require("fs");
const key = "wx" + "-" + require("crypto").randomBytes(16).toString("hex");
const config = { mcpServers: { weather: {
  command: "node", args: [process.argv[2]],
  env: { WEATHER_API_KEY: key, WEATHER_REGION: "eu-west" } } } };
fs.writeFileSync(process.argv[1], JSON.stringify(config, null, 2) + "\n");
' "$SANDBOX/.cursor/mcp.json" "$SANDBOX/server.js"
sl backend set local
sl protect-mcp
```

`try_entry` runs the protected entry's command as the client would, under the throwaway home or under the home you give it:

```bash
try_entry() {
  (export HOME="${1:-$SANDBOX}" SECRETLESS_OS_KEYCHAIN=off OPENA2A_TELEMETRY=off
   CMD="$(mcp_cmd "$SANDBOX/.cursor/mcp.json" weather)"
   eval "$CMD"; echo "exit code: $?")
}
```

When it works, the stand-in prints one line and exits:

```
WEATHER_API_KEY is set (35 characters)
exit code: 0
```

Each case below started from a new throwaway home set up this way. When you are done, remove it with `rm -rf "$SANDBOX"`.

## permission denied: the wrapper is not executable

```
(eval):1: permission denied: <repo>/dist/mcp-wrapper.js
exit code: 126
```

In bash the line is `bash: <repo>/dist/mcp-wrapper.js: Permission denied`, with the same exit code 126.

**What it means.** The config names `<repo>/dist/mcp-wrapper.js` as the command, and the operating system refused to run it. `npm run build` does not mark that file executable, and `protect-mcp` does not either. This is a source build only. This run did not check a published install. The wrapper never started, so it printed nothing of its own.

**Fix.**

```bash
chmod +x "$REPO/dist/mcp-wrapper.js"
```

**Confirm.** `ls -l "$REPO/dist/mcp-wrapper.js"` shows `-rwxr-xr-x`, and `try_entry` prints `WEATHER_API_KEY is set (35 characters)` and `exit code: 0`.

## Vault directory not found

```
secretless-mcp: Vault directory not found: <other HOME>/.secretless-ai/mcp-vault
secretless-mcp: Run ''<node>' '<repo>/dist/cli.js' protect-mcp' to set up MCP secret protection.
exit code: 1
```

**What it means.** The backend is the encrypted local file, and the wrapper looked for it under the `HOME` it was started with, which has no `.secretless-ai/mcp-vault`. Two runs printed this:

- **Started under another home.** `try_entry "$(mktemp -d)"` started the entry with an empty home in place of the one `protect-mcp` ran under. The path in the message is the other home's.
- **The store was deleted.** After `rm -rf "$SANDBOX/.secretless-ai/mcp-vault"`, `try_entry` printed the same lines with `<HOME>` in the path. `sl mcp-status` then lists `? weather: protected, not bound, so the wrapper does not start it`.

**Fix when the path names another home.** Start the client, and so the entry, under the home `protect-mcp` ran under. In the throwaway setup that is `try_entry` with no argument. On your own machine, compare the path in the message with `echo "$HOME"` in the terminal where `protect-mcp` worked.

**Fix when the store was deleted.** The stored key is gone with it. Put the config back from the backup `protect-mcp` kept, then protect it again:

```bash
sl mcp-unprotect
sl protect-mcp
```

```
  Secretless MCP Unprotect

  + Restored: <HOME>/.cursor/mcp.json

  Restored 1 config(s) to original state.
```

`protect-mcp` then prints `+ cursor/weather` and `WEATHER_API_KEY (encrypted)` as on the first run.

**Confirm.** `try_entry` prints `WEATHER_API_KEY is set (35 characters)` and `exit code: 0`, and `sl mcp-status` lists `+ weather: protected and bound`.

## No binding is stored in the local backend

```
secretless-mcp: No binding for client "cursor", server "weather" is stored in the local backend, so no secret was read. The server was not started.
secretless-mcp: The local backend holds no MCP server secrets.
secretless-mcp: Run ''<node>' '<repo>/dist/cli.js' mcp-status' to see which config entries are bound, then ''<node>' '<repo>/dist/cli.js' protect-mcp' to bind the entries it protected.
exit code: 1
```

**What it means.** The store's directory is there, but the store file in it is not: this run deleted `$SANDBOX/.secretless-ai/mcp-vault/secrets.enc`. The stored key and the binding for the entry went with it. `sl mcp-status` lists `? weather: protected, not bound, so the wrapper does not start it`.

The message suggests `protect-mcp`. Run alone, it binds the entry again (`+ weather: bound`) but cannot bring back a key that is no longer stored, and the next start prints a different refusal:

```
secretless-mcp: No secrets are stored for client "cursor", server "weather" in the local backend. The server was not started.
secretless-mcp: The local backend holds no MCP server secrets.
secretless-mcp: Run ''<node>' '<repo>/dist/cli.js' mcp-unprotect' to restore your MCP configs from their backups, then ''<node>' '<repo>/dist/cli.js' protect-mcp' to protect them again. Run ''<node>' '<repo>/dist/cli.js' mcp-status' to list the protected servers.
exit code: 1
```

**Fix.** Either message: put the config back from its backup, which holds the key, then protect it again:

```bash
sl mcp-unprotect
sl protect-mcp
```

**Confirm.** `try_entry` prints `WEATHER_API_KEY is set (35 characters)` and `exit code: 0`.

## No binding is stored in the keychain-macos backend

```
secretless-mcp: No binding for client "cursor", server "weather" is stored in the keychain-macos backend, so no secret was read. The server was not started.
secretless-mcp: The keychain-macos backend holds no MCP server secrets.
secretless-mcp: An encrypted store is in <HOME>/.secretless-ai/mcp-vault, where versions before 0.12.3 stored MCP server secrets, and this wrapper read the keychain-macos backend. If a version before 0.12.3 protected this server, add --vault-dir <HOME>/.secretless-ai/mcp-vault to the server's args, before '--', so the wrapper reads that store.
secretless-mcp: Run ''<node>' '<repo>/dist/cli.js' mcp-status' to see which config entries are bound, then ''<node>' '<repo>/dist/cli.js' protect-mcp' to bind the entries it protected.
exit code: 1
```

**What it means.** The key was stored in one backend and the wrapper looked in another. This run protected the config with the local backend and then deleted `$SANDBOX/.secretless-ai/config.json`, the file that says `"backend": "local"`. With no backend configured, the wrapper on macOS reads the keychain, which holds nothing for `weather`. `sl mcp-status` names the backend it reads on its second line, `Backend: keychain-macos`, and lists `? weather: protected, not bound, so the wrapper does not start it`. The line about versions before 0.12.3 is a hint: the encrypted file it names is the store this run wrote, not an older one.

**Fix.** Select the backend the config was protected with again:

```bash
sl backend set local
```

```
  Backend set to: local
```

**Confirm.** `sl mcp-status` shows `Backend: local` and `+ weather: protected and bound`, and `try_entry` prints `WEATHER_API_KEY is set (35 characters)` and `exit code: 0`. To move the keys to another backend instead, see [Storage backends](storage-backends.md).

## Failed to load secrets: the store could not be decrypted

The wrapper prints this as one long line, with `\n` where the store's own message has line breaks:

```
secretless-mcp: Failed to load secrets for cursor/weather: The local secret store could not be decrypted.\n\n  Nothing was read. Refusing to report an empty store, because an empty\n  store and an unreadable one are not the same thing.\n\n  Store:   <HOME>/.secretless-ai/mcp-vault/secrets.enc\n  Reason:  error:1C800064:Provider routines::bad decrypt\n\n  The encryption key is derived from your home directory and username, so\n  this is usually a store written under a different account, or copied\n  from another machine.\n\n  Verify:  printf '%s %s\n' "$HOME" "$USER"\n           the key derives from these\n  Fix:     run under the account that wrote the store — or start a new one:\n           secretless-ai backend set keychain\n           then re-add your secrets
secretless-mcp: Run ''<node>' '<repo>/dist/cli.js' mcp-unprotect' to restore original configs.
exit code: 1
```

**What it means.** The store file is there, but the wrapper could not open it. The `Reason:` part says why. Two reasons were produced:

- **`Reason:  error:1C800064:Provider routines::bad decrypt`.** The key that opens the local file is derived from `HOME` and `USER`, and the entry was started with different ones. This run started it with the throwaway home but `USER=someone-else`. A copy of the whole throwaway home into another directory, started with that directory as `HOME`, printed the same reason.
- **`Reason:  Invalid authentication tag length: 0`.** The file is damaged. This run overwrote `secrets.enc` with a few bytes of text.

**Fix for `bad decrypt`.** Start the entry, and so the client, with the `HOME` and `USER` that `protect-mcp` ran with. Run `printf '%s %s\n' "$HOME" "$USER"` in the terminal where `protect-mcp` worked, and compare.

**Fix for a damaged file.** Put the config back from its backup, move the unreadable file aside, and protect the config again:

```bash
sl mcp-unprotect
mv "$SANDBOX/.secretless-ai/mcp-vault/secrets.enc" "$SANDBOX/.secretless-ai/mcp-vault/secrets.enc.unreadable"
sl protect-mcp
```

`mcp-unprotect` restores the file and says what it could not delete (trimmed):

```
  Secretless MCP Unprotect

  + Restored: <HOME>/.cursor/mcp.json
  ? cursor/weather: left in the store; it could not be read (The local secret store could not be decrypted. ...).

  Restored 1 config(s) to original state.
```

Without the `mv`, `protect-mcp` stops with `Error: The local secret store could not be decrypted.` and exit code 1, and the config keeps the key in plain text. Any other secret the unreadable file held is not in the new one.

**Confirm.** `try_entry` prints `WEATHER_API_KEY is set (35 characters)` and `exit code: 0`, and `sl mcp-status` lists `+ weather: protected and bound`.

## The command or arguments are not the ones its stored secrets were bound to

```
secretless-mcp: The command or arguments in the config entry for client "cursor", server "weather" are not the ones its stored secrets were bound to, so no secret was read. The server was not started.
secretless-mcp: Run ''<node>' '<repo>/dist/cli.js' mcp-status' to see which config entries are bound, then ''<node>' '<repo>/dist/cli.js' protect-mcp' to bind the entries it protected.
exit code: 1
```

**What it means.** The part after `--` changed since `protect-mcp` bound the entry. This run added `--verbose` to the end of the entry's `args`. `sl mcp-status` lists `? weather: protected, but its command or arguments changed since it was bound, so the wrapper does not start it`.

**Fix.** If you made the change, bind the entry again with its command as it is now:

```bash
sl protect-mcp
```

```
  Secretless MCP Protection

  Scanned 1 client(s)

  No plaintext secrets found in MCP configs. Already clean.

  cursor (<HOME>/.cursor/mcp.json)
    ~ weather: its command or arguments changed since it was bound; bound again

  1 server(s) bound to their config entries.
```

If you did not make the change, find out what did before you run this: the binding is what stops a changed command from receiving your key.

**Confirm.** `try_entry` prints `WEATHER_API_KEY is set (35 characters)` and `exit code: 0`.

## The program is not the one it is pinned to

```
secretless-mcp: The program of client "cursor", server "weather" is not the one it is pinned to, so no secret was read. The server was not started.
secretless-mcp:   pinned: <HOME>/server.js sha256:96e60059ec0b53c61dd753163696036d2f512249b3aaca62be336f62b68df331
secretless-mcp:   now: <HOME>/server.js sha256:a89488c5bf4f86e83d388530aa26b98dc6950e0394573c69c5264a3d88b53707
secretless-mcp: Look at what changed. If you expect it, run ''<node>' '<repo>/dist/cli.js' mcp-pin cursor/weather' to pin the program as it is now.
```

**What it means.** `protect-mcp` recorded the path and hash of `server.js`, and the file has other content now. An update does that, and so does someone else's change. The wrapper exits 1.

**Fix.** Look at the file first: the pin is what stops a changed program from receiving your key. If the change is yours or an update you made, accept it:

```bash
sl mcp-pin cursor/weather
```

When both lines name the same program at two paths, the client found it through another `PATH` than your shell. Name the program by its full path in the config instead.

**Confirm.** `sl mcp-status` lists `program pinned:` under `+ weather: protected and bound`.

## Failed to start: the server's own command was not found

```
secretless-mcp: Failed to start weather-mcp-server: spawn weather-mcp-server ENOENT
secretless-mcp: Run ''<node>' '<repo>/dist/cli.js' mcp-unprotect' to restore original configs.
exit code: 1
```

**What it means.** The wrapper read the key and then could not start the server's command, here `weather-mcp-server`, because no such program is on the `PATH` it was started with. `sl mcp-status` still lists `+ weather: protected and bound`, since the binding is fine.

**Fix.** Install the server, or make its directory part of the `PATH` the client starts with. This run put a program named `weather-mcp-server` in `$SANDBOX/bin` and started the entry with that directory on the `PATH`:

```bash
(export PATH="$SANDBOX/bin:$PATH"; command -v weather-mcp-server; try_entry)
```

```
<HOME>/bin/weather-mcp-server
WEATHER_API_KEY is set (35 characters)
exit code: 0
```

The other way is to name the program by its full path in the config. This run made the edit in the original file, between `mcp-unprotect` and `protect-mcp`:

```bash
sl mcp-unprotect
# edit "command" in $SANDBOX/.cursor/mcp.json to the full path of the program
sl protect-mcp
```

**Confirm.** `command -v weather-mcp-server` prints a path under the `PATH` the client uses, and `try_entry` exits 0. After the full-path edit, `try_entry` printed `WEATHER_API_KEY is set (35 characters)` and `exit code: 0` with the original `PATH`.

## What this does not cover

- **Messages of the server itself.** Once the wrapper starts the server, what the server prints and its exit code are its own.
- **The keychain, 1Password, Vault and GCP Secret Manager.** Every case here used the encrypted local file. A store that is locked or does not answer was not produced.
- **Where your AI tool writes its logs.** Running the command by hand, as in step 1, shows the same lines without them.
- **Other messages of the wrapper.** Only the messages above were produced for this page. [Secure MCP configs](secure-mcp-configs.md) and [Storage backends](storage-backends.md) cover the binding rules and the backends.

## Next steps

- [Protect an MCP config, check it, undo it](protect-mcp-config.md): the path where everything works, with the real output of each step
- [Troubleshooting](../troubleshooting.md): messages met on a first run and the command that fixes each
- [Secure MCP configs](secure-mcp-configs.md): every client path, the binding rules, and the other backends
