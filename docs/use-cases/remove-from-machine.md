# Remove Secretless from a machine: what it left outside your projects and how to remove each

**Time:** 10 minutes
**Prerequisites:** Node.js 20.19+, `secretless-ai` still installed (the removal steps use it, so the package itself goes last)

[Remove Secretless from a project](remove-from-project.md) covers what `init` writes inside one project. This page covers the rest: everything Secretless can leave in your home directory, your OS keychain, your git configuration and your login items, and how to remove each one. Each step comes before the one that removes the tool, because most of them need the tool to run.

Every output block below is the real output of the source build at version 0.23.1, run as `secretless-ai`, the name the package's `bin` entry gives it. Each run used a new empty temporary home directory, with `SECRETLESS_OS_KEYCHAIN=off` and `OPENA2A_TELEMETRY=off`, so no real profile, keychain entry, git setting or stored secret of the machine was read or changed. With the keychain off, the run first chose the encrypted file with `secretless-ai backend set local`, then stored two secrets named `EXAMPLE_API_KEY` and `OTHER_SERVICE_KEY` that held placeholder text, not credentials. The runs were on macOS. Only secret names appear on this page.

## 1. See what is stored before removing anything

```bash
secretless-ai secret list
```

It prints names only, never values. With the two secrets stored it printed this and exited 0:

```

  2 secret(s):

    EXAMPLE_API_KEY
    OTHER_SERVICE_KEY

  Scope: global (local backend) — shared across all projects on this machine

```

The store is per user, not per project: every project on the machine reads the same names. If you use named profiles, `secretless-ai secret list --all-profiles` lists the names each profile holds; see [Named profiles](named-profiles.md). Before you delete anything, make sure no value in the list is one you only have here: Secretless keeps no other copy.

## 2. Stored secrets

### Where the values sit

The backend in use decides where the values are. `secretless-ai backend` names it; [Storage backends](storage-backends.md) covers each one.

| Backend | Where the values are | What Secretless keeps beside them |
|---|---|---|
| The default on macOS and on Linux with `secret-tool` (`keychain-macos`, `keychain-linux`) | one OS keychain item per secret, with the service name `Secretless: <NAME>` and the account `secret/<NAME>` (older versions used the service name `secretless`) | the name index `~/.secretless-ai/store/keychain-index.json`, and the cache in `~/.secretless-ai/cache/` |
| The encrypted-file fallback (`local`), used when no keychain is available or after `backend set local` | `~/.secretless-ai/store/secrets.enc`, encrypted with AES-256-GCM | `secrets.meta.json` (descriptions and metadata) and `.salt` in the same directory |
| `1password`, `vault`, `gcp-sm` | the service you pointed Secretless at | nothing on this machine besides the backend setting in `~/.secretless-ai/config.json` |

### Remove one secret by name

```bash
secretless-ai secret rm EXAMPLE_API_KEY
```

It printed this and exited 0:

```
  Removed: EXAMPLE_API_KEY
```

It deletes the value from the backend (for the keychain backends, the keychain item and its entry in the name index). `secret list` afterwards printed only the other name. Repeat it for each name `secret list` printed. For a name that is not stored, `secret rm` prints `Secret not found: <name>` and exits 1.

### Remove every stored secret at once

`backend purge` deletes every entry the current backend holds for Secretless. Without `--yes` it only says what it would delete:

```bash
secretless-ai backend purge --prefix secret
```

```

  This will delete 2 entries from the local backend.

  secret/:  2

  To confirm, run: secretless-ai backend purge --prefix secret --yes

```

Then:

```bash
secretless-ai backend purge --prefix secret --yes
```

```

  Deleted 2 secret/ entries from local.
  Re-import secrets: npx secretless-ai import .env

```

Both exited 0, and `secret list` then printed:

```

  No secrets stored.
  Scope: global (local backend) — shared across all projects on this machine
  Store one:    npx secretless-ai secret set MY_KEY   (prompts, input hidden)
  Import .env:  npx secretless-ai import .env

```

Three things to know before you run it:

- `--prefix secret` deletes the secrets you stored with `secret set`, `import` or `setup`. Without `--prefix`, `purge` also deletes the `mcp/` entries that `protect-mcp` stored, and an MCP server whose config still points at the Secretless wrapper then starts without its key. Run `mcp-unprotect` first (section 5) and the `mcp/` entries are gone already.
- `purge` works on one backend: the one in use. If you switched backends or use named profiles, each one keeps its own entries.
- On a shared backend (`1password`, `vault`, `gcp-sm`) the entries are in a service other people may read from. Remove your own names with `secret rm` there, not `purge`.

### The cache

With the keychain or 1Password backend, Secretless can keep recently read values in an encrypted cache so the OS asks less often. Clear it with:

```bash
secretless-ai cache clear
```

With the `local` backend there is no cache, and it printed:

```

  No cache file found.

```

## 3. The shell profile hook

If you answered yes when `secret set` asked, a hook in `~/.zshenv` or `~/.bashrc` exports every stored secret in each new shell; [The shell profile hook](shell-profile-hook.md) shows how to find its two lines and delete them.

## 4. The telemetry setting file

`~/.config/opena2a/telemetry.json`, or `$XDG_CONFIG_HOME/opena2a/telemetry.json` when that variable is set, holds the on or off setting and, while telemetry is on, a per-machine `installId`. It holds no secret and nothing about your projects. After `secretless-ai telemetry off` it held this:

```
{
  "enabled": false
}
```

`secretless-ai telemetry status` names the file on its `config:` line. Deleting it is safe:

```bash
rm ~/.config/opena2a/telemetry.json
```

The file is written by the OpenA2A telemetry library, not by Secretless alone, so another OpenA2A tool on the machine reads the same file. A missing file reads as telemetry on, so if you keep such a tool and want telemetry off, keep the file or set `OPENA2A_TELEMETRY=off`; see [Run with telemetry off](telemetry-off.md). If nothing else uses `~/.config/opena2a`, remove the empty directory too.

## 5. Everything else Secretless can write outside a project

Each item below exists only if you ran the command that creates it. Undo them in this order, while the tool is still installed.

### Protected MCP configs

`protect-mcp` rewrites MCP client configs in your home directory (for example `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.cursor/mcp.json`, `~/.claude.json`), moves each key into the backend under `mcp/` and keeps a copy of each original file in `~/.secretless-ai/mcp-backups/`. `secretless-ai mcp-status` lists every file it looks in. To put the originals back:

```bash
secretless-ai mcp-unprotect
```

It writes each original file back, the keys in plain text included, and deletes the stored copies. Do this before removing the package: a config still pointing at the Secretless wrapper cannot start its server once the wrapper is gone. [Protect an MCP config, check it, undo it](protect-mcp-config.md) shows the full output.

### The transcript watcher

`watch install`, or a yes to the question `init` asks on a terminal, starts the watcher in the background. On macOS it also adds the login item `~/Library/LaunchAgents/ai.secretless.watch.plist`. The watcher keeps `~/.secretless-ai/watch.pid` and `~/.secretless-ai/watch.log`. To stop it and remove the login item:

```bash
secretless-ai watch uninstall
```

With nothing installed it printed this and exited 0:

```
  No LaunchAgent found to remove, and no watcher is running.

```

### The broker and its login item

`install` adds the login item `~/Library/LaunchAgents/com.opena2a.secretless.plist` on macOS, which starts the broker at each login, and `broker start` (or `warm`, unless given `--no-broker`) starts it now. Stop the running broker, then remove the login item:

```bash
secretless-ai broker stop
secretless-ai install uninstall
```

With nothing running or installed they printed this:

```

  Broker daemon is not running.

```

```

  Broker daemon is not installed (no plist found).

```

`broker stop` exited 0 and `install uninstall` exited 1: it exits 1 when there was no login item to remove. On Linux `install` sets up nothing, so there is nothing to uninstall. The broker's own files (its socket, PID file, token, policy file, grant file, signing key and logs) are in `~/.secretless-ai/` and go with it in the last step of this section.

### Git credential helpers in your global git configuration

`git-credential install --host <host> --name <NAME>` adds two entries to `credential.https://<host>.helper` in your global git configuration (`~/.gitconfig`). To see which hosts have one, list the helpers and look for those that run `git-credential --host`:

```bash
git config --global --get-regexp '^credential\..*\.helper$'
```

Then, for each host:

```bash
secretless-ai git-credential uninstall --host git.example.com
```

For a host that had one, it printed this and exited 0:

```

  Removed 2 entries from credential.https://git.example.com.helper (global git config).
  Stored secrets were not changed.

  Verify:  git config --global --get-all credential.https://git.example.com.helper

```

It removes only the entries `install` added; any other helper you set for that host stays.

### Claude Code hooks for your user account

`init` run in your home directory (`secretless-ai init ~`) sets up Claude Code for every project of your user account, not one project. It writes `~/.claude/hooks/secretless-guard.sh`, `~/.claude/hooks/secretless-output-check.cjs`, hook entries and deny rules in `~/.claude/settings.json`, and a block in `~/CLAUDE.md`. No command removes them. Follow [Remove Secretless from a project](remove-from-project.md) with your home directory as the project: the files and the steps are the same.

### Git pre-commit hooks

`hook install` writes a pre-commit hook in one repository's `.git/hooks/`, not in your home directory. Run `secretless-ai hook uninstall` in each repository where you installed it; `secretless-ai hook status` there tells you whether one is installed.

### The identity vault

`vault init` and the other `vault` commands keep credentials in `~/.aim/vault/` and the agent identity in `~/.opena2a/aim-core/`. `secretless-ai vault list` lists what is stored and `secretless-ai vault revoke <namespace>` deletes one credential. No command removes the directories. If you used `vault` and no other OpenA2A tool uses an agent identity, delete `~/.aim/vault` and `~/.opena2a/aim-core` by hand.

### Changes to your own files that leave something behind

- `clean-history` redacts credentials in `~/.bash_history` and `~/.zsh_history` and saves the file as it was, before redaction, beside it as `~/.bash_history.bak` or `~/.zsh_history.bak`. That copy still holds the credentials it found. No command removes it; delete it by hand once you have checked the redacted file.
- `doctor --fix` copies export lines from one shell profile into the one your shell reads, under the line `# Added by secretless-ai (moved from wrong shell profile)`. Those are your own lines; no command removes them. Delete them by hand if you do not want them there.
- `clean` and `clean-history` redact files in place. There is nothing to undo and nothing to remove.

### The ~/.secretless-ai directory

Everything else Secretless writes for your user account is in `~/.secretless-ai/`:

| Path | Written by |
|---|---|
| `config.json` | `backend set`, `cache ttl` and the other settings commands |
| `store/` | the `local` backend's encrypted file, or the keychain backends' name index |
| `cache/` | the value cache of the keychain and 1Password backends |
| `mcp-backups/`, `mcp-vault/` | `protect-mcp` |
| `mcp-pins.json` | `protect-mcp` and `mcp-pin`: the program each protected server is pinned to |
| `mcp-history.jsonl`, `mcp-history.1.jsonl` | the MCP wrapper: which server was handed which secrets, by name |
| `instruction-files.json` | `inventory`: the hashes of the last listing |
| `replaced/` | `init`, when it replaced a hook script that had been changed by hand |
| `session.json`, `bin/` | `warm` (the Touch ID session and its helper) |
| `watch.pid`, `watch.log` | the transcript watcher |
| `broker.pid`, `broker.sock`, `broker.token`, `broker-policies.json`, `broker-grants.json`, `broker-assertion.key`, `broker-audit.log`, `broker.log`, `broker.error.log` | the broker |
| `scope-baselines.json` | `scope discover` |

No command removes the directory. With the watcher and the broker stopped and the steps above done, delete it:

```bash
rm -rf ~/.secretless-ai
```

With the `local` backend this deletes the encrypted secrets too, so do it only after section 1. With a keychain backend it deletes the name index, not the keychain items: remove those with `secret rm` or `backend purge` first, or they stay in the keychain under the service names in section 2.

## 6. Remove the package

Use the route you installed with. For npm:

```bash
npm uninstall -g secretless-ai
```

For Homebrew:

```bash
brew uninstall secretless-ai
```

If you only ever ran it with `npx`, nothing was installed: the copy sits in the npm cache and `npm cache clean --force` removes it with the rest of the cache. After this, a new terminal no longer finds `secretless-ai`.

For what `init` wrote inside each project, see [Remove Secretless from a project](remove-from-project.md).
