# Switch the storage backend: what `backend set` changes, what stays behind, and how to bring it across

**Time:** 5 minutes
**Prerequisites:** at least one stored secret, and a second backend you can use

`backend set` changes one setting: which store later commands read and write. It moves nothing. If you switched and `secret list` now prints `No secrets stored.`, your secrets are most likely still in the backend you left. This page stores one secret, switches away from it, finds it again, and then shows the commands that copy secrets from one backend to another. For how to choose a backend, see [Storage backends](storage-backends.md); for how each one works, see [How it works: Storage backends](../how-it-works.md#storage-backends).

## How this page was run

Every output below is from one run on macOS of the tool built from this repository at version 0.23.1, in a temporary home directory and a temporary project folder. [The captured run](../captures/switch-storage-backend.txt) holds each command, its full output and its exit code. Blocks marked trimmed leave out lines.

`SECRETLESS_OS_KEYCHAIN=off` was set for the whole run, so the keychain of the machine was never read or written. That has two effects on what you see here:

- **`backend set keychain` was refused** (step 3). To show the state after a switch, the run then changed `"backend"` from `"local"` to `"keychain"` by hand in the temporary `~/.secretless-ai/config.json`. That is the setting `backend set keychain` writes when the keychain answers. You do not need to edit that file.
- **No copy into the keychain was completed** (step 6). The output there is what the tool prints when the new backend refuses the write.

`1password`, `vault` and `gcp-sm` need an account and were not run. What this page says of them is from the source, under [Switching to 1Password, Vault or GCP Secret Manager](#switching-to-1password-vault-or-gcp-secret-manager).

No MCP server was protected in the run. What a switch does to one is under [Protected MCP servers are not brought across](#protected-mcp-servers-are-not-brought-across), from the source and from a test.

## 1. Store a secret in the starting backend

The run started from the encrypted file on this machine, `local`. On your own machine, skip this command and keep the backend you have:

```
$ npx secretless-ai backend set local

  Backend set to: local

  Run `npx secretless-ai protect-mcp` to re-protect MCP servers with the new backend.
  Or use `npx secretless-ai migrate --from keychain --to local` to migrate existing secrets.
```

Then it stored one sample secret. The value is the word `placeholder`. For a real secret, leave out the `echo` and type the value at the hidden prompt, so that it does not reach your shell history. Output trimmed:

```
$ echo placeholder | npx secretless-ai secret set DEMO_SWITCH_NAME --description "Demo entry for the switch page"
  Stored: DEMO_SWITCH_NAME (11 chars, alphanumeric)
  Recorded: a description  (secretless-ai secret show DEMO_SWITCH_NAME)
```

Both commands exited 0.

## 2. See which backend is in use

Do this before you switch, and note the name: it is the backend your secrets are in, and the one you will copy from. Output trimmed:

```
$ npx secretless-ai backend

  Secretless Backend

  Current:      local
  Config file:  local
```

It exited 0. `Current:` is the backend in use. If it reads `keychain-macos` or `keychain-linux`, the name the other commands take is `keychain`.

## 3. Switch to another backend

`backend set` checks that it can use the new backend before it changes the setting. With the OS keychain switched off, the check failed:

```
$ npx secretless-ai backend set keychain

  Cannot use keychain backend: /usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.

  Nothing was read from or written to any store.

  Verify:  printenv SECRETLESS_OS_KEYCHAIN
  Fix:     unset SECRETLESS_OS_KEYCHAIN
```

It exited 1. A refused switch changes nothing, so the secret was still listed:

```
$ npx secretless-ai secret list

  1 secret(s):

    DEMO_SWITCH_NAME

  Scope: global (local backend) — shared across all projects on this machine
```

When the check passes, `backend set` exits 0 and prints `Backend set to:` with the new name, as it did for `local` in step 1. Under that it prints a `migrate` line with both backends filled in. Keep that line: it is the copy command of step 6. It prints nothing about the secrets already stored staying where they are.

## 4. What you see straight after the switch

With `keychain` as the configured backend, the same command listed nothing:

```
$ npx secretless-ai secret list

  No secrets stored.
  Scope: global (keychain-macos backend) — shared across all projects on this machine
  Store one:    npx secretless-ai secret set MY_KEY   (prompts, input hidden)
  Import .env:  npx secretless-ai import .env
```

It exited 0. Read the `Scope:` line: `No secrets stored.` is said of the backend named there, and of no other. If the new backend already held secrets of its own, you would see those names instead.

The description was still there, because descriptions are kept beside the store on this machine and not in the backend. `secret show` prints it and says that the value is missing:

```
$ npx secretless-ai secret show DEMO_SWITCH_NAME

  DEMO_SWITCH_NAME

    Description  Demo entry for the switch page
    Recorded     2026-12-30T09:44:49.041Z
    Value        NOT in the keychain-macos store
```

It exited 1. A command that needs the secret stops too:

```
$ npx secretless-ai run --only DEMO_SWITCH_NAME -- node --version

  Error: Requested secret not found in the store: DEMO_SWITCH_NAME

  Nothing was injected and the command was not run.

  Verify:  secretless-ai secret list
  Fix:     secretless-ai secret set DEMO_SWITCH_NAME
```

It exited 1. The `Fix:` line asks you to store the value again. After a switch you do not have to: the old backend still holds it.

## 5. Switch back: the secret is still there

```
$ npx secretless-ai backend set local

  Backend set to: local

  Run `npx secretless-ai protect-mcp` to re-protect MCP servers with the new backend.
  Or use `npx secretless-ai migrate --from keychain --to local` to migrate existing secrets.
```

```
$ npx secretless-ai secret list

  1 secret(s):

    DEMO_SWITCH_NAME

  Scope: global (local backend) — shared across all projects on this machine
```

The value was there too, not only the name. This prints its length and not the value:

```
$ npx secretless-ai run --only DEMO_SWITCH_NAME -- sh -c 'echo "DEMO_SWITCH_NAME has ${#DEMO_SWITCH_NAME} characters"'
DEMO_SWITCH_NAME has 11 characters
```

All three exited 0. The `migrate` line that `backend set` printed this time copies the other way, from the backend you just left. Do not run it to get back secrets that never left `local`.

## 6. Bring the secrets across

The tool has two commands that copy from one backend to another. Both leave the old copy where it is.

| | `migrate` | `secret sync` |
|---|---|---|
| Copies | every stored secret: the names `secret list` prints. It does not bring a protected MCP server across: see [Protected MCP servers are not brought across](#protected-mcp-servers-are-not-brought-across) | the names given with `--only`, or the names the project's `.secretless` file requires |
| Copies into | the backend given with `--to` | the backend in use |
| Changes the backend in use | yes, to the one given with `--to`, unless it found nothing to copy: then it prints `No secrets found to migrate.`, exits 0 and leaves the setting as it was | no |
| A name the new backend already holds | is written without a comparison | is left as it is when the value differs, unless you add `--force` |

The table is from the source and the commands' `--help`. In this run the keychain refused every write, so neither copy was completed.

### Everything: `migrate`

`migrate` sets the new backend itself once it has found something to copy, so you can run it in place of `backend set` or after it:

```
$ npx secretless-ai migrate --from local --to keychain

  Secretless Migration

  From: local
  To:   keychain

  Migrated: 0 secret(s)
  Failed:   1 secret(s)
    - secret/DEMO_SWITCH_NAME: /usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.

  Nothing was read from or written to any store.

  Verify:  printenv SECRETLESS_OS_KEYCHAIN
  Fix:     unset SECRETLESS_OS_KEYCHAIN

  Backend config updated to: keychain
  Run `npx secretless-ai protect-mcp` to update MCP wrapper configs.
```

It exited 1. Read the `Migrated:` and `Failed:` counts and not only the last lines: **the configured backend was changed although no secret was copied**, and `secret list` was empty again afterwards. When every write succeeds there is no `Failed:` line and `migrate` exits 0; that was not run here.

### Some names: `secret sync`

`secret sync` copies into the backend in use, so switch first. `--dry-run` says what it would do and writes nothing. The run had `keychain` configured at this point:

```
$ npx secretless-ai secret sync --from local --only DEMO_SWITCH_NAME --dry-run

  Secretless Sync

  From:   local
  To:     keychain-macos (this machine)
  Names:  1 named by --only
  Dry run: nothing is written.

    would create  DEMO_SWITCH_NAME

  1 name(s): 1 would create

  Apply:   npx secretless-ai secret sync --from local --only DEMO_SWITCH_NAME
```

The dry run exited 0. It found the name in `local` while `secret list` showed nothing. The `Apply:` line then met the same refusal as `migrate` (output trimmed):

```
$ npx secretless-ai secret sync --from local --only DEMO_SWITCH_NAME

    failed  DEMO_SWITCH_NAME  could not store it: /usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.

  1 name(s): 1 failed
```

It exited 1.

### If the copy fails

The copy in the old backend is not touched. Select that backend again, and everything is as it was before the switch:

```
$ npx secretless-ai backend set local

  Backend set to: local

  Run `npx secretless-ai protect-mcp` to re-protect MCP servers with the new backend.
  Or use `npx secretless-ai migrate --from keychain --to local` to migrate existing secrets.
```

```
$ npx secretless-ai secret list

  1 secret(s):

    DEMO_SWITCH_NAME

  Scope: global (local backend) — shared across all projects on this machine
```

Both exited 0. Fix what the `Failed:` lines name, then run the copy again.

### If the copy works

Run `secret list` with the new backend selected and check that every name is there. The copy does not bring a protected MCP server across: see the next section. The old backend still holds its copy. To delete it, follow [Remove every stored secret at once](remove-from-machine.md#remove-every-stored-secret-at-once) with the old backend selected, then select the new one again.

## Protected MCP servers are not brought across

None of this was run in the walk above. It is what the source shows, and `src/docs-switch-backend-mcp.test.ts` holds it against the code, with the encrypted file and a stand-in for Vault. What is said of `keychain`, `1password`, `gcp-sm` and `secret sync` is from the source alone: that test does not run them.

For each server it protects, `protect-mcp` stores the server's secrets under `mcp/` and a binding under `mcp-binding/`. Without its binding the wrapper does not start a server. No copy command brings both across:

- **`migrate` reads `secret/` and `mcp/`, and never `mcp-binding/`.** Where it finds a server's secrets it copies them without the binding.
- **From `local` or `keychain`, `migrate` finds no MCP entry.** With `local`, `protect-mcp` keeps what it stores under `~/.secretless-ai/mcp-vault`, and with `keychain` it keeps the list of what it stored there. `migrate` reads `~/.secretless-ai/store`, where `secret set` writes.
- **From `vault`, `migrate` finds no MCP entry.** It reads one level below `mcp/`, and a server's secrets are three levels below.
- **From `1password` or `gcp-sm`, `migrate` finds the secrets under `mcp/` and copies them without the bindings.** Copied into `local` or `keychain`, they are filed under `~/.secretless-ai/store`, where no wrapper looks. Copied into `vault`, `1password` or `gcp-sm`, they are filed where the wrapper looks, and with no binding there it still does not start the server.
- **`secret sync` copies stored secrets by name.** An MCP server's secrets and its binding are not among them.

An entry in a client's config follows the switch unless it names a backend. `protect-mcp` writes `--backend <name>` into an entry only when it was itself run with `--backend` and a name other than `local`. Every other entry names no backend, whichever one was configured when it was written: its wrapper reads the configured backend, so after `backend set` or `migrate` it looks in the new one, and does not start the server unless that backend holds the binding the entry carries. An entry that carries `--backend` keeps reading the backend it names, and a `protect-mcp` that stores in another backend stores nothing for it and leaves its binding as it is.

### `protect-mcp` run alone after the switch

`backend set` and `migrate` both end with a line that suggests `protect-mcp`. Run alone after the switch, `protect-mcp` does not bring a server's secrets across: they are no longer in the client's config, and it does not read the backend you left. What it does to an entry depends on the file the entry is in and on what the new backend holds for the server, and it prints a `not bound:` line with the reason for each server it leaves not bound.

Where the new backend holds nothing for the server:

- **An entry in a config under your home directory,** such as `~/.cursor/mcp.json`, gets a new binding: `protect-mcp` stores one in the new backend and writes it into the entry. No secret is stored with it, so the server still does not start, and it no longer starts when you select the old backend again either.
- **An entry in a project's `.mcp.json`** is left not bound: no binding is stored for it, and the one its entry carries is not changed. The server does not start from the new backend, and it starts as before when you select the old one again.

Where `migrate` copied the server's secrets into `vault`, `1password` or `gcp-sm`, `protect-mcp` finds them there, binds the entry to them, and the server starts from the new backend. It binds a `.mcp.json` entry only when its backup of that file on this machine holds the same values.

### What does work

These are for an entry that names no backend, which is every entry unless `protect-mcp` was run with `--backend`.

- **To go back,** select the old backend again before you run `protect-mcp`. The servers start as before.
- **To move servers and leave the rest of each file as it is,** select the new backend, put the keys of every protected server in the configs under your home directory back into the `env` of its entry, and run `protect-mcp` once. It stores the keys in the backend in use, binds each entry to them and takes them out of the file again. A protected entry in a home config whose keys you did not put back is handled as "`protect-mcp` run alone after the switch" says: where the new backend holds nothing for its server it gets a new binding with no secret, and it starts from neither backend. A `.mcp.json` entry is moved this way too, and one whose keys you did not put back is left as it is. Where the new backend already holds a secret under the server's name, `protect-mcp` leaves the keys of a `.mcp.json` entry in the file, and prints a `secrets not moved:` line with the reason.
- **To move every server at once,** run `mcp-unprotect` and then `protect-mcp` with the new backend selected, in the project directory if the project has a `.mcp.json`. `mcp-unprotect` puts each client's config back from its backup, with the keys in it, and `protect-mcp` stores them in the backend in use. This works before the switch, after it, and after a `protect-mcp` that was run alone, within the two limits below.

Run after the switch, neither way of moving a server deletes what the old backend holds for it: its secrets and its binding stay there.

The two limits of moving every server at once:

- **`mcp-unprotect` writes back the whole of each file as it was before `protect-mcp` first changed it.** Every change made to the file since then is undone: a server added later is gone, and a later edit to an entry is lost. `~/.claude.json` also holds Claude Code's own settings and state, and they go back to what they were as well. For a file that has changed since it was first protected, put the keys back and run `protect-mcp` once, as described above.
- **After a `migrate` that copied a server's secrets into `vault`, `1password` or `gcp-sm`, `mcp-unprotect` leaves those copies in the store:** it holds no binding for them, and other machines read it too. `protect-mcp` then stores the key of a server in a home config again, and leaves the key of a `.mcp.json` server in its file in plain text, since a value from a project's file is stored only under a name that holds no stored secret. It prints a `secrets not moved:` line with that reason. For such a server, run `protect-mcp` alone after the `migrate`, as described above.

For each message the wrapper prints when it does not start a server, see [MCP server not starting](mcp-server-not-starting.md).

## Switching to 1Password, Vault or GCP Secret Manager

None of this was run: each needs an account. It is what the source shows.

| `backend set` | What it checks before it changes the setting |
|---|---|
| `1password` | The `op` program starts, and `op account get` succeeds, which means it is signed in |
| `vault` | `VAULT_ADDR` and `VAULT_TOKEN` are both set. It does not contact the server |
| `gcp-sm` | `GOOGLE_APPLICATION_CREDENTIALS` names a file that exists, or gcloud's application default credentials file exists. It does not contact Google |

When a check fails, `backend set` exits 1 and the setting stays as it was. When it passes, the setting is changed and nothing is copied, exactly as for the other two. For `vault` and `gcp-sm`, a passed check does not mean the service can be reached, so run `secret list` next. `migrate` and `secret sync` take the same five names. For the setup of each service, see [Bring your own vault](bring-your-own-vault.md).

## What this does not cover

- **The messages of a protected MCP server that does not start.** This page says why a switch stops one and how to move it. For each message and its fix, see [MCP server not starting](mcp-server-not-starting.md#no-binding-is-stored-in-the-keychain-macos-backend).
- **Another machine.** `migrate` and `secret sync` copy between backends this machine can use. To carry secrets to a second machine, see [Move secrets to another machine](move-secrets.md).
- **Keeping two backends in use.** If you want to choose a store for each command and not switch, see [Named profiles](named-profiles.md).
