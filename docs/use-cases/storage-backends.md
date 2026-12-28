# Storage backends: choose one, switch, and read a refusal or a "not read" line

**Time:** 5 minutes
**Prerequisites:** none. The commands on this page change only your user config, `~/.secretless-ai/config.json`.

Secretless keeps the secrets you store in one storage backend. This page shows which backends exist, how to see which one is in use, how to switch, and what you see when the config names a backend this version does not implement: the secret commands refuse it, and the report commands say what they did not read. For how each backend works, see [How it works: Storage backends](../how-it-works.md#storage-backends).

Every output below was captured by running the built CLI with a scratch home directory and `SECRETLESS_OS_KEYCHAIN=off`, so nothing touched the real store of the machine. Only secret names appear; the value stored for the sample was a placeholder word.

## 1. Which backends exist, and which one is used by default

`secretless-ai backend set` takes one of five types:

| Type | Stores secrets in |
|---|---|
| `local` | an AES-256-GCM encrypted file on this machine |
| `keychain` | the macOS Keychain, or Linux Secret Service |
| `1password` | a 1Password vault (needs the `op` CLI) |
| `vault` | HashiCorp Vault KV v2 (needs `VAULT_ADDR` and `VAULT_TOKEN`) |
| `gcp-sm` | GCP Secret Manager |

When no backend is configured, Secretless uses the OS keychain where one is available (macOS Keychain, or Linux Secret Service when `secret-tool` is installed) and otherwise the encrypted file. So on a Mac a fresh home directory uses the keychain, not the file, until you run `backend set local`.

## 2. See which backend is in use, and switch

```
$ npx secretless-ai backend

  Secretless Backend

  Current:      keychain-macos  (default, because a platform keychain is available; `secretless-ai backend set local` selects the encrypted file)
  Config file:  (not set)
  Keychain:     likely available (macOS Keychain assumed available (not probed))
  1Password:    unavailable (1Password CLI (op) not found. Install from https://developer.1password.com/docs/cli)
  Vault:        not configured (set VAULT_ADDR + VAULT_TOKEN)
  GCP SM:       unavailable (Run `gcloud auth application-default login` or set GOOGLE_APPLICATION_CREDENTIALS)
  Platform:     macOS
  (the list of `backend` commands follows)
```

`Current:` is the backend in use; `Config file:` is what the config names. To switch:

```
$ npx secretless-ai backend set local

  Backend set to: local

  Run `npx secretless-ai protect-mcp` to re-protect MCP servers with the new backend.
  Or use `npx secretless-ai migrate --from keychain --to local` to migrate existing secrets.
```

`backend set` changes where later commands look. It does not move what is already stored: run the `migrate` line it prints to copy the secrets across. It checks that the new backend can be used first (for `vault`, that `VAULT_ADDR` and `VAULT_TOKEN` are set) and exits 1 without changing the config when it cannot. A type it does not know exits 2.

Store and list a secret in the backend you chose:

```
$ echo placeholder | npx secretless-ai secret set DEMO_API_NAME
  Stored: DEMO_API_NAME (11 chars, alphanumeric)
  ...

$ npx secretless-ai secret list

  1 secret(s):

    DEMO_API_NAME

  Scope: global (local backend) — shared across all projects on this machine
```

## 3. A secret command refuses a backend it does not support

A config can name a backend this version does not implement, for example when a newer version wrote it. Secretless does not fall back to the default store: a secret written there would look stored and be found by nothing. Here the config held `{"backend":"quantum-vault"}`:

```
$ npx secretless-ai secret list

  Error: Backend "quantum-vault" is not supported by secretless-ai 0.23.1.

  Backend:        quantum-vault
  Installed:      0.23.1
  First version that supports it: none known (no release up to 0.23.1 implements it)

  ~/.secretless-ai/config.json names it. Nothing was read from or written to any
  store: secretless-ai will not use a different one in its place, because a
  secret written to the wrong store looks like success and is found by nothing.

  Fix:     secretless-ai backend set local
  A newer version may have written this config; install it instead with: npm install -g secretless-ai@latest
```

The exit code is 1, and nothing was read or written. `run`, `env`, `import`, `export`, `setup`, `scope`, `migrate`, `warm`, `protect-mcp`, `mcp-unprotect` and `backend list` and `backend purge` refuse the same way (the full list is in `CHANGELOG.md`).

There are two ways out:

- **Install a newer version**, as the last line says, if the backend is one a later release implements.
- **Replace the config** with a backend this version has: `npx secretless-ai backend set local`. This is the one backend command that does not refuse.

```
$ npx secretless-ai backend set local

  Backend set to: local

  Run `npx secretless-ai protect-mcp` to re-protect MCP servers with the new backend.
  The config named quantum-vault (unsupported by 0.23.1): its secrets were not read and are not migrated.
```

It exits 0, and `secret list` works again. The secrets held by the unsupported backend were not read and are not copied: they are still where they were.

## 4. A report command says what it could not read

A report command still prints what it can work out, and adds one line for the part that needed the store. With the same config, `backend` prints:

```
$ npx secretless-ai backend

  Secretless Backend

  Current:      quantum-vault (unsupported by 0.23.1)
  Config file:  quantum-vault
  Not read:     secret store not read: backend quantum-vault is not supported by this version; every secret command refuses it
  ...
```

`status` and `verify` show the same backend and add the line (output trimmed):

```
$ npx secretless-ai status
  ...
  Backend   quantum-vault (unsupported by 0.23.1) (user-config: ~/.secretless-ai/config.json)
  Project   not read, backend quantum-vault (unsupported by 0.23.1) (default)
  Identity  not read, backend quantum-vault (unsupported by 0.23.1) (default)
  ...
  ⚠ backend: quantum-vault (unsupported by 0.23.1)                                     → secretless-ai backend set local
    secret store not read: backend quantum-vault is not supported by this version; every secret command refuses it

$ npx secretless-ai verify
  ...
  ! secret store not read: backend quantum-vault is not supported by this version
```

Both exited 1. With a backend this version supports, `verify` still exits 1 when your shell sets none of the credential variables it knows.

`cache` prints `Status:   not known, whether the cache applies was not read: ...`, and `doctor` ends with `Stored secrets not read: backend quantum-vault is not supported by this version. Fix: npx secretless-ai backend set local`. The prompt check, which the Claude Code prompt hook runs, prints one line where it used to print nothing:

```
$ echo '{"prompt":"hello"}' | npx secretless-ai hook --check-prompt
Secretless: stored values not compared: backend quantum-vault is not supported by this version. Fix: secretless-ai backend set local
```

Each of these exits 1, except `clean` (which exits 1 after it redacts) and `watch` (which logs the line). For the prompt check, exit 1 is a non-blocking error in the hook, so the prompt is still sent.

**A "not read" line means not checked, not clean.** A report that finishes without a finding and carries one of these lines has not compared anything with your stored values. `verify` never prints PASS then, and `status` still shows its other results. Read the line, run the `Fix:` command it names, and run the report again before you rely on it.

## What this does not cover

- **A backend this version implements but cannot reach is a different case.** A `vault` config with no `VAULT_ADDR`, or `SECRETLESS_OS_KEYCHAIN=off` with the keychain default, fails with its own error from that backend, such as `/usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.` It is not the refusal above and has no "unsupported" line.
- **`backend set` does not migrate.** Use `migrate --from <backend> --to <backend>`, as [How it works](../how-it-works.md#storage-backends) describes.
