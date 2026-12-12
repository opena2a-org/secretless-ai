# I got an error about identity.json

**Time:** 3 minutes
**Prerequisites:** Node.js 20.19+, the `secretless-ai` vault commands (`vault init`, `vault list`, `vault register`, `vault exec`, `vault test`)

The vault encrypts your credentials with a key held in `~/.opena2a/aim-core/identity.json`. That file belongs to `@opena2a/aim-core`, and other tools that use it can share it. The vault commands read it and never write over one that is there. When it cannot be used, they stop and print what is wrong and one command to run.

Every output on this page was captured from the built tool in a temporary home directory. Your vault path and agent ID will differ.

## Case 1: identity.json holds no keys, and there is no vault yet

You ran:

```bash
npx secretless-ai vault init
```

The tool printed:

```
  Error: ~/.opena2a/aim-core/identity.json holds no agent identity (no agentId, publicKey or secretKey).
  Other tools that use @opena2a/aim-core can share ~/.opena2a/aim-core, so no new identity was written over that file.
  Restore it from a backup, or move it aside and start with a new identity:
    mv ~/.opena2a/aim-core/identity.json ~/.opena2a/aim-core/identity.json.old && secretless-ai vault init
```

**What it means:** identity.json exists, but it has no `agentId`, `publicKey` or `secretKey`, for example because it holds `{}`. The tool will not replace a file other tools may share. The same message appears with `is not valid JSON` in the first line when the file is not JSON, and with `cannot be read (EISDIR)` when it cannot be opened, here because a directory sits where the file should be.

**The fix:** if you have no backup, move the file aside and start with a new identity:

```bash
mv ~/.opena2a/aim-core/identity.json ~/.opena2a/aim-core/identity.json.old && npx secretless-ai vault init
```

Confirm it worked:

```
  Identity Vault initialized.

  Vault path:  ~/.aim/vault
  Agent:       secretless-agent (aim_GuYsDkIOgaU9Bjx8)
  Crypto:      XSalsa20-Poly1305, Ed25519 identity-bound
  Identity:    ~/.opena2a/aim-core
```

Then run `npx secretless-ai vault list`:

```
  No credentials in vault.

  Register one:  secretless-ai vault register <namespace>   (prompts for the value)
```

## Case 2: a vault exists and identity.json is missing

You ran:

```bash
npx secretless-ai vault list
```

The tool printed:

```
  Error: Vault exists, but no agent identity could be read from ~/.opena2a/aim-core.
  The credentials in the vault decrypt only with that identity's key, so no new identity was created.
  Restore ~/.opena2a/aim-core from a backup, or move the vault aside and start a new one,
  which leaves the credentials in the old vault unreadable:
    mv ~/.aim/vault ~/.aim/vault.old && secretless-ai vault init
```

**What it means:** the vault in `~/.aim/vault` is locked to the key that was in identity.json, and that file is gone. A new key could not open the vault, so the tool made none. `vault register`, `vault exec` and the other vault commands print the same message.

**The fix:** restore `~/.opena2a/aim-core/identity.json` from a backup. That is the only way to read the credentials already in the vault. With no backup, the credentials in it are lost, and this starts a new vault:

```bash
mv ~/.aim/vault ~/.aim/vault.old && npx secretless-ai vault init
```

## Case 3: a vault exists and identity.json holds no keys or cannot be read

You ran `npx secretless-ai vault list`, or `npx secretless-ai vault test`. For a file that holds `{}`, the tool printed:

```
  Error: Vault exists, but no agent identity could be read from ~/.opena2a/aim-core.
  ~/.opena2a/aim-core/identity.json holds no agent identity (no agentId, publicKey or secretKey).
  The credentials in the vault decrypt only with that identity's key, so no new identity was created.
  Restore ~/.opena2a/aim-core/identity.json from a backup, or move it and the vault aside and start a new vault,
  which leaves the credentials in the old vault unreadable:
    mv ~/.aim/vault ~/.aim/vault.old && mv ~/.opena2a/aim-core/identity.json ~/.opena2a/aim-core/identity.json.old && secretless-ai vault init
```

`vault test` shows the same text under `[FAIL]` with a `Fix:` line:

```
  [OK]  @opena2a/aim-core loaded
  [FAIL]  Vault exists, but no agent identity could be read from ~/.opena2a/aim-core.
          ~/.opena2a/aim-core/identity.json cannot be read (EISDIR).
```

**What it means:** as in Case 2, except that the file is there and unusable. The second line says why: it holds no keys, is not valid JSON, or cannot be read.

**The fix:** restore identity.json from a backup. With no backup, the credentials in the vault cannot be read, and this starts over:

```bash
mv ~/.aim/vault ~/.aim/vault.old && mv ~/.opena2a/aim-core/identity.json ~/.opena2a/aim-core/identity.json.old && npx secretless-ai vault init
```

Confirm it worked with `npx secretless-ai vault test`:

```
  Vault Self-Test

  [OK]  @opena2a/aim-core loaded
  [OK]  Agent identity: aim_AqIgs6TjPdl--MUg
  [OK]  Vault exists at ~/.aim/vault/
  [OK]  Vault unlocks with agent identity (no credentials to decrypt)
```

The old vault stays in `~/.aim/vault.old`. If you later restore the old identity.json, move the old vault back to read it.
