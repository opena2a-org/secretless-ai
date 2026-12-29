# Move secrets to another machine: export a bundle, carry it, import it

**Time:** 5 minutes
**Prerequisites:** Secretless on both machines, a terminal on each, and a way to carry one file between them

A keychain or local store cannot be copied as a file. `export` writes the stored secrets of one machine into a single bundle encrypted with a passphrase, and `import` on the other machine stores them in that machine's backend. This page takes one stored secret from a first machine to a second, and shows what each command printed and which line says the step worked. The reference for both commands is [Store and use secrets: Move secrets to another machine](../managing-secrets.md#move-secrets-to-another-machine).

Every command on this page was run, in the page's order, on the tool built from this repository at version 0.23.1. Two scratch home directories made with `mktemp -d` stood for the two machines, the first and the second. Each command ran with one of them as `HOME` and as the working directory, in an environment that held only `HOME`, `PATH`, `TMPDIR`, `NO_COLOR=1`, `SECRETLESS_OS_KEYCHAIN=off` and `OPENA2A_TELEMETRY=off`, so nothing of the machine running it was read or written. Carrying the file was a `cp` from one directory to the other. The stored value and the passphrase were each made at run time by joining fragments; neither is on this page. Blocks marked trimmed leave out lines, and the random suffix `mktemp` adds is left out of a path, so `/private/tmp/machine-a` is the first machine's home.

## Which version has it

`package.json` in this repository is at version 0.23.1. `CHANGELOG.md` lists `export` and the `import` of a bundle under `[Unreleased]`, so the published package may not have them yet. Until a release lists them, build from source, as [Install: From source](../install.md#from-source) shows, and write `node dist/cli.js` wherever this page says `npx secretless-ai`.

## What you carry, and what you never paste

Two things go from the first machine to the second, by two different routes:

| What | How it travels | Where it must never go |
|---|---|---|
| The bundle, one file whose name ends in `.secretless-bundle` | Any way you move a file between your own machines | A commit, a chat, an issue or a shared channel |
| The passphrase you chose for it | In your head, or by a route the file did not take | A command line, a script, a commit, a chat, or the same message as the file |

The bundle is encrypted, but as the tool says when it refuses a short passphrase, it "can be guessed at offline by anyone who gets the file". Treat it as a secret until it is deleted. In the run, the bundle was created readable and writable by its owner only (`-rw-------`), it began with `secretless-bundle.v1.`, and a search of the file found neither the secret's name nor its value in it.

No command on this page prints a value. `secret get NAME`, which does, has no part in a move: do not paste its output anywhere to "carry" a secret by hand.

What a bundle does not carry is listed under [What this does not do](#what-this-does-not-do).

## 1. On the first machine: see what is stored

The run first selected the encrypted file store in each scratch home, to keep both away from the OS keychain. On a Mac a fresh home selects the keychain even with `SECRETLESS_OS_KEYCHAIN=off`, and `secret set` then refuses and exits 1. You do not need this step on your own machines: `export` reads whichever backend the first machine uses, and `import` writes to whichever the second uses.

```
$ npx secretless-ai backend set local

  Backend set to: local
  (two lines on `protect-mcp` and `migrate` follow)
```

The run then stored one sample secret with a description. In a terminal `secret set` asks for the value with input hidden; here the value was piped in on standard input. Skip this if the machine already holds the secrets you want to move.

```
$ npx secretless-ai secret set DEMO_MOVE_NAME --description "Demo entry for the move page"
  Stored: DEMO_MOVE_NAME (26 chars, printable ASCII)
  Recorded: a description  (secretless-ai secret show DEMO_MOVE_NAME)
  (three lines on the shell profile follow)
```

List the names the machine holds:

```
$ npx secretless-ai secret list

  1 secret(s):

    DEMO_MOVE_NAME

  Scope: global (local backend) — shared across all projects on this machine
```

The names under `1 secret(s):` are what `export` will write. It lists names only.

## 2. On the first machine: export the bundle

Run `export` in your own terminal and choose a passphrase of 12 characters or more. It asks for the passphrase twice, with input hidden:

```
$ npx secretless-ai export --out demo.secretless-bundle

  Secretless Export

  Bundle passphrase:
  Repeat passphrase:
  Exported 1 secret(s) from local to /private/tmp/machine-a/demo.secretless-bundle:

    + DEMO_MOVE_NAME

  The file is encrypted with your passphrase. On the other machine run:
    npx secretless-ai import demo.secretless-bundle
  Then delete the bundle from both machines.
```

`Exported 1 secret(s) from local to` and the `+ DEMO_MOVE_NAME` line under it confirm the step: one `+` line for each name in the bundle. It exited 0. To write only some names, add `--only` with the names separated by commas, as in `export --out demo.secretless-bundle --only DEMO_MOVE_NAME`.

The passphrase is typed at the prompt, or read from the `SECRETLESS_EXPORT_PASSPHRASE` environment variable when a script runs the command. It is never accepted as an argument. Without a terminal and without the variable, `export` prints `No passphrase. Run this in a terminal to be prompted, or set SECRETLESS_EXPORT_PASSPHRASE.` and exits 1.

Each of these was run, wrote no file, and exited 1, except the last, which exited 2:

| `export` printed | What it means |
|---|---|
| `No passphrase.` | There was no terminal to ask on and the variable was not set. |
| `The two passphrases differ. Nothing was exported.` | The second entry did not match the first. Run it again. |
| `The passphrase is shorter than 12 characters. Nothing was exported.` | Choose a longer one. The tool suggests several unrelated words. |
| `The bundle file name must end in .secretless-bundle:` and the path | `--out` named a file with another ending, here `demo.bundle`. |
| The path, then `already exists. Nothing was exported, and the file was not changed.` | `export` never replaces a file. Choose another `--out` path or delete the old bundle. |
| `Not in the store: NOT_STORED_NAME. Nothing was exported.` | `--only` named a secret this machine does not hold. |
| `The secret store is empty. Nothing was exported.` | The machine holds no secrets. This was run on the second machine, before the import. |
| `Usage: npx secretless-ai export --out <file>.secretless-bundle [--only KEY1,KEY2]` | `--out` was missing. This is a usage error. |

Inside an AI agent session `export` is refused before it reads anything. With `CLAUDECODE` set, the same command printed this and exited 1:

```
  Refused: export writes every selected secret to a file whose passphrase the caller chooses.
  An AI agent runtime is set (CLAUDECODE). Run export from your own terminal.
```

Do not ask an assistant to run `export` for you, and do not give one the passphrase.

## 3. Carry the bundle to the second machine

Copy `demo.secretless-bundle` to the second machine. The run used `cp` between the two scratch homes. Between real machines, use whatever you use to move a file of your own. Send the passphrase by another route, or keep it in your head.

Keep the bundle out of every repository. `scan` reports one by its file name, without reading it. Run in the directory that held the bundle (output trimmed):

```
$ npx secretless-ai scan

  Secretless Scanner

  1 credential found

  │ HIGH  Secretless Encrypted Bundle
  │ demo.secretless-bundle:1
  │ demo.secretless-bundle (encrypted secret bundle from export)
  │ Confidence: high (0.95)
  │ Fix: Import it on the machine it was made for, then delete it. Never commit a bundle.
  │ Verify: ls -l demo.secretless-bundle
```

`scan` exited 1 while the bundle was there, and after step 7 it printed `No hardcoded credentials found.`

## 4. On the second machine: import the bundle

Before the import, the second machine held nothing (output trimmed):

```
$ npx secretless-ai secret list

  No secrets stored.
  Scope: global (local backend) — shared across all projects on this machine
```

Run `import` with the bundle, in the directory you copied it to. It asks for the passphrase once:

```
$ npx secretless-ai import demo.secretless-bundle

  Secretless Import

  Bundle passphrase:
  Imported 1 secret(s) from demo.secretless-bundle into local:

    + DEMO_MOVE_NAME

  All 1 resolve from this machine's store with the exported values.
  Delete demo.secretless-bundle now that it is imported.
```

`All 1 resolve from this machine's store with the exported values.` confirms the step. After writing, `import` reads each name back from the store and compares it with the bundle, so the line says the names resolve on this machine, not only that they were sent. `into local` names the backend of the second machine. It exited 0.

`import` exits 1 and writes nothing in each of these cases. All three were run before the import above, and `secret list` still printed `No secrets stored.` after them:

| `import` printed | What it means |
|---|---|
| `No passphrase.` and `Nothing was written.` | There was no terminal to ask on and `SECRETLESS_EXPORT_PASSPHRASE` was not set. |
| `The bundle could not be decrypted: the passphrase is wrong, or the file was changed after export.` | Run it again with the passphrase used for `export`. |
| `File not found: nosuch.secretless-bundle` | The path names no file. Run it in the directory that holds the bundle. |

## 5. On the second machine: confirm the name is listed

```
$ npx secretless-ai secret list

  1 secret(s):

    DEMO_MOVE_NAME

  Scope: global (local backend) — shared across all projects on this machine
```

`DEMO_MOVE_NAME` under `1 secret(s):` confirms the move: the second machine lists the same name as the first did in step 1.

To check that a command gets the value without printing it, print its length:

```
$ npx secretless-ai run --only DEMO_MOVE_NAME -- sh -c 'echo "DEMO_MOVE_NAME has ${#DEMO_MOVE_NAME} characters"'
DEMO_MOVE_NAME has 26 characters
```

That is the length `secret set` reported on the first machine in step 1 (`26 chars`).

## 6. When a name is already on the second machine

`import` does not replace a name the store already holds. Running the same import a second time printed this (output trimmed):

```
$ npx secretless-ai import demo.secretless-bundle

  Already in this machine's store: DEMO_MOVE_NAME.

    Nothing was written.

    To replace those names with the values in the bundle:
    Fix:     npx secretless-ai import demo.secretless-bundle --force
```

It exited 1. No name of the bundle is written when any one of them already exists.

To replace the stored values with the ones in the bundle, run the `Fix:` line:

```
$ npx secretless-ai import demo.secretless-bundle --force

  Secretless Import

  Bundle passphrase:
  Imported 1 secret(s) from demo.secretless-bundle into local:

    + DEMO_MOVE_NAME   (replaced)

  All 1 resolve from this machine's store with the exported values.
  Delete demo.secretless-bundle now that it is imported.
```

`(replaced)` after a name says its old value was overwritten. It exited 0. `--force` changes nothing else: `import` still exits 1 and writes nothing when the passphrase is wrong or missing, or the file is not there.

## 7. Delete the bundle on both machines

Both commands end by telling you to delete the bundle. Remove it on each machine with the command your system uses to delete a file; the run used `rm demo.secretless-bundle` in each scratch home. Then confirm the second machine still holds the name:

```
$ npx secretless-ai secret list

  1 secret(s):

    DEMO_MOVE_NAME

  Scope: global (local backend) — shared across all projects on this machine
```

The first machine printed the same list: `export` copies, and it removes nothing from the store it reads. If the bundle or its passphrase reached a place it should not have, delete the bundle there and rotate every secret it held.

## What this does not do

- **Descriptions and metadata are not carried.** What `secret set --description` or `--meta` recorded stays on the first machine. After the import, `secret show` on the second machine printed (output trimmed):

  ```
  $ npx secretless-ai secret show DEMO_MOVE_NAME

    DEMO_MOVE_NAME

      No description or metadata recorded.
      Value        stored (local backend), never printed by this command
  ```

  Record them again on the second machine with `secret set` and the same flags.
- **The backend setting is not carried.** The names go into whichever backend the second machine uses, and the `Imported` line names it.
- **`import` is not refused in an AI agent session.** Only `export` is. With `CLAUDECODE` and `SECRETLESS_EXPORT_PASSPHRASE` both set, `import --force` imported the bundle and exited 0. Run both commands in your own terminal, where the passphrase is typed at a prompt and never reaches an assistant.
- **Nothing is removed from the first machine.** It keeps its secrets after the export.
- **No value is printed.** `export`, `import`, `secret list` and `secret show` print names only.
