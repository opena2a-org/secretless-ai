# Move a project off its .env file: import it, check it, run a command with it

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source))

A project with a `.env` file keeps its values in a plain file. `import` copies each entry of that file into your storage backend, `secret list` shows the names that were stored, and `run` starts a command with the stored values in its environment. [Migrate from .env](migrate-from-dotenv.md) covers the wider move: scanning, `.gitignore` and the deny rules. This page runs the three commands once, end to end, and shows what each one printed, including a name that is not stored and the way back.

Every output block below is the real output of the source build at version 0.23.1, trimmed where long. The run used a new temporary home directory and a new temporary project, so nothing of the machine running it was read or written. The temporary home is shown as `<HOME>`.

## 1. Make a throwaway home and a sample .env

Run these from the root of the repository, after `npm run build`. `sl` is a shell function that runs the built CLI from the project folder with the throwaway home in place of yours. `SECRETLESS_OS_KEYCHAIN=off` keeps it away from the OS keychain:

```bash
export REPO="$PWD"
export SANDBOX="$(mktemp -d)"
mkdir -p "$SANDBOX/app" "$SANDBOX/home"
sl() { (cd "$SANDBOX/app" && HOME="$SANDBOX/home" SECRETLESS_OS_KEYCHAIN=off OPENA2A_TELEMETRY=off node "$REPO/dist/cli.js" "$@"; echo "exit=$?"); }
```

Write a `.env` with two values made up at run time from random bytes, so no real value is written anywhere, and one plain setting:

```bash
(cd "$SANDBOX/app" && node -e '
const c = require("crypto");
require("fs").writeFileSync(".env",
  "# app settings\n" +
  "APP_TOKEN=" + c.randomBytes(12).toString("hex") + "\n" +
  "DB_PASS=" + c.randomBytes(12).toString("hex") + "\n" +
  "PORT=3000\n");')
```

The file, with the values replaced by a placeholder here:

```
# app settings
APP_TOKEN=<value>
DB_PASS=<value>
PORT=<value>
```

With the keychain off, an `import` run now stops and stores nothing:

```bash
sl import .env
```

```
  Secretless Import

  Error: /usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.

  Nothing was read from or written to any store.

  Verify:  printenv SECRETLESS_OS_KEYCHAIN
  Fix:     unset SECRETLESS_OS_KEYCHAIN

exit=1
```

That is the default backend on macOS refusing, not a fault in the file. On your own machine keep the keychain or choose a backend ([Storage backends](storage-backends.md)). This run selects the encrypted local file:

```bash
sl backend set local
```

```
  Backend set to: local

  Run `npx secretless-ai protect-mcp` to re-protect MCP servers with the new backend.
  Or use `npx secretless-ai migrate --from keychain --to local` to migrate existing secrets.

exit=0
```

On your own machine you skip the throwaway home and run the commands below as `npx secretless-ai import .env`, `npx secretless-ai secret list` and `npx secretless-ai run --only NAME -- <command>`.

## 2. Import the file

```bash
sl import .env
```

```
  Secretless Import

  Imported 3 secret(s) from .env:

    + APP_TOKEN
    + DB_PASS
    + PORT

exit=0
```

Every entry is stored, `PORT` included: the tool does not tell a secret from a setting. Comment lines are not entries. The output names each entry and never prints a value.

### What the .env file holds afterwards

Nothing changed. `import` copies and does not edit or delete the file:

```bash
sed 's/=.*/=<value>/' "$SANDBOX/app/.env"
```

```
# app settings
APP_TOKEN=<value>
DB_PASS=<value>
PORT=<value>
```

The values are still in the file in plain text, so an AI tool that can read the file can still read them. Deleting the file, or its lines, is your step, once the checks below pass. [Migrate from .env](migrate-from-dotenv.md) shows `verify` and `.gitignore`, and [Protect my credentials](protect-my-credentials.md) the deny rules for the file. Importing again stores the file's values over the stored ones of the same name without asking.

`import --detect` imports every `.env` file it finds. [Migrate from .env: Step 2](migrate-from-dotenv.md#step-2-import-secrets-into-secure-storage) shows it, and this page does not.

## 3. See which names were stored

```bash
sl secret list
```

```
  3 secret(s):

    APP_TOKEN
    DB_PASS
    PORT

  Scope: global (local backend) — shared across all projects on this machine

exit=0
```

Names only. The list is of the whole store: the scope line says it is shared by every project on the machine, so it also holds anything stored for another project.

## 4. Run one command with one stored value

```bash
sl run --only APP_TOKEN -- sh -c '
  if [ -n "$APP_TOKEN" ]; then echo "APP_TOKEN is set, ${#APP_TOKEN} characters"; else echo "APP_TOKEN is empty"; fi
  if [ -n "${DB_PASS+x}" ]; then echo "DB_PASS is set"; else echo "DB_PASS is not set"; fi'
```

```
APP_TOKEN is set, 24 characters
DB_PASS is not set
exit=0
```

`--only APP_TOKEN` passes that one name to the command and no other stored name. The command here tests the variable and prints its length instead of its value, so the output confirms the value arrived without showing it. The 24 characters are the 12 random bytes in hex. `DB_PASS` is stored, and the command did not get it. Without `--only`, `run -- <command>` passes every stored name. Give `--only` several names with commas.

Your own command reads the variable as it always did, for example `npx secretless-ai run --only APP_TOKEN -- npm start`.

## 5. Ask for a name that is not stored

```bash
sl run --only NOT_STORED -- sh -c 'echo ran'
```

```

  Error: Requested secret not found in the store: NOT_STORED

  Nothing was injected and the command was not run.

  Verify:  secretless-ai secret list
  Fix:     secretless-ai secret set NOT_STORED

exit=1
```

The command did not start, and the exit status is 1. With `--only APP_TOKEN,NOT_STORED` the result is the same: one missing name stops the run, and the stored one is not passed either. A script can rely on the status.

## 6. Undo the import

Remove a stored name:

```bash
sl secret rm APP_TOKEN
sl secret list
```

```
  Removed: APP_TOKEN
exit=0

  2 secret(s):

    DB_PASS
    PORT

  Scope: global (local backend) — shared across all projects on this machine

exit=0
```

`run --only APP_TOKEN` now stops with the message of step 5. A second `secret rm APP_TOKEN` prints `Secret not found: APP_TOKEN` and exits 1.

Going back to the file needs nothing more, because step 2 left it as it was: read it as before, and remove the other names with `secret rm DB_PASS` and `secret rm PORT`. If you had deleted the file or its lines, put them back from where you keep the values: there is no command that writes the store out to a `.env` file. To import again, run `import .env` again, and the three names are stored as in step 2.

## Next steps

- [Migrate from .env](migrate-from-dotenv.md): scan, import every `.env` file, update `.gitignore` and verify
- [Store and use secrets](../managing-secrets.md): describe a stored name, move it to another machine, push it to a cloud store
- [Named profiles](named-profiles.md): keep one project's names apart from another's
