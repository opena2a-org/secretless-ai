# Named profiles: choose a store, list every store, read a miss hint

**Time:** 5 minutes
**Prerequisites:** two stores you want to keep apart, such as one on this machine and one your team shares

A named profile is a store you name in your user config. `run`, `env` and `secret` use one profile at a time, and you choose which one. `secret list --all-profiles` lists the names that every profile holds. When the profile in use does not hold a name but another profile does, the miss names that profile and gives the command that reads it there. The prompt check compares a prompt with every profile, whichever one is chosen.

Every command on this page was run, in the page's order, against the tool built from this repository. The full output and the exit code of each are in [the captured run](../captures/named-profiles.txt). Blocks marked trimmed leave out lines.

## Which version has it

`package.json` in this repository is at version 0.23.1. `CHANGELOG.md` lists named profiles under `[Unreleased]`, as part 1 (a profile is chosen for use, and the checks compare against every profile) and part 3 (names across profiles, and the miss that names the profile holding the name). So the published package may not have them yet. Until a release lists them, build from source, as [Install: From source](../install.md#from-source) shows, and write `node dist/cli.js` wherever this page says `npx secretless-ai`.

## What a profile is

A profile is an entry under `profiles` in your user config, `~/.secretless-ai/config.json`. Each one names a `backend` (`local`, `keychain`, `1password`, `vault` or `gcp-sm`). A `gcp-sm` profile must also name its `gcp.projectId`, and it may name an identity: `identity.adcAccount` or `identity.serviceAccountKey`, not both. The other backends take no `gcp` or `identity` settings. A profile name is letters, digits, `_` and `-`, up to 64 characters. `defaultProfile` names the profile to use when nothing else chooses one.

The samples on this page use this config:

```json
{
  "backend": "local",
  "profiles": {
    "home": { "backend": "local" },
    "team": { "backend": "vault" }
  }
}
```

`home` is the encrypted file store on this machine. `team` is a Vault KV v2 store, read with `VAULT_ADDR` and `VAULT_TOKEN` as the [vault backend](bring-your-own-vault.md) always is. For these runs, `VAULT_ADDR` pointed at a Vault-compatible stand-in on 127.0.0.1.

A profile carries only its backend and, for `gcp-sm`, its project and identity. It names no file of its own, so two `local` profiles read the same store. With `home` and `spare` both set to `local`, `secret list --all-profiles` lists the same names for both (output trimmed):

```
  Profile home (local backend): 1 secret(s)
    DEMO_HOME_NAME

  Profile spare (local backend): 1 secret(s)
    DEMO_HOME_NAME
```

## Choose the profile a command uses

`run`, `env` and every `secret` subcommand use one profile. The first of these that is set chooses it:

1. `--profile NAME` on the command line.
2. The `SECRETLESS_PROFILE` environment variable.
3. A `profile: NAME` line in the repository's `.secretless` file, but only once you have trusted that file with `secretless-ai trust`.
4. `defaultProfile` in `~/.secretless-ai/config.json`.

With none of them set, the command uses the store the config names without a profile (`backend` in the same file), as it did before profiles existed.

To store a value in one profile and read it from there:

```bash
npx secretless-ai secret set DEMO_TEAM_NAME --profile team
npx secretless-ai run --profile team --only DEMO_TEAM_NAME -- sh -c 'echo "DEMO_TEAM_NAME has ${#DEMO_TEAM_NAME} characters"'
```

`secret set` asks for the value in a terminal, or reads it from standard input when it is piped in, as it was for this run. The `run` printed only the length of the value and exited 0. Until your config defines the profile `team`, `secret set` and `run` each exit 1 and read or write nothing.

A profile that is not defined is an error. Nothing falls back to another store:

```
$ npx secretless-ai secret list --profile nosuch

  Error: Profile "nosuch", named by --profile, is not defined in /tmp/named-profiles/home/.secretless-ai/config.json. Defined: home, team. Nothing was read or written.
```

The exit code is 1.

### A profile line in the repository

A repository can name its profile in `.secretless`:

```
profile: team
```

That line is not followed until you trust the file. Until then, each command prints one line saying so and uses the next source in the list. Here none is set, so the command used the store the config names, which does not hold the name (output trimmed):

```
$ npx secretless-ai run --only DEMO_TEAM_NAME -- sh -c 'echo "DEMO_TEAM_NAME has ${#DEMO_TEAM_NAME} characters"'
Secretless: the profile line in /private/tmp/named-profiles/work/.secretless is not followed because you have not trusted that file; to trust it, run: secretless-ai trust

  Error: Requested secret not found in the store: DEMO_TEAM_NAME
```

It exited 1, and the command after `--` was not run.

Trust it from the repository:

```
$ npx secretless-ai trust

  Trusted /private/tmp/named-profiles/work/.secretless (sha256 f961645fb6fb76b6...).
  Its profile: line is now followed. A change to the file untrusts it again.
```

`trust` exits 1 and trusts nothing when the project has no `.secretless` file.

The same `run` then found `DEMO_TEAM_NAME` in `team` and exited 0. Trust is kept in `~/.secretless-ai/trusted-repositories.json` as the file's path and the sha256 of its bytes. After the line was changed to `profile: team # shared store`, the next `run` printed the "not followed" line again.

## List the names in every profile

`secret list` lists the profile in use. `secret list --all-profiles` lists the names in each profile's store and marks the one that is selected. Here `defaultProfile` was `home`:

```
$ npx secretless-ai secret list --all-profiles

  Profile home (local backend, selected): 1 secret(s)
    DEMO_HOME_NAME

  Profile team (vault backend): 1 secret(s)
    DEMO_TEAM_NAME

  Names only; values are never printed.
```

It exits 0. Add `--json` for the same list as JSON: one entry per profile with its `name`, `backend`, `selected`, `count`, `secrets` (the names) and `error`. It lists names only. It cannot be combined with `--long`, `--app`, `--needs-rotation` or `--profile`: with any of them, `secret list --all-profiles` exits 2:

```
$ npx secretless-ai secret list --all-profiles --profile home

  --all-profiles lists the names of every profile and cannot be combined with --profile. Nothing was listed.
```

When a profile's store cannot be read, that profile is marked `NOT READ` with the reason, the other profiles are still listed, and the exit code is 1. Here the Vault stand-in was stopped:

```
$ npx secretless-ai secret list --all-profiles

  Profile home (local backend, selected): 1 secret(s)
    DEMO_HOME_NAME

  Profile team (vault backend): NOT READ: fetch failed

  Names only; values are never printed.
  A profile marked NOT READ was not listed, so this list is incomplete.
```

## What a miss hint means

When `run --only NAME` or `secret get NAME` finds nothing in the store it uses, it asks the other profiles for their names. If one of them holds the name, the miss names that profile and gives the command that reads the name there. The miss is still a miss: nothing was injected or printed, and the exit code is 1.

With `home` chosen and the name stored only in `team` (output trimmed):

```
$ npx secretless-ai run --profile home --only DEMO_TEAM_NAME -- sh -c 'echo "DEMO_TEAM_NAME has ${#DEMO_TEAM_NAME} characters"'

  Error: Requested secret not found in the store: DEMO_TEAM_NAME

  Nothing was injected and the command was not run.

  DEMO_TEAM_NAME is stored in profile team, not in profile home.
  To use it:  secretless-ai run --profile team --only DEMO_TEAM_NAME -- <command>
```

When no profile is chosen, the hint says `not in the store the config names` in place of `not in profile home`.

`secret get` prints the same kind of hint. The sample was captured without a terminal, where `secret get` stops before it looks up the name unless you give `--force`. Inside an AI agent such as Claude Code, `secret get --force` is refused, so run it in your own shell:

```
$ npx secretless-ai secret get --force DEMO_TEAM_NAME --profile home
  Secret not found: DEMO_TEAM_NAME
  DEMO_TEAM_NAME is stored in profile team, not in profile home.
  To use it:  npx secretless-ai secret get DEMO_TEAM_NAME --profile team
```

To resolve it, run the command the hint gives, which chooses the profile that holds the name. You can also choose that profile with `SECRETLESS_PROFILE`, a trusted `profile:` line or `defaultProfile`. If the value belongs in the profile you chose, store it there with `secret set NAME --profile <that profile>`. `run --only` compares names without regard to case, so its hint does too.

To build the hint, the other profiles are asked for their names only. No value from another profile is read, compared or printed. A profile whose store cannot be read adds no hint. With the Vault stand-in stopped, the same `secret get` printed only `Secret not found: DEMO_TEAM_NAME` and exited 1.

## The checks compare against every profile

Once you define a profile, the prompt check (`secretless-ai hook --check-prompt`, run by the Claude Code prompt hook) compares a prompt with the store the config names and with every profile's store. It ignores which profile `--profile`, `SECRETLESS_PROFILE`, `.secretless` or `defaultProfile` chooses. With `SECRETLESS_PROFILE=home`, a prompt holding the value stored in `team` was blocked with exit 2:

```
Secretless: prompt not sent: it holds the value of your stored secret DEMO_TEAM_NAME. Refer to it by name instead: write $DEMO_TEAM_NAME in the prompt.
```

When a profile's store cannot be read, the prompt is blocked and that profile is named, even if the prompt holds no stored value:

```
Secretless: prompt not sent: the stored values of profile team (fetch failed) could not be read, so the prompt was not compared with them. Check that store, then send the prompt again.
```

`clean` and `watch` use the stores for less. They find credentials in transcripts by pattern, and only the values they redact are compared with every profile's store. A stored value that matches no credential pattern is not found, and with nothing redacted no store is read. With the Vault stand-in stopped, `clean` on a transcript that held the value stored in `team`, which matches no pattern, printed this and exited 0 (output trimmed):

```
  No credentials found. Transcripts are clean.
```

When `clean` has redacted something and a profile's store cannot be read, it exits 1. With the stand-in still stopped, it redacted a made-up key, ended with this line and exited 1 (output trimmed):

```
  Not compared: profile team (fetch failed). The run exits 1 until every profile's store can be read.
```

`watch` was not run for this page; that part is from its source. If you define no profile, every check works as it did before.

## What this does not do

- **`status` does not name the chosen profile yet.** With `SECRETLESS_PROFILE=team` set, its `Resolved` block still reads `Profile   none (default)` and names the backend from the config. `status` takes no `--profile` option and refuses it with `Unknown option: --profile`.
- **`secret list --all-profiles` shows names only.** It does not show descriptions or metadata, and it cannot be combined with `--long`, `--app`, `--needs-rotation` or `--profile`.
- **A miss hint never reads values.** It names the profile that holds the name, and nothing more.
- **An unreadable profile gives no hint.** The miss then reads as if no profile held the name. Run `secret list --all-profiles` to see which profile was `NOT READ`.
- **Two `local` profiles are one store.** A profile names no file of its own, so `home` and `spare` above list the same names. Keep each profile on a store of its own.
