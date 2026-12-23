# Reporting a problem: what to collect, what is safe to paste, and where to send it

Use this page when Secretless did something the docs do not explain: a message that [Troubleshooting](troubleshooting.md) does not list, a command that failed with no hint, or a result that does not match what a page says. A report a maintainer can act on needs a few facts about your machine and the outputs below. This page says what each of those outputs holds, so you can decide what to post before you post it.

The claims about what each command prints come from the CLI built from this repository at version 0.23.1, run on macOS with zsh in a new temporary home directory and a new temporary project directory, with `SECRETLESS_OS_KEYCHAIN=off`, `OPENA2A_TELEMETRY=off`, the `local` backend and one stored secret, `DEMO_API_KEY`, whose value was made at run time. Each output was searched for that value, for the name and for the temporary home directory's path.

## 1. What to collect

- **The version.** Run `secretless-ai --version` (`-v` and `-V` do the same) and copy the first line, such as `secretless-ai 0.23.1`. If you run the tool through `npx`, run `npx secretless-ai --version`, so the version is the one that failed.
- **The operating system** and its version, such as macOS 27.2 or Ubuntu 24.04.
- **The Node.js version**: the output of `node --version`, such as `v26.13.1`.
- **The exact command you ran and everything it printed**, from the command line to the last line of output, and its exit code if you know it (`echo $?` right after the command, in bash or zsh).
- **The output of `secretless-ai doctor`.**
- **The output of `secretless-ai status`**, run in the project where the problem happened.

## 2. What each output holds

| Output | A secret's name | A secret's value | A path under the home directory |
|---|---|---|---|
| `secretless-ai --version` | no | no | no |
| `secretless-ai doctor` | yes, when a shell profile or the environment exports a key | no | yes, written as `~/...` |
| `secretless-ai status` | no | no | yes, written as `~/...` |
| The command you ran | depends on the command | depends on the command | depends on the command |

**`secretless-ai --version`** printed the version and a second line about telemetry, which in the run above was `Telemetry: off (turn on: unset OPENA2A_TELEMETRY  •  details: opena2a.org/telemetry)`. Neither line holds a name, a value or a path.

**`secretless-ai doctor`** with nothing exported printed no secret's name. It reported the store only as a count, `The secret store (local backend) holds 1 secret.` When `~/.zshrc` exported `DEMO_API_KEY` and the same variable was set in the environment, it printed the name four times, with the profile and the line number (`DEMO_API_KEY is stored in plain text in ~/.zshrc (line 1)`), and printed no value. When `~/.git-credentials` held one line with a user name and a token for `git.example.com`, it printed the file, the line number and the host `git.example.com`, and printed neither the user name nor the token. Every path it printed began with `~/`: the profiles it reads and the git credential files it checks. The temporary home directory's full path, which would name your user account, did not appear. Before you post, you may replace a variable name, a host or a file name you would rather not show, such as `DEMO_API_KEY` with `MY_KEY`; say that you did, so the maintainer does not look for the replaced name in the code.

**`secretless-ai status`** printed no secret's name and no value. It printed one path under the home directory, the config file in its `Backend` line (`~/.secretless-ai/config.json`), and the project's `.claude/settings.json` relative to the project. The project directory's own path did not appear. With a credential written in a project file, it printed only a count, `1 credential detected in project files`, and neither the file's name nor the credential. You may replace a path in it before posting, as with `doctor`.

**The command you ran** may print anything, so read its output line by line before you post it. Some commands print a value by design: `secretless-ai env` prints export lines that hold each stored value, so do not post its output. Replace each value with a placeholder such as `<value>`, and keep the rest.

This sample is the start of a `doctor` run in a new home directory with one secret stored and no key exported. It holds no value:

```
  Secretless Doctor

  Platform: darwin
  Shell:    zsh

  Shell profiles:
    - ~/.zshenv (RECOMMENDED): not found
    - ~/.zshrc (interactive-only): not found
    - ~/.zprofile (login-only): not found

  Findings:
    [INFO] No API keys found in the environment or in shell profiles.
```

[Run doctor](use-cases/run-doctor.md) says what each line of `doctor` means.

## 3. What never to paste

- **A secret's value**, whole or in part, in the text of a report or in a file or screenshot you attach. Describe its shape instead, such as "a 40-character token that starts with the provider's prefix".
- **A `.env` file**, or any other file that holds credentials, even one you believe holds only test values.
- **The encrypted store file**, `~/.secretless-ai/store/secrets.enc` with the `local` backend, or anything else from `~/.secretless-ai/store/`. It is encrypted, but it is your secrets, and a maintainer does not need it to act on a report.
- **A saved transcript** of an AI tool session. A transcript records what the tool read and printed, which can include a value.

If you pasted one of these by mistake, delete it, then treat the value as exposed and rotate it at its provider: deleting a post does not remove a copy that was already read or cached. `secretless-ai secret exposed <NAME> --where NOTE` records that it was exposed.

## 4. Where to send it

- **An ordinary problem**, such as a failed command, a wrong message or a doc that does not match the tool, goes to the repository's [issue tracker](https://github.com/opena2a-org/secretless-ai/issues), with what you collected in part 1.
- **A suspected vulnerability**, or a case where Secretless printed a secret's value where the docs say it does not, goes privately by the route that [SECURITY.md](../SECURITY.md) gives. Do not open a public issue for it.
