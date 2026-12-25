# Run doctor: when to run it, what each line means and the command that fixes it

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, `secretless-ai`

`secretless-ai doctor` reads your shell profiles, the environment it was started in and the usual git credential files, and says whether the API keys you export reach programs started without an interactive shell (Claude Code's Bash tool, CI, Docker), whether a profile holds a secret in plain text, and whether git keeps a credential in plain text. It prints names and line numbers, never a value. This page shows what it prints in each state, what each line means, the command that fixes each problem, and what the run prints after the fix.

Every output on this page is the real output of the source build at version 0.23.1, run as `secretless-ai`, the name the package's `bin` entry gives it. Each state was set up in its own new, empty temporary home directory, with a temporary project directory as the working directory, `SECRETLESS_OS_KEYCHAIN=off` and `OPENA2A_TELEMETRY=off`, and no other variable from the machine's environment, so no real profile, credential file, keychain entry or setting was read or changed. The runs were on macOS with `SHELL=/bin/zsh`. Each key or secret a profile exported, and each value stored with `secret set`, was the text `placeholder-value`, which is not a credential, and the git credential file held one line for the host `git.example.com` with placeholder text in it. Those files are described here, not shown.

## When to run it

- A key works when you type a command in your terminal, but the same command fails when Claude Code, a CI job, a Docker build or a script runs it.
- You added the shell profile hook, or edited a profile, and a new terminal does not behave as you expected. The hook itself is covered in [The shell profile hook](shell-profile-hook.md): `doctor` does not report on it (part 3 of that page shows why), so check for it the way that page does.
- `status` or `verify` prints `Diagnose: npx secretless-ai doctor`.
- You want to know whether a profile or a git credential file on this machine holds a secret in plain text.

## The command

```bash
secretless-ai doctor
secretless-ai doctor --fix
```

`--fix` and `-h`/`--help` are the only flags. `--fix` copies export lines of known API keys from a profile your shell does not read for every subprocess into the one it does (part 3). It changes nothing else: not a plain-text secret, not a git credential file, not a git setting.

Which profiles it reads depends on the shell. With zsh, or on macOS when `SHELL` names neither zsh nor bash, it reads `~/.zshenv` (marked `RECOMMENDED`, read by every zsh), `~/.zshrc` (`interactive-only`) and `~/.zprofile` (`login-only`). With bash it reads `~/.bashrc` (`RECOMMENDED`), `~/.bash_profile` and `~/.profile` (both `login-only`). On Windows it reads the two PowerShell `$PROFILE` files.

## 1. A clean run

In an empty home directory, `secretless-ai doctor` printed this and exited 0:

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
           Fix: Store one: npx secretless-ai secret set NAME

  Git credentials:
    + No plaintext credential in ~/.git-credentials, ~/.config/git/credentials, ~/.netrc, ~/_netrc
    + No credential.helper set to store

  No keys stored yet. Store one: npx secretless-ai secret set NAME

```

What each line means:

| Line | Meaning |
|---|---|
| `Platform:` and `Shell:` | The operating system and the shell name taken from `SHELL`. The shell decides which profiles are read. |
| `- ~/.zshenv (RECOMMENDED): not found` | `-` means the file does not exist. The tag says which profile is read by every shell of that kind (`RECOMMENDED`), only by interactive shells (`interactive-only`), or only by login shells (`login-only`). |
| `+ ~/.zshenv (RECOMMENDED): no keys` | `+` means the file was read. `no keys` means it has no export of a known API key name or of a name that ends in `TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `PASS`, `KEY`, `APIKEY` or `CREDENTIAL(S)`. It does not say whether the shell profile hook is there. |
| `+ ~/.zshrc (interactive-only): 1 key(s)` | The file has that many such exports. Each one is listed under it by name and line number. |
| `? ~/.zshenv (RECOMMENDED): could not be read (EACCES), not checked` | The file exists but could not be read (part 6). |
| `[INFO] No API keys found ...` | No known key is set in the environment or exported from a profile. This is the state of a new install, not an error. |
| `Git credentials:` | The four files git or `curl` can keep a credential in, and whether git's `credential.helper` is `store`. `+` means nothing was found (part 5). |
| The last line | The verdict. With no key anywhere it reports what the secret store holds: `No keys stored yet` when it holds nothing. |

After `secret set` had stored one secret, the profiles and the environment still held no key, and the verdict named the store instead. Exit code 0:

```
  No API keys found in the environment or in shell profiles. The secret store (local backend) holds 1 secret. List them: npx secretless-ai secret list
```

A machine where you keep every key in the store, and none in a profile, ends this way. It is the clean state this tool is for.

## 2. A key in the interactive-only profile: BROKEN

`~/.zshrc` held a comment on line 1 and an export of `ANTHROPIC_API_KEY` on line 2. The environment did not hold the variable, as in a subprocess that never read `~/.zshrc`. `secretless-ai doctor` printed this and exited 1:

```
  Secretless Doctor

  Platform: darwin
  Shell:    zsh

  Shell profiles:
    - ~/.zshenv (RECOMMENDED): not found
    + ~/.zshrc (interactive-only): 1 key(s)
        ANTHROPIC_API_KEY (line 2)
    - ~/.zprofile (login-only): not found

  Findings:
    [ERROR] ANTHROPIC_API_KEY is in ~/.zshrc (interactive-only) but not available in subprocesses
           Fix: Move the export line from ~/.zshrc to ~/.zshenv

  Git credentials:
    + No plaintext credential in ~/.git-credentials, ~/.config/git/credentials, ~/.netrc, ~/_netrc
    + No credential.helper set to store

  BROKEN: Keys are not available to subprocesses.

  Run `npx secretless-ai doctor --fix` to auto-fix.

```

`[ERROR]` means a program that does not start an interactive zsh (Claude Code's Bash tool, a CI step, `zsh -c`) will not see the key. A known key is one of the provider key names the tool's scanner knows, such as `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`.

When the same profile held the key and the environment `doctor` ran in also held it, as in a terminal that read `~/.zshrc`, the finding was a warning instead. Exit code 1:

```
  Findings:
    [WARN] ANTHROPIC_API_KEY works in your terminal but may fail in subprocesses (CI, Docker, Claude Code Bash)
           Fix: Move the export line to ~/.zshenv

  ...

  DEGRADED: Keys work in your terminal but may fail in subprocesses.

  Run `npx secretless-ai doctor --fix` to auto-fix.
```

With bash, the profile `doctor` recommends, `~/.bashrc`, is also the one a key is reported in, so there is no other file to move the line to. The finding, the verdict and exit code 1 are the same, and the fix names lines instead. This is `~/.bashrc` with `[ -z "$PS1" ] && return` on line 1 and the export on line 2, run with `SHELL=/bin/bash` and the key not in the environment:

```
  Findings:
    [ERROR] OPENAI_API_KEY is in ~/.bashrc (interactive-only) but not available in subprocesses
        Verify: env -u OPENAI_API_KEY bash -c '. ~/.bashrc >/dev/null 2>&1; [ -n "${OPENAI_API_KEY:+x}" ] && echo set || echo "not set"'
           Fix: Move line 2 of ~/.bashrc above the interactive check on line 1, which stops a non-interactive bash from reading further, then run the Verify command: it prints "set" when such a shell gets the key
```

The `Verify:` command sources `~/.bashrc` in a non-interactive bash, with the key taken out of that shell's environment first, and prints `set` or `not set`. It never prints the value. When no line `doctor` recognises as an interactive check (`case $- in`, `[ -z "$PS1" ]` or `[[ $- != *i* ]]`) is above the export, the fix names the export's line and says what to do for each answer: on `not set`, move the line above whatever returns early and out of any `if` block or function; on `set`, the line is in place, and a shell that never reads `~/.bashrc`, such as a cron job or a login shell whose `~/.bash_profile` does not source it, still has to source it. `doctor` reports the key the same way in both cases: it does not read `~/.bashrc` the way bash does, so it does not rate a key there as `HEALTHY`. `doctor --fix` copies nothing for a key already in `~/.bashrc`.

## 3. The fix for part 2: doctor --fix

Move the line by hand, as the `Fix:` line says, or let `--fix` copy it. In the home directory of part 2, `secretless-ai doctor --fix` printed the same report as part 2 and then, in place of the verdict:

```
  Auto-fix applied:
    Copied 1 export(s) from ~/.zshrc to ~/.zshenv
      + ANTHROPIC_API_KEY
    Created ~/.zshenv
    Restart your terminal for changes to take effect.

```

It exited 0. `~/.zshenv` did not exist before; afterwards it held an empty first line, the comment `# Added by secretless-ai (moved from wrong shell profile)` on line 2 and the export line from `~/.zshrc`, unchanged, on line 3. `~/.zshrc` was not changed: the line is copied, not moved, so delete it from `~/.zshrc` yourself if you want one copy. With bash the line goes into `~/.bashrc`, above the line that stops a non-interactive bash from reading further (`case $- in`, `[ -z "$PS1" ]` or `[[ $- != *i* ]]`) when the file has one.

A second `secretless-ai doctor` printed this and exited 0:

```
  Secretless Doctor

  Platform: darwin
  Shell:    zsh

  Shell profiles:
    + ~/.zshenv (RECOMMENDED): 1 key(s)
        ANTHROPIC_API_KEY (line 3)
    + ~/.zshrc (interactive-only): 1 key(s)
        ANTHROPIC_API_KEY (line 2)
    - ~/.zprofile (login-only): not found

  Git credentials:
    + No plaintext credential in ~/.git-credentials, ~/.config/git/credentials, ~/.netrc, ~/_netrc
    + No credential.helper set to store

  HEALTHY: All keys correctly configured for subprocess access.

```

`HEALTHY` means every known key exported from a profile is in one every zsh reads. A third run with `--fix` found nothing to copy, wrote nothing, and printed the same `HEALTHY` verdict with exit code 0.

`HEALTHY` is about reaching subprocesses, not about where the value is kept: the key is still written in two profiles, and any program that can read your home directory can read it there. To keep it out of every profile, store it with `secretless-ai secret set ANTHROPIC_API_KEY`, delete its export lines, and give it to a command with `run --only` as [The shell profile hook](shell-profile-hook.md) shows in part 5.

## 4. A secret in plain text in a profile: DEGRADED

`~/.zshenv` held a `PATH` line on line 1 and, on line 2, an export of `EXAMPLE_TOKEN` with its value written out. `EXAMPLE_TOKEN` is not a known key name, but it ends in `TOKEN`. `secretless-ai doctor` printed this and exited 1:

```
  Secretless Doctor

  Platform: darwin
  Shell:    zsh

  Shell profiles:
    + ~/.zshenv (RECOMMENDED): 1 key(s)
        EXAMPLE_TOKEN (line 2)
    - ~/.zshrc (interactive-only): not found
    - ~/.zprofile (login-only): not found

  Findings:
    [WARN] EXAMPLE_TOKEN is stored in plain text in ~/.zshenv (line 2)
        Verify: grep -noE '^[[:space:]]*export[[:space:]]+EXAMPLE_TOKEN=' ~/.zshenv
           Fix: Run: secretless-ai secret set EXAMPLE_TOKEN, then remove line 2 from ~/.zshenv

  Git credentials:
    + No plaintext credential in ~/.git-credentials, ~/.config/git/credentials, ~/.netrc, ~/_netrc
    + No credential.helper set to store

  DEGRADED: A shell profile holds a secret in plain text.

  Store each one with `secretless-ai secret set NAME`, then remove its export line.

```

The warning is given only when the value is written out in the file. An export whose value is looked up when the shell starts (`$(...)`, `$OTHER`, a backtick command) or names a file (`~/`, `/`, `./`, `../`) is listed under its profile but is not a warning. Known key names such as `ANTHROPIC_API_KEY` are not given this warning either; parts 2 and 3 cover them.

The `Verify:` command prints the line number and stops at the `=`, so the value is not printed:

```bash
grep -noE '^[[:space:]]*export[[:space:]]+EXAMPLE_TOKEN=' ~/.zshenv
```

```
2:export EXAMPLE_TOKEN=
```

`--fix` does not handle this one. `secretless-ai doctor --fix` printed the same report, the same `DEGRADED` lines, changed no file and exited 1. The fix is the one on the `Fix:` line. Store the value; `secret set` asks for it at a hidden prompt:

```bash
secretless-ai secret set EXAMPLE_TOKEN
```

Then delete line 2 from `~/.zshenv` in your editor. After that, `secretless-ai doctor` printed this and exited 0:

```
  Secretless Doctor

  Platform: darwin
  Shell:    zsh

  Shell profiles:
    + ~/.zshenv (RECOMMENDED): no keys
    - ~/.zshrc (interactive-only): not found
    - ~/.zprofile (login-only): not found

  Findings:
    [INFO] No API keys found in the environment or in shell profiles.

  Git credentials:
    + No plaintext credential in ~/.git-credentials, ~/.config/git/credentials, ~/.netrc, ~/_netrc
    + No credential.helper set to store

  No API keys found in the environment or in shell profiles. The secret store (local backend) holds 1 secret. List them: npx secretless-ai secret list

```

The `[INFO]` line has no `Fix:` here because the store already holds a secret. A terminal that was already open keeps the variable until you close it.

## 5. A credential in a git credential file

`~/.git-credentials` held one line for `git.example.com`, and `~/.gitconfig` set `credential.helper` to `store`. `secretless-ai doctor` printed this (the profile part is as in part 1) and exited 0:

```
  Git credentials:
    [WARN] ~/.git-credentials holds 1 plaintext credential line (line 1) for git.example.com
           Verify: grep -c @ ~/.git-credentials
           Fix:    1. Revoke that token at the provider (git.example.com) and create a new one
                   2. npx secretless-ai secret set GIT_EXAMPLE_COM_TOKEN
                   3. npx secretless-ai git-credential install --host git.example.com --name GIT_EXAMPLE_COM_TOKEN
                   4. rm ~/.git-credentials
    [WARN] credential.helper is `store` in ~/.gitconfig: git writes every credential it uses to ~/.git-credentials in plaintext
           Verify: git config --show-origin --fixed-value --get-all credential.helper store
           Fix:    1. git config --file ~/.gitconfig --fixed-value --unset-all credential.helper store
                   2. For each host you reach over HTTPS: npx secretless-ai git-credential install --host <host> --name <NAME>

  No keys stored yet. Store one: npx secretless-ai secret set NAME

```

These warnings do not change the verdict or the exit code: the run exited 0 with them, because the verdict is about shell profiles only. Read the `Git credentials:` block even when the last line looks clean. `--fix` changes none of these files; a `doctor --fix` run printed the same block and left both files as they were.

The first `Verify:` printed `1`, the number of lines with an `@`, and no line. The second printed the file the setting comes from and the word `store`. Follow the numbered steps in order. Revoke the token first, because it has been readable in that file; then store the new one and point git at it with `git-credential install`; then remove the setting and the file:

```bash
git config --file ~/.gitconfig --fixed-value --unset-all credential.helper store
rm ~/.git-credentials
```

After those two commands, `secretless-ai doctor` printed this block and exited 0:

```
  Git credentials:
    + No plaintext credential in ~/.git-credentials, ~/.config/git/credentials, ~/.netrc, ~/_netrc
    + No credential.helper set to store
```

For `~/.netrc` the `Verify:` command counts `password` lines instead of `@`. A file that exists but cannot be read is reported as `exists but was not read`, with `ls -l` as the `Verify:` command.

## 6. Other endings

A profile that exists but cannot be read is marked `?` and was not checked. With `~/.zshenv` unreadable, the run ended like this and exited 0:

```
    ? ~/.zshenv (RECOMMENDED): could not be read (EACCES), not checked
  ...
  No keys found in the profiles that were read. Store one: npx secretless-ai secret set NAME

  Not checked: ~/.zshenv (EACCES). Export lines in these files were not read.
  Make the file(s) readable, then run `npx secretless-ai doctor` again.

```

Give yourself read access to the file (for example `chmod u+r ~/.zshenv`) and run it again. Until then, nothing in that file was checked.

When `~/.secretless-ai/config.json` names a backend this version does not implement, the secret store is not read. The run ended like this and exited 1:

```
  Findings:
    [INFO] No API keys found in the environment or in shell profiles.
           Fix: Choose a backend this version implements: npx secretless-ai backend set local
  ...
  No API keys found in the environment or in shell profiles. Stored secrets not read: backend quantum-vault is not supported by this version. Fix: npx secretless-ai backend set local

```

[Storage backends](storage-backends.md) covers that state and the switch back.

## Exit codes, as observed

| State | Last line | Exit code |
|---|---|---|
| No key anywhere, store empty or holding secrets | `No keys stored yet ...` or `... holds 1 secret ...` | 0 |
| Every known key in a profile every shell reads | `HEALTHY: ...` | 0 |
| A known key only in an interactive-only or login-only profile, not in the environment | `BROKEN: ...` | 1 |
| The same, with the key in the environment | `DEGRADED: Keys work in your terminal ...` | 1 |
| `--fix` copied at least one export line | `Restart your terminal ...` | 0 |
| A secret written out in a profile | `DEGRADED: A shell profile holds a secret in plain text.` | 1 |
| A git credential file or `credential.helper` set to `store`, profiles clean | The profile verdict | 0 |
| A profile that could not be read | `Not checked: ...` | 0 |
| A backend this version does not implement | `Stored secrets not read: ...` | 1 |
