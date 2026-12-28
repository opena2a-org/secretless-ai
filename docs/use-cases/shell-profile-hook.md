# The shell profile hook: what adds it, what it exports, how to check for it and how to remove it

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, `secretless-ai`, at least one secret stored with `secret set`

`secretless-ai secret set` can add one hook to a shell profile outside your project. The hook exports every stored secret as an environment variable in each new terminal, so every program you start there can read them. This page answers four questions about it: what adds it, what it writes, how to tell whether it is there, and how to take it out. It ends with the way to give one command one secret without the hook.

Every output on this page is the real output of the source build at version 0.24.0, run as `secretless-ai`, the name the package's `bin` entry gives it. The last part of section 5 was captured from a later source build and says so. Each run used a new empty temporary home directory, with `SECRETLESS_OS_KEYCHAIN=off` and `OPENA2A_TELEMETRY=off`, so no real profile file, keychain entry or setting was read or changed. With the keychain off, the run first chose the encrypted file with `secretless-ai backend set local`. The runs were on macOS with `SHELL=/bin/zsh`. The secret was named `EXAMPLE_API_KEY` and held the text `placeholder-value`, which is not a credential. Output that would show a value is cut to the names. Where the output held the location of the build on the machine that made the capture, it is shown as `/path/to/secretless-ai`, and the path of `node` as `/path/to/node`.

## 1. Which commands offer or write the hook, and when

One command can write the hook: `secret set`, after it stores the value. No other command writes this hook: not `init`, not `status`, not `run`. (`doctor --fix` moves plain-text secret exports between profiles; it is a different change and adds no hook.)

| How `secret set` ran | What happens to the profile |
|---|---|
| In a terminal, no flag | It asks `Add a hook to ~/.zshenv that exports every stored secret in each new shell? [y/N]`. Only `y` or `yes` writes the hook. `n`, `no`, an empty answer or anything else leaves the profile as it is. |
| With `--no-shell-hook` | It does not ask and does not touch the profile. |
| With the value piped in, so there is no terminal to ask on | It does not ask and does not touch the profile. The next `secret set` run in a terminal asks again. |

The profile is `~/.zshenv` on macOS or when `SHELL` ends in `/zsh`, and `~/.bashrc` otherwise. A profile that already has a line that runs `secretless-ai env` gets no second one, and the question is not asked.

### On a terminal

The question needs a terminal. It was captured by running `secret set EXAMPLE_API_KEY` in a pseudo-terminal, typing the value at the hidden prompt, then answering `y`. The question line is the wording in the source (`ensureShellHook` in `src/commands/secrets.ts`). Output:

```
  Enter value for EXAMPLE_API_KEY (input hidden): 
  Stored: EXAMPLE_API_KEY (17 chars, printable ASCII)
  Add a hook to ~/.zshenv that exports every stored secret in each new shell? [y/N] 
  Shell hook installed in ~/.zshenv
  secretless-ai is not on PATH, so the hook runs this copy by its full path:
    /path/to/secretless-ai/dist/cli.js
  If that copy is removed (clearing the npm cache removes an npx copy), new terminals
  receive no secrets until a `npx secretless-ai secret set` in a terminal updates the hook. To keep a copy: npm install -g secretless-ai
  Run: source ~/.zshenv   (or open a new terminal)
  To give one command this secret:  secretless-ai run --only EXAMPLE_API_KEY -- <command>
```

With `secretless-ai` on `PATH` the three lines about the full path are not printed.

### With a value piped in

```bash
printf 'placeholder-value' | secretless-ai secret set EXAMPLE_API_KEY
```

It exited 0 and printed this. The home directory held no `.zshenv` afterwards:

```
  Stored: EXAMPLE_API_KEY (17 chars, printable ASCII)
  Shell profile not changed: there is no terminal to ask on before editing ~/.zshenv.
  To give one command this secret:  secretless-ai run --only EXAMPLE_API_KEY -- <command>
  The next `secretless-ai secret set` run in a terminal asks again.
```

### With --no-shell-hook

```bash
printf 'placeholder-value' | secretless-ai secret set EXAMPLE_API_KEY --no-shell-hook
```

It exited 0 and printed this. The home directory held no `.zshenv` afterwards:

```
  Stored: EXAMPLE_API_KEY (17 chars, printable ASCII)
  Shell profile not changed (--no-shell-hook).
  To give one command this secret:  secretless-ai run --only EXAMPLE_API_KEY -- <command>
```

## 2. The lines the hook adds, and what a new terminal exports

After the `y` above, `~/.zshenv` held an empty first line and these two lines, which is all the hook adds:

```
# secretless-ai: auto-load secrets from vault
eval "$('/path/to/node' '/path/to/secretless-ai/dist/cli.js' env 2>/dev/null)"
```

The second line runs `secretless-ai env`, which prints one `export NAME='value'` line for every stored secret, and `eval` runs those lines in the new shell. The command is written with absolute paths to `node` and to the CLI, because a new terminal reads `~/.zshenv` before `PATH` is complete. A profile written by an older version can hold the shorter line `eval "$(secretless-ai env 2>/dev/null)"`, which needs `secretless-ai` on `PATH`. Standard error is discarded, so a failing `env` leaves no message in your terminal and exports nothing.

What `env` prints is every stored secret, with its value, so the output is not shown here. Cut to the names:

```bash
secretless-ai env | cut -d= -f1
```

```
export EXAMPLE_API_KEY
```

A new zsh then holds the variable. This was run as `zsh -c`, which reads `~/.zshenv`:

```bash
zsh -c 'echo "${#EXAMPLE_API_KEY} chars"'
```

```
17 chars
```

Three things follow from the line. Every stored secret is exported, not one you choose. Every program started from that terminal inherits them, which is the widening the hook makes. And a secret whose name is not a valid shell variable name (one with a `-`) is skipped, with a comment line naming it.

`secretless-ai env` refuses to print when it runs inside a known AI agent (Claude Code, Cursor, Aider), so a shell an agent starts exports nothing from the hook. That check is in the source (`src/commands/env-run.ts`). A `zsh -c` run with the Claude Code variables set exported nothing in this capture.

## 3. How to check whether the hook is installed

Neither `doctor` nor `status` reports on the hook. With the hook in place, `doctor` printed this for the profile:

```
  Shell profiles:
    + ~/.zshenv (RECOMMENDED): no keys
    - ~/.zshrc (interactive-only): not found
    - ~/.zprofile (login-only): not found
```

`no keys` says the profile has no plain-text secret exports in it. It does not say the hook is there, and the same line is printed for a `~/.zshenv` without it. `status` printed no line about the shell profile either. Check the file itself:

```bash
grep -n secretless-ai ~/.zshenv
```

With the hook:

```
2:# secretless-ai: auto-load secrets from vault
3:eval "$('/path/to/node' '/path/to/secretless-ai/dist/cli.js' env 2>/dev/null)"
```

Without it, `grep` prints nothing and exits 1. Use `~/.bashrc` on Linux or with bash. To see whether a new terminal holds a secret without printing it, use the `zsh -c` line from part 2 and look for a count above 0.

## 4. How to remove it

The tool has no command that removes the hook. `secret rm` is for a stored secret, not the profile, and `hook uninstall` removes the git pre-commit hook, which is a different thing. Remove the hook by hand: open `~/.zshenv` (or `~/.bashrc`) and delete these two lines, the comment and the `eval` line under it:

```
# secretless-ai: auto-load secrets from vault
eval "$('/path/to/node' '/path/to/secretless-ai/dist/cli.js' env 2>/dev/null)"
```

Delete both. A comment left alone is taken by the next `secret set` for a hook with no command under it, and it offers to write one again. The empty first line the hook wrote is yours to keep or delete.

After the two lines were deleted, a new zsh held nothing:

```bash
zsh -c 'echo "${#EXAMPLE_API_KEY} chars"'
```

```
0 chars
```

The stored secrets are not changed by this. `secret list` still showed `EXAMPLE_API_KEY`. A terminal that was already open keeps the variables it exported until you close it.

## 5. Declining the hook: run --only

Answer `n`, or pass `--no-shell-hook`, and give a command only the secret it needs:

```bash
secretless-ai run --only EXAMPLE_API_KEY -- sh -c 'echo "${#EXAMPLE_API_KEY} chars"'
```

```
17 chars
```

`run` puts the named secret in the environment of that one command, and no other secret and no later program sees it. It refuses to start a command that has a secret value of eight characters or more on its command line unless you give `--allow-argv`; let the command read the variable instead, as above.

For a trial of the tool, decline the hook. Without it your terminal holds no stored secret, so the only way one reaches a program is a `run` you typed, and what each command received is what its `--only` names.

### In a terminal the hook has loaded

With the hook in place every stored secret is already a variable of the terminal, and a command started there inherits all of them. `run --only` bounds that too: a variable named after a stored secret that `--only` did not name is left out of the command's environment, and one line on standard error names it.

The outputs in this part come from a later source build, also at version 0.24.0, with a second secret stored as `OTHER_EXAMPLE_KEY`, 19 characters of placeholder text, and the two hook lines of part 2 in `~/.zshenv`. Each command ran as `zsh -c`. The terminal holds both:

```bash
echo "${#EXAMPLE_API_KEY} chars, ${#OTHER_EXAMPLE_KEY} chars"
```

```
17 chars, 19 chars
```

A command started with `run --only EXAMPLE_API_KEY` holds the one it named:

```bash
secretless-ai run --only EXAMPLE_API_KEY -- sh -c 'echo "${#EXAMPLE_API_KEY} chars, ${#OTHER_EXAMPLE_KEY} chars"'
```

```
secretless: --only left OTHER_EXAMPLE_KEY out of the command's environment: it is a stored secret this shell exports, and --only did not name it.
17 chars, 0 chars
```

Without the hook the same command printed `17 chars, 0 chars` and no first line, since the terminal had nothing to leave out.

What this boundary does and does not cover:

- It is drawn by name. A variable named after a stored secret is left out whatever value the terminal gave it, since comparing values would mean reading a secret nobody asked for. To pass one on, add its name to `--only`.
- It covers the names in the store `run` reads. A variable with any other name is inherited as before, and that includes a credential you exported yourself or one that belongs to another profile.
- It applies to `run --only`. A command started without `run`, or with `run` and no `--only`, holds every stored secret in a terminal the hook has loaded.
- It changes the command's environment only. The terminal keeps its variables, and so does every other program started from it.
