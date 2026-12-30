# Store a secret where there is no terminal: CI, containers and scripts

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source)), and a value that a person or the CI's own secret store supplies

The usual ways to store a secret each need something a job does not have. `secret set NAME` asks at a hidden prompt, which needs a terminal. `secret set NAME --from-clipboard` needs a clipboard. `import .env` needs a file. This page is for the place where nobody can answer a prompt: a CI job, a container build or a script. It shows the one form that stores a value there, what each other form prints and how it exits, and what to do instead.

Every output block below is the real output of the source build at version 0.23.1, trimmed only where marked. The commands were run in the page's order on macOS, as `node dist/cli.js`, the file `package.json` names as the `secretless-ai` bin, in a new temporary home directory and a new temporary project folder. The environment held only `HOME`, `PATH`, `TMPDIR`, `NO_COLOR=1`, `SECRETLESS_OS_KEYCHAIN=off` and `OPENA2A_TELEMETRY=off`, and standard input was never a terminal. The stored value was the plain placeholder `example-value`, put together at run time from two words. The run never read the machine's clipboard: `PATH` held no clipboard tool, and the one line about an empty clipboard came from a stand-in `pbpaste` that prints nothing.

## When you are in this situation

- The command runs in a CI job, in a container build, from cron, or from a script another program starts.
- Standard input is a pipe, a file or `/dev/null`, so the tool cannot ask a question, and nobody is there to answer one.
- `secret set NAME` ended with `Error: no value provided.` instead of a prompt, or `--from-clipboard` ended with `Nothing was stored.`

If you are at a terminal, this page is not the one you need: run `npx secretless-ai secret set NAME` and type the value at the hidden prompt, as [Getting started](../getting-started.md) shows.

## Which form does what without a terminal

Each row was run. The sections below show the output.

| Form | What happened | Exit |
|---|---|---|
| `secret set NAME` with the value piped in on standard input | Stored the value | 0 |
| `secret set NAME` with nothing on standard input | `Error: no value provided.` Nothing stored | 1 |
| `secret set NAME --from-clipboard` behind a pipe or a redirect | Refused before the clipboard was read. Nothing stored | 2 |
| `secret set NAME --from-clipboard` with no clipboard tool, or an empty clipboard | `Nothing was stored.` | 1 |
| `import .env` where the file exists | Stored every entry of the file. It asks nothing | 0 |
| `import .env` where it does not | `File not found: .env` | 1 |
| `secret set NAME=VALUE` | Stored the value, which was on the command line. See [why to avoid it](#5-why-namevalue-is-the-form-to-avoid) | 0 |

## 1. Pipe the value in

The run first selected the encrypted file store, to keep the temporary home away from the OS keychain. On a Mac a fresh home selects the keychain even with `SECRETLESS_OS_KEYCHAIN=off`, and `secret set` then stores nothing and exits 1. Whether your job needs this step depends on where it runs: [Storage backends](storage-backends.md) shows how to see which backend is in use.

```
$ npx secretless-ai backend set local

  Backend set to: local
  (two lines on `protect-mcp` and `migrate` follow)
```

Then give `secret set` the name as its argument and the value on standard input. In the run a shell variable named `DEMO_VALUE` held the value. In a CI job, the CI's own secret store fills that variable:

```
$ printf '%s' "$DEMO_VALUE" | npx secretless-ai secret set DEMO_CI_NAME
  Stored: DEMO_CI_NAME (13 chars, printable ASCII)
  Shell profile not changed: there is no terminal to ask on before editing ~/.zshenv.
  To give one command this secret:  secretless-ai run --only DEMO_CI_NAME -- <command>
  The next `secretless-ai secret set` run in a terminal asks again.
```

`Stored: DEMO_CI_NAME` confirms the step, and the command exited 0. The line shows the length and kind of the value, never the value: `13 chars` is the length of the placeholder.

Three things keep the value out of sight in this form:

- The script holds the name of a variable, `$DEMO_VALUE`, and not the value. Let the CI's own secret store put the value in that variable for the one step that needs it.
- `printf` is built into the shell, so the value is not an argument of any program a process list shows.
- The tool prints the name and the shape of what it stored, so the job log does not hold the value.

The run also checked these, each exiting 0:

- A value read from a file stored the same way: `npx secretless-ai secret set DEMO_FILE_NAME < value-file` printed `Stored: DEMO_FILE_NAME (13 chars, printable ASCII)`. Use this when the platform hands the job a file and not a variable.
- A line break after the value is not stored. The same value piped with one after it was again stored as `13 chars`.
- Storing a name that exists replaces its value without asking. A 15 character value piped to the same name printed `Stored: DEMO_CI_NAME (15 chars, printable ASCII)`, so a job that runs twice does not stop on the second run.

## 2. Confirm the name was stored

`secret list` prints names only, so it is safe in a job log:

```
$ npx secretless-ai secret list

  1 secret(s):

    DEMO_CI_NAME

  Scope: global (local backend) — shared across all projects on this machine
```

`DEMO_CI_NAME` under `1 secret(s):` confirms it. The scope line names the backend that holds it.

To check that a command gets the value without printing it, print its length:

```
$ npx secretless-ai run --only DEMO_CI_NAME -- sh -c 'echo "DEMO_CI_NAME has ${#DEMO_CI_NAME} characters"'
DEMO_CI_NAME has 13 characters
```

Do not use `secret get` for this check. It prints the value, and without a terminal it stops first: the run got `Blocked -- secret values cannot be read in non-interactive contexts.` and exit 1.

## 3. The forms that stop here

### `secret set NAME` with nothing piped in

Without a terminal there is no prompt. The tool reads standard input to its end, and when that holds nothing it stops:

```
$ printf '' | npx secretless-ai secret set DEMO_BARE_NAME
  Error: no value provided.
  Usage: secretless-ai secret set NAME --from-clipboard
  Or:    cat token.txt | secretless-ai secret set NAME
```

It exited 1 and stored nothing. The run got the same three lines and the same exit with standard input from `/dev/null`, with standard input closed, and with an empty variable piped in. So when a job that pipes a variable prints this, check first that the variable is set in that step.

What to do instead: pipe the value in, as in step 1. The `Usage:` line names `--from-clipboard`, which is for a person at a desk and not for this situation. The `Or:` line is the piped form with a file as the source.

### `secret set NAME --from-clipboard`

A job has no clipboard a person copied a key into. With standard input from `/dev/null` and no clipboard tool on `PATH`, the run printed:

```
$ npx secretless-ai secret set DEMO_CLIP_NAME --from-clipboard

  No clipboard tool was found (tried pbpaste). Nothing was stored.
  Fix:     pbpaste and pbcopy ship with macOS in /usr/bin; check that /usr/bin is on PATH
```

It exited 1. `pbpaste` is the macOS tool. On Linux the tool looks for `xclip`, `xsel` and `wl-paste`, as [Install: Platform support](../install.md#platform-support) lists, and that line was not run here.

The other clipboard refusals, each run:

| What the run did | `secret set` printed | Exit |
|---|---|---|
| Piped a value in, or redirected a file in, together with `--from-clipboard` | `--from-clipboard reads the value from the clipboard, but stdin is a pipe or a file that may carry another one. Nothing was stored.` | 2 |
| Gave it a clipboard tool that returned nothing | `The clipboard is empty. Nothing was stored.` | 1 |

The first is a usage error: the command was given two sources for one value, and it stops before it reads either. Its `Fix:` lines say to run the command without a pipe or redirect, `or drop --from-clipboard to store what is piped in.` In a job, drop the flag.

What to do instead: pipe the value in, as in step 1.

### `import` of a file

`import` asks nothing, so it works without a terminal when the file is there. The run wrote a `.env` with two entries in the project folder, one holding the placeholder and one a port number:

```
$ npx secretless-ai import .env

  Secretless Import

  Imported 2 secret(s) from .env:

    + DEMO_ENV_NAME
    + DEMO_PORT
```

It exited 0. Standard input plays no part: the same command with a value piped in printed the same lines. When the path names no file, as in a job that never wrote one, `import` stores nothing and exits 1:

```
  Secretless Import

  File not found: .env
  Check the path and try again.
```

`import` with no file name at all printed `Usage: secretless-ai import <file> or secretless-ai import --detect` and exited 2.

`import` copies. After the run the `.env` still held both values in plain text, so in a job the file is one more place the value sits. If the value reaches the job as a variable, pipe it in and write no file. If you do import a file, delete it in the same step. [Move a project off its .env file](import-env.md) covers `import` at length.

## 4. What is left as it is: the shell profile

At a terminal, `secret set` asks whether to add a hook to your shell profile that exports every stored secret in each new terminal. Without a terminal it cannot ask, so it changes nothing and says so, in this line of the step 1 output:

```
  Shell profile not changed: there is no terminal to ask on before editing ~/.zshenv.
```

After every command on this page the temporary home held no `.zshenv`: the only entry in it was the tool's own `.secretless-ai` folder. `~/.zshenv` is the file on the Mac the run used. [The shell profile hook](shell-profile-hook.md) says which file it is elsewhere, and what the hook does.

So in this mode a stored secret is not an environment variable of later steps. Give it to the one command that needs it with `run --only`, as in step 2.

`--no-shell-hook` says the same thing in the command itself, and shortens the output by one line:

```
$ printf '%s' "$DEMO_VALUE" | npx secretless-ai secret set DEMO_CI_NAME --no-shell-hook
  Stored: DEMO_CI_NAME (13 chars, printable ASCII)
  Shell profile not changed (--no-shell-hook).
  To give one command this secret:  secretless-ai run --only DEMO_CI_NAME -- <command>
```

## 5. Why `NAME=VALUE` is the form to avoid

`secret set NAME=VALUE` needs no terminal, no clipboard and no file, so it is the form a script reaches for first. It stores the value and exits 0, and the tool says what is wrong with it in its first line. Run with the placeholder in place of `VALUE`, it printed (output trimmed to that line and the next):

```
  The value was given as an argument (shell history keeps it); `secretless-ai secret set DEMO_ARG_NAME` prompts with input hidden.
  Stored: DEMO_ARG_NAME (13 chars, printable ASCII)
```

The value is part of the command line, and a command line is kept and shown in places a value should not be:

- typed at a shell, it is saved in shell history;
- written in a script or a CI file, the value is in that file, and in the repository once the file is committed;
- a job log that echoes each command prints it;
- while the command runs, the process list shows it to other users of the machine.

A literal value given to `echo` or `printf` and piped in has the same fault: the value is still written in the line. Step 1 avoids it because the line holds a variable's name.

## The exit codes on this page

| Exit | What it meant here |
|---|---|
| `0` | The value was stored, or the names were listed. |
| `1` | Nothing was stored: no value arrived, the clipboard gave nothing, the file was not found, or the backend refused. |
| `2` | The command line itself was refused: `--from-clipboard` together with a pipe or a redirect, `import` with no file, or `secret set` with no name. |
| `127` | Not from the tool. A shell returns it when it finds no `npx` or `secretless-ai` to start. |

[Exit codes](../exit-codes.md) lists the codes of the other commands.

## For coding assistants

Never read, type, paste or echo a secret's value, and never write one into a command, a script or a CI file. When a secret has to be stored where there is no terminal, the value comes from one of two places: a person, who runs `secret set NAME` in their own terminal, or the CI's own secret store, which puts the value in a variable of the job. Your part is the line that names the variable, in the form of step 1, and `secret list` to confirm the name. Do not write `secret set NAME=VALUE`, and do not run `secret get`.

The tool does not enforce this for you. With `CLAUDECODE` set, a piped `secret set` stored the value and exited 0, the same as without it.

## Next steps

- [Team setup: Set up CI/CD](team-setup.md#step-5-set-up-cicd): `setup --check`, which reads the names a project needs from the environment and stores nothing
- [The shell profile hook](shell-profile-hook.md): what the hook exports and how to add or remove it
- [Store and use secrets](../managing-secrets.md): the reference for `secret set`, `secret list` and `run`
- [Commands](../commands.md): the full command list
