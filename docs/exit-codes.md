# Exit codes: what each command returns and what each code means

A shell script, a CI job or a coding assistant decides its next step on the exit code of the command it ran. This page lists, for every command, the exit codes a run produced, the condition that produces each, and one line of the output that goes with it. `scan`, `verify`, `status`, `doctor`, `init`, `run` and `import` have a section each, and the rest are under [The other commands](#the-other-commands).

[Scan coverage and exit codes](scanning.md) says why an incomplete scan fails, and [Commands](commands.md#exit-codes-and-scan-coverage) sums the codes up in one paragraph.

## How each code was confirmed

Every row below, but for those marked `not run by the test`, is a run of the source build at version 0.23.1, started as `secretless-ai`, with the exit code read from `$?` after it. The runs were made on 2026-12-29 on macOS 27.2 with Node.js 26.13.1 and `SHELL=/bin/zsh`. Each run had a new, empty temporary home directory and a new temporary project folder as its working directory, with `SECRETLESS_OS_KEYCHAIN=off` and `OPENA2A_TELEMETRY=off` and no other variable from the machine's environment, so no real profile, keychain entry, setting or credential was read.

A code that the source returns and that no run here produced is not in a table of the first seven commands. It is named under the table and marked as not confirmed. Under [The other commands](#the-other-commands) it is a row, and the last column says that it was not run and why.

What stands in for a credential on this page:

- Where a row needs a credential (a finding in `scan`, a `FAIL` or a `PASS` in `verify`), the file or variable held one value in the format of an Anthropic API key. It was made at run time by joining fragments inside the temporary folder, and it is not written on this page. The tool prints such a value as `[Anthropic API Key REDACTED]`.
- A stored secret, and a key exported from a shell profile, held the text `placeholder-value`, which is not a credential.
- `<path>` in an output line stands for the absolute path the tool printed.
- `nosuch` is a backend name no version implements, written to `~/.secretless-ai/config.json` in the temporary home directory.

## What the three codes mean

In the commands on this page:

| Exit code | Meaning |
|---|---|
| `0` | The command ran and its code reports no failure. In the runs listed under this table a failure or an unread part is in the text only, or in neither the code nor the text. |
| `1` | The command ran and the answer is a failure: a credential was found, a part was not read, a check did not pass, or the work was not done. The runs listed under this table are the exceptions. |
| `2` | The command line was refused before anything ran. Nothing was read and nothing was changed. |

Gate on `2` separately from `1`: it means the tool did not answer the question, not that the answer was bad. `secretless-ai run` and `secretless-ai vault exec` are the exceptions to this table, because they hand on the exit code of the command they start. See [`secretless-ai run`](#secretless-ai-run) and [`secretless-ai vault`](#secretless-ai-vault). A few of [the other commands](#the-other-commands) use `2` for more than a refused command line, and the start of that section names them.

Exit 0 is not in every run a statement that nothing failed. These runs exited 0 with the failure in the text only, so a script reads the line named in the command's section and not the code alone:

- `secretless-ai import --detect` over a `.env` file it could not import, because the store could not be used or the file could not be read. See [`secretless-ai import`](#secretless-ai-import).
- `secretless-ai scan --history` over a history file it could not read, or over lines it did not read. See [`secretless-ai scan`](#secretless-ai-scan).
- `secretless-ai scan` over a folder it did not enter, here `node_modules` or `test`, or over a file of a type it does not open, each holding a credential. See [`secretless-ai scan`](#secretless-ai-scan).
- `secretless-ai doctor` over a shell profile it could not read, or over a secret store it could not read. See [`secretless-ai doctor`](#secretless-ai-doctor).

Exit 0 is not in every run a statement that everything was read, either. These runs exited 0 over a part that was not read, and no line of the output names that part:

- `secretless-ai verify` over a `.env` or a `CLAUDE.md` that could not be read or is over 10 MB, and over a line of either file longer than 4,096 characters. The same holds for `~/.claude/CLAUDE.md` and `~/.claude/settings.json`, and each other project file it reads was passed over when it could not be read. See [`secretless-ai verify`](#secretless-ai-verify).
- `secretless-ai verify` over a transcript that is not one of the five most recent. See [`secretless-ai verify`](#secretless-ai-verify).
- `secretless-ai scan` over `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude.json` or `~/.cursor/mcp.json` when the file could not be read, or when `~/.claude` or `~/.cursor` could not be searched. A file of the scanned folder that could not be read gives exit 1, and these four do not. See [`secretless-ai scan`](#secretless-ai-scan).
- `secretless-ai scan` over a line longer than 4,096 characters in a file it read, and over a comment line that starts with `//` and holds the word `regex`. See [`secretless-ai scan`](#secretless-ai-scan).
- `secretless-ai scan` with a file as the target, over a credential in one of those four files of the home directory: a scan of one file reads that file only. See [`secretless-ai scan`](#secretless-ai-scan).

Neither list is complete. Each holds the runs made for this page, and a case that is on neither list was not run, which is not a statement that the code reports it. Take exit 0 as "the command reported no failure", never as "everything was read".

These were confirmed with the same runs:

- A word after `secretless-ai` that is not a command exits 2 and prints `Unknown command: nosuch`.
- Three commands take a flag they do not have for a warning: `feedback`, `mcp-status` and `diff` print `Warning: ignoring unknown flag` with the flag, go on, and end on the code the run has without it, as their rows under [The other commands](#the-other-commands) show. Apart from those three: A flag that a command on this page does not have exits 2. So does `--json` on a command that does not implement it, such as `verify`. Those three refuse `--json` as the others do.
- `secretless-ai --help`, `secretless-ai --version` and `--help` after a command, such as `secretless-ai scan --help`, exit 0. So does `secretless-ai` with nothing after it, which prints the help.

## `secretless-ai scan`

| Exit code | Condition | A line of the output |
|---|---|---|
| `0` | No credential was found and no unread part was reported, here in a folder that holds one source file, with an empty home directory. | `No hardcoded credentials found.` |
| `0` | A match was found and `--min-confidence` hid it, here at `0.99`. | `No credentials found at or above confidence 0.99.` |
| `0` | A file holds a credential on a line longer than 4,096 characters, here 4,169. The file is read and that line is not, and no line of the output says so. | `No hardcoded credentials found.` |
| `0` | `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude.json` or `~/.cursor/mcp.json` holds a credential and has no read permission. The file is passed over, and no line of the output names it. | `No hardcoded credentials found.` |
| `0` | `~/.claude` or `~/.cursor` has no search permission, and a file the scan reads inside it holds a credential. The file is passed over, and no line of the output names it. | `No hardcoded credentials found.` |
| `0` | A source file holds a credential on a comment line that starts with `//` and holds the word `regex`. The file is read and that line is not, and no line of the output says so. | `No hardcoded credentials found.` |
| `0` | A credential is in a folder the scan does not enter, here `node_modules` or `test`. The folder is named in the text. | `1 directory not entered for source files: declared boundaries, not findings.` |
| `0` | A credential is in a file of a type the scan does not open, here `notes.xyz`. The file is named in the text. | `1 file not read for credentials: declared boundaries, not findings.` |
| `0` | A link inside the folder points to a directory outside it. The scan does not follow it, says so, and stays clean. | `1 directory outside the scan root is linked from inside it, so not followed. One link to each:` |
| `1` | A credential was found, in a folder or in one file given as the target. | `1 credential found` |
| `1` | No credential was found, but the scan stopped at the file cap, here with `--max-files 1` over two files. | `Scan incomplete: stopped at the 1-file cap, so files were left unscanned.` |
| `1` | No credential was found, but a file of the scanned folder, or the file given as the target, could not be read. | `1 path could not be read, so not known to be clean.` |
| `1` | No credential was found, but a file was over the size cap, here with `--max-file-size 1kb`. | `1 file skipped for size, so not known to be clean.` |
| `1` | No credential was found, but the folder's own `.secretlessignore` excluded a file. | `1 path excluded by .secretlessignore, so not known to be clean.` |
| `1` | The target does not exist. | `File or directory not found: <path>` |
| `2` | A flag `scan` does not have, here `--jsno`. | `Unknown option: --jsno (did you mean --json?)` |
| `2` | A flag given a value it cannot use, here `--max-files` given `0`. | `--max-files needs a positive whole number, e.g. --max-files 20000, but was given "0".` |
| `2` | `--json` given together with `--format sarif`. | `--json and --format sarif ask for two formats on one output; give one of them.` |

In each of the four incomplete rows the verdict line is `No credentials found in the files scanned.` and not `No hardcoded credentials found.`, so a script that reads the text can tell those four from a run that reported nothing unread. The converse does not hold: `No hardcoded credentials found.` is also the verdict line of each exit 0 row above that is a run over a part nobody read.

Exit 0 is not a statement that every file was read. Besides the files of the folder, a scan of a folder reads four files of the home directory: `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude.json` and `~/.cursor/mcp.json`. One of these that cannot be read is passed over, and neither the code nor the text reports it:

- Each of the four was given a credential on a short line and then had its read permission taken away. All four runs of `secretless-ai scan` in a clean folder exited 0 with `No hardcoded credentials found.`. `secretless-ai scan --json` exited 0 in the same four states, with an empty `findings` list, `"unreadable": 0` in `summary` and nothing in `unreadableFiles`.
- With the same file readable, each of the four runs exited 1 and named the file in the finding, for example `~/.claude/CLAUDE.md:2`.
- With the file readable and `~/.claude` or `~/.cursor` left without search permission, the run exited 0 with `No hardcoded credentials found.` as well.
- A file of the scanned folder is not treated so: a source file and a `.env` there that could not be read each gave the exit 1 row above, with the file named under `1 path could not be read, so not known to be clean.`.
- A file of the four that is over the size cap is reported: with `--max-file-size 1kb` each of the four runs exited 1 with `1 file skipped for size, so not known to be clean.` and the file named under it, and so did `~/.claude/CLAUDE.md` at 11 MB against the default cap of 10 MB.

A script that needs these four files read checks before the run that `~/.claude` and `~/.cursor` can be searched and that each of the four that is there can be read, or gives the file as the target: `secretless-ai scan ~/.claude/CLAUDE.md` over the unreadable file exited 1 with `1 path could not be read, so not known to be clean.`, and so did the run for each of the other three. With `~/.claude` not searchable, the same command exited 1 with `Permission denied: <path>` on standard error.

A scan with a file as the target reads that file and not the four files of the home directory: with a credential in a readable `~/.claude/CLAUDE.md`, `secretless-ai scan a.js` over a clean `a.js` exited 0 with `No hardcoded credentials found.`.

The two rows that end on `declared boundaries, not findings.` are runs over a credential the scan did not look at, with the folder or the file named in the text and counted in `summary.notEntered` or `summary.skippedUnsupported` of `secretless-ai scan --json`. The code stays 0. Giving the file as the target reads it: `secretless-ai scan notes.xyz` exited 1 with `1 credential found`.

A line longer than 4,096 characters is a part of a file that was read which neither the code nor the text reports. The scan does not match such a line against the credential patterns, and counts the file as read. The run of that row exited 0 with `No hardcoded credentials found.` over the folder and over the file given as the target, and so did the same value on such a line of a `.env` file. `secretless-ai scan --json` over the folder exited 0 with an empty `findings` list and nothing in `unreadableFiles` or `oversizeFiles`. The same value on a short line of the same file exited 1 with `1 credential found`. Such a line in each of the four files of the home directory exited 0 with `No hardcoded credentials found.` too. A comment line that starts with `//` and holds the word `regex` is not matched either: a credential on such a line of a source file exited 0, over the folder and over the file given as the target, and a credential on a code line that ends in `// regex` exited 1. So exit 0 says that no credential was found in the lines that were matched, and a script that needs every line read checks the length of the lines itself before the run.

These are the cases a run confirmed, and the list is not complete: a file or a line that is on no row here was not run.

`--json`, `--format sarif` and `--explain` change what is printed and not the code. `secretless-ai scan --json` exited 0 in a clean folder and 1 over a finding, `secretless-ai scan --format sarif` and `secretless-ai scan --explain` exited 1 over the same finding, and with `--json` a missing target exited 1 with `File or directory not found: <path>` as the only line.

`secretless-ai scan --history` reads the shell history files of the home directory and not the project:

| Exit code | Condition | A line of the output |
|---|---|---|
| `0` | Every history file that exists was read whole, and none holds a credential. With no history file at all the run is the same. | `No credentials found in shell history.` |
| `0` | No credential was found, but the one history file, here `~/.zsh_history`, could not be read. Nothing was scanned. | `No history file was read.` |
| `0` | No credential was found in `~/.bash_history`, but `~/.zsh_history` could not be read. | `1 history file not read, so not known to be clean:` |
| `0` | No credential was found, but the file holds more than 10,000 lines, here 10,001. Only the last 10,000 are read. | `1 line not read, so not known to be clean:` |
| `0` | No credential was found, but a line is longer than 4,096 characters and was not read. | `~/.zsh_history:1: longer than 4096 characters` |
| `1` | A history file holds a credential. | `Found 1 credential(s):` |
| `2` | A path was given with `--history`, here `./x`. | `--history scans shell history and takes no path; give the path without --history to scan it: ./x` |

Unlike `secretless-ai scan` over a folder, which exited 1 for a file of that folder it could not read, `secretless-ai scan --history` does not exit 1 for what it could not read: the code says only whether a credential was found in the lines that were read. Do not take exit 0 from it as a clean history. In the three rows with a file that was read and a part that was not, the verdict line is `No credentials found in the lines that were read.` and not `No credentials found in shell history.`, and a line ending in `not read, so not known to be clean:` lists each unread file or run of lines. A script that gates on history either reads those lines or reads `secretless-ai scan --history --json`: it exited 0 in the same four runs, with the unread file in `notRead.files` or the unread lines in `notRead.lines`, and both lists were empty in the two runs of the first row.

## `secretless-ai verify`

`verify` reads the environment variables of the shell it runs in and the files an AI tool reads. It exits 0 when a known key variable is set and it found no credential in what it read. That is less than a statement that no key is exposed: three of the exit 0 rows below are runs over a file or a line that holds a credential and was not read.

| Exit code | Condition | A line of the output |
|---|---|---|
| `0` | A known API key variable is set in the environment, and no credential is in AI context or a transcript. | `PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).` |
| `0` | A key variable is set, and `.env` or `CLAUDE.md` holds a credential and has no read permission. The file is passed over, and no line of the output names it. | `files read: none (no AI context file or transcript found)` |
| `0` | A key variable is set, and `.env` or `CLAUDE.md` holds a credential and is over 10 MB. The file is passed over, and no line of the output names it. | `files read: none (no AI context file or transcript found)` |
| `0` | A key variable is set, and `.env` or `CLAUDE.md` holds a credential on a line longer than 4,096 characters, here 4,173 and 4,154. The file is read and that line is not, and no line of the output says so. | `PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).` |
| `1` | No known API key variable is set in the environment. This is the state of a project just set up, before a key is stored. | `WARN No API keys found in env vars.` |
| `1` | A credential is in a file an AI tool reads, here `.env` or `CLAUDE.md`, whether or not a key variable is set. | `FAIL Credentials found in AI context or transcripts.` |
| `1` | A key variable is set and nothing was found, but a transcript was not read, here a symbolic link under `~/.claude/projects`. | `NOT CHECKED No credentials found in what was read, but 1 transcript path was not read, so this is not a pass.` |
| `1` | A key variable is set and nothing was found, but the configuration names a backend this version does not implement. | `NOT CHECKED No credentials found in AI context or transcripts, but backend nosuch (unsupported by 0.23.1) was not read, so this is not a pass.` |
| `1` | The directory given does not exist. | `Directory not found: <path>` |
| `2` | A flag `verify` does not have, here `--jsno`. | `Unknown option: --jsno` |

Exit 1 with the `WARN` line does not mean a credential is exposed. In that run the line that answers the exposure question is `AI context: clean (no credentials found)`, printed above the verdict. A script that runs `verify` in a shell with no API key set reads that line, or sets the key variable first.

Exit 0 with the `PASS` line does not mean that every file and every line was read. Unlike a transcript that was not read, which gives `NOT CHECKED` and exit 1, a `.env` or a `CLAUDE.md` that was not read changes neither the verdict nor the code. Each of the three such rows was run once with `.env` and once with `CLAUDE.md` holding the value, and all six runs printed `AI context: clean (no credentials found)` and the `PASS` line and exited 0. With the same value on a short line of a readable file, each file gave the `FAIL` line and exit 1.

- A file that was passed over is missing from the `files read:` line near the top of the output, which names each context file that was read. A script that expects `.env` or `CLAUDE.md` to be checked reads that line for the file's name.
- Nothing in the output marks a line that was not read: with both files holding the long line, that line was `files read: CLAUDE.md, .env`. A script that needs that answer checks the length of the lines itself before the run.

The file that is passed over need not be `.env` or `CLAUDE.md`. `verify` was also run once for each other project file it reads for credentials (`.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `.claude/settings.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `mcp.json`, `.mcp.json`, `.env.local` and `config.json`) and for the two files of the home directory it reads, `~/.claude/CLAUDE.md` and `~/.claude/settings.json`, with a credential on a short line of the file and no read permission on it. All thirteen runs printed the `PASS` line and exited 0, and each of the thirteen files left readable gave the `FAIL` line and exit 1. Each of the two files of the home directory was run over 10 MB as well, and with the credential on a line of 4,160 characters, and those four runs printed the `PASS` line and exited 0.

`verify` reads the five most recent transcripts and no more. With six transcripts under `~/.claude/projects` and a credential in the oldest, the run printed `files read: 5 recent transcripts` and the `PASS` line and exited 0. With five and the credential in the oldest, it printed the `FAIL` line and exited 1.

These are the cases a run confirmed, and the list is not complete: a file or a line that is on no row and in no paragraph here was not run.

## `secretless-ai status`

`status` reports; it does not gate on what it reports. The exit code says whether the report could be made, and the verdict is in the text.

| Exit code | Condition | A line of the output |
|---|---|---|
| `0` | The project is not set up. | ``Not protected. Run `secretless-ai init` to install hooks.`` |
| `0` | The project was set up with `secretless-ai init`. | `Protected (3 observations need attention)` |
| `0` | `secretless-ai status --json` in a project that is not set up. | `"verdict": "not-protected"` |
| `1` | The directory given does not exist. | `Directory not found: <path>` |
| `1` | The configuration names a backend this version does not implement. The rest of the report is still printed. | `secret store not read: backend nosuch is not supported by this version; every secret command refuses it` |
| `2` | A flag `status` does not have, here `--jsno`. | `Unknown option: --jsno (did you mean --json?)` |

A project that is not set up and holds a credential in a source file also exited 0, with the observation `1 credential detected in project files` above the same `Not protected` verdict. To gate on the verdict, read `summary.verdict` from `secretless-ai status --json`; to gate on credentials, run `secretless-ai scan`.

## `secretless-ai doctor`

| Exit code | Condition | A line of the output |
|---|---|---|
| `0` | No known key is in the environment or a shell profile, and nothing is stored. | `No keys stored yet. Store one: npx secretless-ai secret set NAME` |
| `0` | No known key is in the environment or a shell profile, and the store holds a secret. | `No API keys found in the environment or in shell profiles. The secret store (local backend) holds 1 secret. List them: npx secretless-ai secret list` |
| `0` | Every known key a profile exports is in the profile every shell reads. | `HEALTHY: All keys correctly configured for subprocess access.` |
| `0` | `secretless-ai doctor --fix` copied an export line to the profile every shell reads. | `Auto-fix applied:` |
| `0` | A git credential file holds a credential in plain text. It is a warning and does not set the code. | `[WARN] ~/.git-credentials holds 1 plaintext credential line (line 1) for git.example.com` |
| `0` | A profile exists and could not be read, so it was not checked. | `Not checked: ~/.zshenv (EACCES). Export lines in these files were not read.` |
| `0` | No key was found, and the secret store could not be read, here because the configuration names the `vault` backend and neither `VAULT_ADDR` nor `VAULT_TOKEN` is set. | `No API keys found in the environment or in shell profiles. The secret store could not be read, so what it holds was not checked. See why: npx secretless-ai secret list` |
| `0` | A profile holds a credential in plain text under a name that is not a known key and does not end in a word such as `TOKEN`, `PASSWORD` or `KEY`, here `DEMO_SETTING`. `doctor` goes by the name and not by the value, and no line of the output names it. | `No API keys found in the environment or in shell profiles.` |
| `1` | A profile read only by interactive shells exports a known key, and the environment does not hold it. | `BROKEN: Keys are not available to subprocesses.` |
| `1` | The same profile exports the key, and the environment holds it too. | `DEGRADED: Keys work in your terminal but may fail in subprocesses.` |
| `1` | A profile holds a secret in plain text under a name that is not a known key and ends in a word such as `TOKEN`, `PASSWORD` or `KEY`, here `DEMO_TOKEN`. `--fix` does not change this, and exited 1 as well. | `DEGRADED: A shell profile holds a secret in plain text.` |
| `1` | No key was found, and the configuration names a backend this version does not implement, so the store was not read. | `No API keys found in the environment or in shell profiles. Stored secrets not read: backend nosuch is not supported by this version. Fix: npx secretless-ai backend set local` |
| `2` | A flag `doctor` does not have, here `--fixx`. | `Unknown option: --fixx (did you mean --fix?)` |
| `2` | An argument, here the word `now`. `doctor` takes none. | `` `doctor` takes no argument; leave the argument out: now `` |

Exit 0 is not a statement about git credentials, about a profile that could not be read, or about a store that could not be read: all three are reported in the text only. Nor is it a statement that no profile holds a credential: one under a name `doctor` does not look for is in neither the code nor the text. The cause of an unread store decided the code in these runs: a backend this version does not implement exited 1, as in the table, and a backend it implements and could not reach exited 0, in `secretless-ai doctor` and `secretless-ai doctor --fix` alike. `secretless-ai secret list`, which the line points to, exited 1 in the same state with `Error: Configured backend "vault" is not reachable: VAULT_ADDR and VAULT_TOKEN must be set`. A script that gates on the store being readable runs `secretless-ai secret list`, or reads the output of `doctor` for `The secret store could not be read`. [Run doctor](use-cases/run-doctor.md) shows the whole output of each state.

## `secretless-ai init`

`init` exits 0 when every AI tool it detected was set up, and 1 when it leaves a tool not configured or a part of the set-up not in force. In an empty folder it sets up Claude Code and exits 0, ending on the line that names the next command; a `secretless-ai status` run after it exits 0 too.

| Exit code | Condition | A line of the output |
|---|---|---|
| `0` | Every detected tool was set up. With no tool detected, here an empty folder, that is Claude Code. | `Next: npx secretless-ai status` |
| `0` | A second run in the same project, with nothing left to change. | `Already up to date. No files changed.` |
| `1` | A tool was left not configured because `init` refused the path of its instruction file, here a `.windsurfrules` that is a symbolic link. The other detected tools were still set up. | `Not configured: Windsurf` |
| `1` | `.claude/settings.json` could not be merged into: it held a comment, or its top level was a list and not an object. Claude Code was left not configured. | `Could not update .claude/settings.json` |
| `1` | `.secretless-rules.yaml` holds lines this version does not read, so part of the rules is not in force. | `Warning: .secretless-rules.yaml has 2 lines this build does not read` |
| `1` | The directory given does not exist. Nothing was written. | `Directory not found: <path>` |
| `1` | The path given is a file. Nothing was written. | `Not a directory: <path>` |
| `2` | A flag `init` does not have, here `--ci`. | `Unknown option: --ci` |
| `2` | Two directories given, here `a` and `b`. | `` `init` takes one project directory, but 2 were given; give one, or none for the current directory: a, b `` |

A run that exits 1 does not print the `Next:` line. It prints the cause with a `Verify:` and a `Fix:` line under it. [init exited 1 and named a path it refused](use-cases/init-refused-path.md) and [Troubleshooting](troubleshooting.md#init-exits-1-and-says-it-could-not-update-claudesettingsjson) show those runs whole.

Not confirmed by a run: the source also returns 1 when the directory is a symbolic link whose target is missing, when the path lies under a file, when `.claude/settings.json` cannot be opened, and when the rules file is refused as a whole.

## `secretless-ai run`

`run` reads the stored secrets and starts one command with them in its environment. Whose exit code the caller receives depends on whether that command was started:

- **The command was started and ended by itself.** The caller receives the command's own exit code, unchanged. `secretless-ai run --only DEMO_WORD -- sh -c 'exit 7'` exited 7, and the same command with `exit 0`, `exit 1`, `exit 2` and `exit 3` in place of `exit 7` exited 0, 1, 2 and 3.
- **The command was not started.** The caller receives the code of `run` itself: 1 or 2, as in the table.
- **The command was started and a signal ended it.** It has no exit code to hand on, and the caller receives 1.

| Exit code | Condition | A line of the output |
|---|---|---|
| the command's own | The command was started with the named secret and exited. | none from `run`; only what the command prints |
| the command's own | The store holds nothing and `--only` was not given. The command is started all the same. | ``secretless: No secrets found. Use `secretless-ai secret set <NAME>` to store secrets.`` |
| `1` | A name given to `--only` is not in the store. The command was not started. | `Error: Requested secret not found in the store: NO_SUCH_NAME` |
| `1` | The stored value is on the command line of the command. The command was not started. | `secretless: DEMO_WORD is on echo's command line. The command was not run.` |
| `1` | The command could not be started, here a program that does not exist. | `secretless: Failed to start no-such-program-here.` |
| `1` | `--profile` names a profile that is not defined. The command was not started. | `Error: Profile "nosuch", named by --profile, is not defined in <path>. No profile is defined. Nothing was read or written.` |
| `1` | The command was started and ended by a signal, here `SIGTERM` that it sent to itself. | none from `run` |
| `2` | No `--`, or no command after it. | `Usage: secretless-ai run [--only KEY1,KEY2] [--allow-argv] -- <command> [args...]` |
| `2` | A flag `run` does not have before the `--`, here `--onyl`. | `Unknown option: --onyl (did you mean --only <value>?)` |

A code of 1 or 2 can therefore come from `run` or from the command. When `run` produced it, standard error carries the line of its row above, and `run` wrote nothing to standard output; the one such row with no line is a command ended by a signal. A line that starts with `secretless:` is not enough to tell by: with nothing stored, `run` printed the `No secrets found` line, started the command, and handed on its exit 1.

Not confirmed by a run: the source also returns 1, without starting the command, when the backend returns no secret although the store lists entries, and when a stored name or value holds a NUL byte.

## `secretless-ai import`

`import` is on this page because exit 0 does not always mean that something was stored, and with `--detect` it does not mean that the import worked.

| Exit code | Condition | A line of the output |
|---|---|---|
| `0` | The `KEY=value` lines of the file were stored. | `Imported 1 secret(s) from .env:` |
| `0` | The file holds no `KEY=value` line. Nothing was stored. | `No secrets found in file.` |
| `0` | `secretless-ai import --detect` found a `.env` file in the current directory and stored its lines. | `Total: 1 secret(s) imported.` |
| `0` | `secretless-ai import --detect` found no `.env` file. Nothing was stored. | `No .env files found in current directory.` |
| `0` | `secretless-ai import --detect` found a `.env` file and could not import it, here because the configuration names a backend this version does not implement. Nothing was stored. | `Error importing <path>: Backend "nosuch" is not supported by secretless-ai 0.23.1.` |
| `0` | `secretless-ai import --detect` found a `.env` file that could not be read. Nothing was stored. | `Error importing <path>: EACCES: permission denied, open '<path>'` |
| `1` | The file given does not exist. | `File not found: .env` |
| `1` | A file was given, here `.env`, and the store could not be used, because the configuration names a backend this version does not implement. | `Error: Backend "nosuch" is not supported by secretless-ai 0.23.1.` |
| `2` | No file and no `--detect`. | `Usage: secretless-ai import <file> or secretless-ai import --detect` |
| `2` | `--force` given with a `.env` file. It applies to an encrypted bundle only. | `A .env import already replaces names that exist. Nothing was imported.` |

`secretless-ai import --detect` does not set its code on a file it could not import. It reports the failure of each file on standard error in a line that starts with `Error importing`, goes on to the next file, and exits 0. Both such runs ended on `Total: 0 secret(s) imported.` on standard output. A script that runs `--detect` therefore reads the text and not the code: the import worked when standard error holds no `Error importing` line and the `Total:` line counts the secrets expected. To gate on the code, give the file: `secretless-ai import .env` exited 1 over the same unsupported backend.

## The other commands

Each command below has one table for all its subcommands. The first column is the whole command line, and the second is the code that line ended on. `none` in the last column means that the run printed nothing.

Each of these runs had the set-up named under [How each code was confirmed](#how-each-code-was-confirmed), with three things fixed besides. `~/.secretless-ai/config.json` named the `local` backend, an encrypted file under the temporary home directory, unless the condition says otherwise. Standard input was empty and not a terminal, unless the condition says what it held. `PATH` held only `node` and `sh`, and `git` where the condition speaks of a git repository. A stored secret is named `DEMO_WORD`.

A row that ends on `not run by the test` names what was done in place of a test run: a run by hand, or a reading of the source and no run. [src/docs-exit-codes-coverage.test.ts](../src/docs-exit-codes-coverage.test.ts) runs every other row and compares the code and the line. It also fails when the built CLI has a command with no entry on this page.

Three commands take a flag they do not have for a warning and not for a refusal: `feedback`, `mcp-status` and `diff`. Every other command refuses it as a command line it cannot use. A row for such a flag names the flag in the condition, after `here`, and the run had it at the end of the command line.

In these commands the code `2` has uses besides a refused command line. `diff` returns it when there is nothing to compare with, `scan-staged` outside a git repository, `ignore` when it will not write the file, `broker check` and `broker connect` when there is no grant file, and `hook --check-only` and `hook --check-prompt` when they block, because that is the code Claude Code reads as a block.

### `secretless-ai scan-staged`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai scan-staged` | `0` | A git repository where a file without a credential is staged. | none |
| `secretless-ai scan-staged` | `0` | A git repository where nothing is staged. | none |
| `secretless-ai scan-staged --allow-skipped` | `0` | A git repository where a staged file has a line longer than 4,096 characters. That line was not scanned. | `secretless: staged content was not scanned (--allow-skipped)` |
| `secretless-ai scan-staged` | `1` | A git repository where a staged file holds a credential. | `secretless: Blocked commit — secrets detected` |
| `secretless-ai scan-staged` | `1` | A git repository where `.env` is staged, whatever it holds. | `Secret files staged for commit:` |
| `secretless-ai scan-staged` | `1` | A git repository where a staged file has a line longer than 4,096 characters. | `secretless: Blocked commit — staged content was not scanned` |
| `secretless-ai scan-staged` | `2` | The current directory is not in a git repository. | `Not a git repository (or any parent up to mount point).` |
| `secretless-ai scan-staged` | `2` | A flag it does not have, here `--jsno`. | `Unknown option: --jsno` |

### `secretless-ai scan-history`

This is the text report of `secretless-ai scan --history`, and it has the same limit: a history file it could not read does not change the code.

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai scan-history` | `0` | The history file was read and holds no credential. | `No credentials found in shell history.` |
| `secretless-ai scan-history` | `0` | The one history file, `~/.zsh_history`, could not be read. | `No history file was read.` |
| `secretless-ai scan-history` | `1` | A history file holds a credential. | `Found 1 credential(s):` |
| `secretless-ai scan-history ./x` | `2` | A path was given. | ``` `scan-history` scans shell history and takes no path; to scan the path, give it to `scan`: ./x ``` |

### `secretless-ai clean`

The code does not say whether a credential was found: `clean` over a transcript with one, with or without `--dry-run`, ends on the code of a clean transcript. Read the `Found:` line for that.

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai clean` | `0` | There is no transcript. | `Scanned: 0 files — nothing to report.` |
| `secretless-ai clean` | `0` | The transcripts hold no credential. | `No credentials found. Transcripts are clean.` |
| `secretless-ai clean` | `0` | A transcript holds a credential. It was redacted. | `Redacted: 1` |
| `secretless-ai clean --dry-run` | `0` | A transcript holds a credential. It was left as it was. | `Found: 1 credential(s) in 1 file(s)` |
| `secretless-ai clean` | `1` | A transcript could not be read. | `Not read: 1 path, so not known to be clean:` |
| `secretless-ai clean` | `1` | A transcript holds a credential, and the configuration names a backend this version does not implement. The credential was redacted, and was not compared with the stored secrets. | `Not checked: whether a redacted value is one of your stored secrets.` |
| `secretless-ai clean --path missing` | `1` | The path does not exist. | `Error: <path> was not found. Nothing was read.` |
| `secretless-ai clean` | `2` | A flag it does not have, here `--dryrun`. Nothing was redacted. | `Unknown option: --dryrun (did you mean --dry-run?)` |
| `secretless-ai clean now` | `2` | An argument. `clean` takes none. | ``` `clean` takes no argument but the path after --path; leave the argument out, or give it after --path: now ``` |
| `secretless-ai clean` | `1` | A transcript changed while it was read, and was left as it was. | not run by the test: it takes a second writer at the right moment. The code is from the source. |

### `secretless-ai clean-history`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai clean-history` | `0` | The history file holds no credential. | `No credentials found in shell history.` |
| `secretless-ai clean-history` | `0` | The history file holds a credential. It was redacted, and a backup was written. | `History cleaned. Backups saved with .bak extension.` |
| `secretless-ai clean-history --dry-run` | `0` | The history file holds a credential. It was left as it was. | `Dry run complete. Run without --dry-run to apply changes.` |
| `secretless-ai clean-history` | `0` | The one history file, `~/.zsh_history`, could not be read. | `No history file was read.` |
| `secretless-ai clean-history ./x` | `2` | A path was given. | ``` `clean-history` redacts credentials in shell history and takes no path; leave the path out: ./x ``` |
| `secretless-ai clean-history` | `1` | An error the command did not expect. | not run by the test: the code is from the source, and no run here produced it. |

### `secretless-ai watch`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai watch status` | `0` | No watcher is running. | `Watcher: not running` |
| `secretless-ai watch stop` | `0` | No watcher is running. | `No watcher is running.` |
| `secretless-ai watch uninstall` | `0` | Nothing is installed and no watcher is running. | `No LaunchAgent found to remove, and no watcher is running.` |
| `secretless-ai watch start` | `1` | There is no transcript directory to watch. | `Watcher did not start; the log lines above say why.` |
| `secretless-ai watch` | `2` | No action. | `start Start watching transcripts for credentials (foreground)` |
| `secretless-ai watch nosuch` | `2` | An action it does not have. | `Unknown watch action: nosuch` |
| `secretless-ai watch start` | `0` | The watcher ran until `SIGINT` (Ctrl+C) or `SIGTERM` ended it. | not run by the test: it runs until it is ended. One run by hand for each signal gave the code. |
| `secretless-ai watch install` | `0` | The watcher was started in the background. | not run by the test: it leaves a process running. One run by hand gave the code. |
| `secretless-ai watch install` | `1` | The background process did not start. | not run by the test: the code is from the source, and no run here produced it. |

### `secretless-ai secret`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai secret set DEMO_WORD` | `0` | The value was on standard input. | `Stored: DEMO_WORD (17 chars, printable ASCII)` |
| `secretless-ai secret set DEMO_WORD` | `1` | No value was on standard input. | `Error: no value provided.` |
| `secretless-ai secret set 1DEMO` | `1` | A name it does not take. | `Error: Invalid secret name.` |
| `secretless-ai secret set DEMO_WORD` | `1` | The value was on standard input, and the configuration names a backend this version does not implement. | `Error: Backend "nosuch" is not supported by secretless-ai 0.23.1.` |
| `secretless-ai secret set DEMO_WORD --from-clipboard` | `1` | No clipboard tool is on `PATH`. | `No clipboard tool was found` |
| `secretless-ai secret set` | `2` | No name. | `The value is asked for with input hidden, or read from a pipe.` |
| `secretless-ai secret set DEMO_WORD` | `130` | Ctrl+C at the prompt for the value. | not run by the test: it needs a terminal. The code is from the source. |
| `secretless-ai secret list` | `0` | Nothing is stored. | `No secrets stored.` |
| `secretless-ai secret list` | `0` | One secret is stored. | `1 secret(s):` |
| `secretless-ai secret list` | `1` | The configuration names a backend this version does not implement. | `Error: Backend "nosuch" is not supported by secretless-ai 0.23.1.` |
| `secretless-ai secret list extra` | `2` | An argument. `secret list` takes none. | `It lists every stored name, and it was NOT filtered by that token.` |
| `secretless-ai secret list --needs-rotation` | `0` | No exposure is recorded. | `No exposed secret is waiting for rotation.` |
| `secretless-ai secret list --needs-rotation` | `1` | A stored secret was recorded as exposed and has no new value yet. | `1 exposed secret(s) need rotation:` |
| `secretless-ai secret show DEMO_WORD` | `0` | The secret is stored. | `Value stored (local backend), never printed by this command` |
| `secretless-ai secret show DEMO_WORD` | `1` | The secret is not stored. | `Secret not found: DEMO_WORD` |
| `secretless-ai secret show` | `2` | No name. | `Usage: secretless-ai secret show <NAME> [--json]` |
| `secretless-ai secret exposed DEMO_WORD --where demo` | `0` | The secret is stored. | `The value stays valid until it is replaced at its provider.` |
| `secretless-ai secret exposed DEMO_WORD --where demo` | `1` | The secret is not stored. | `Error: Secret not found: DEMO_WORD` |
| `secretless-ai secret exposed DEMO_WORD` | `2` | No `--where`. | `--where is required: a short note saying where the value was exposed` |
| `secretless-ai secret get DEMO_WORD --force` | `0` | The secret is stored. | `placeholder-value` |
| `secretless-ai secret get DEMO_WORD` | `1` | The secret is stored, and standard output is not a terminal. | `secretless: Blocked -- secret values cannot be read in non-interactive contexts.` |
| `secretless-ai secret get DEMO_WORD --force` | `1` | The secret is not stored. | `Secret not found: DEMO_WORD` |
| `secretless-ai secret get DEMO_WORD --force` | `1` | The secret is stored, and a variable of an AI agent runtime is set, here `CLAUDECODE`. | `Refused: 'secretless-ai secret get --force' prints a secret value.` |
| `secretless-ai secret get` | `2` | No name. | `Usage: secretless-ai secret get <NAME>` |
| `secretless-ai secret rm DEMO_WORD` | `0` | The secret is stored. | `Removed: DEMO_WORD` |
| `secretless-ai secret rm DEMO_WORD` | `1` | The secret is not stored. | `Secret not found: DEMO_WORD` |
| `secretless-ai secret rm` | `2` | No name. | `Usage: secretless-ai secret rm <NAME>` |
| `secretless-ai secret sync --from vault --only DEMO_WORD` | `1` | `VAULT_ADDR` and `VAULT_TOKEN` are not set. | `Error: Source backend "vault" is not reachable: VAULT_ADDR and VAULT_TOKEN must be set` |
| `secretless-ai secret sync` | `2` | No `--from`. | `--from is required: name the backend to copy from.` |
| `secretless-ai secret sync --from vault` | `2` | No name is chosen: there is no `--only`, and no `.secretless` in the current directory. | `No .secretless manifest in this directory, so no names were chosen to sync.` |
| `secretless-ai secret sync --from vault --only DEMO_WORD` | `0` | The named secret was copied from the shared backend. | not run by the test: it needs an account of a shared backend. The code is from the source. |
| `secretless-ai secret push DEMO_WORD --to vault` | `1` | The secret is stored, and `VAULT_ADDR` and `VAULT_TOKEN` are not set. | `Vault is not configured: VAULT_ADDR and VAULT_TOKEN are not set.` |
| `secretless-ai secret push DEMO_WORD --to vault` | `1` | The secret is not stored. | `Not stored on this machine: DEMO_WORD` |
| `secretless-ai secret push` | `2` | No name. | `Name the secrets to push.` |
| `secretless-ai secret push DEMO_WORD --to vault` | `0` | The secret was written to the cloud store. | not run by the test: it needs an account of the store. The code is from the source. |
| `secretless-ai secret` | `2` | No subcommand. | `secretless-ai secret show <NAME> (description and metadata, never the value)` |
| `secretless-ai secret nosuch` | `2` | A subcommand it does not have. | `Unknown secret command: nosuch` |

### `secretless-ai env`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai env` | `0` | A secret is stored. | `export DEMO_WORD='placeholder-value'` |
| `secretless-ai env` | `0` | Nothing is stored. | none |
| `secretless-ai env --only NO_SUCH_NAME` | `1` | The name is not stored. | `secretless: env: Requested secret not found in the store: NO_SUCH_NAME` |
| `secretless-ai env` | `1` | A variable of an AI agent runtime is set, here `CLAUDECODE`. | `Refused: 'secretless-ai env' exports every stored secret as plaintext.` |
| `secretless-ai env` | `1` | The configuration names a backend this version does not implement. | `secretless: env: Backend "nosuch" is not supported by secretless-ai 0.23.1.` |
| `secretless-ai env` | `2` | A flag it does not have, here `--jsno`. | `Unknown option: --jsno` |

### `secretless-ai export`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai export --out demo.secretless-bundle` | `0` | A secret is stored, and `SECRETLESS_EXPORT_PASSPHRASE` is set. | `Exported 1 secret(s) from local to <path>:` |
| `secretless-ai export --out demo.secretless-bundle` | `1` | Nothing is stored, and `SECRETLESS_EXPORT_PASSPHRASE` is set. | `The secret store is empty. Nothing was exported.` |
| `secretless-ai export --out demo.secretless-bundle` | `1` | There is no terminal to ask for the passphrase on, and `SECRETLESS_EXPORT_PASSPHRASE` is not set. | `No passphrase. Run this in a terminal to be prompted, or set SECRETLESS_EXPORT_PASSPHRASE.` |
| `secretless-ai export --out demo.secretless-bundle` | `1` | The file exists already. | `<path> already exists. Nothing was exported, and the file was not changed.` |
| `secretless-ai export --out demo.txt` | `1` | The file name has another ending. | `The bundle file name must end in .secretless-bundle: <path>` |
| `secretless-ai export --out demo.secretless-bundle` | `1` | A variable of an AI agent runtime is set, here `CLAUDECODE`. | `Refused: export writes every selected secret to a file whose passphrase the caller chooses.` |
| `secretless-ai export` | `2` | No `--out`. | `Usage: npx secretless-ai export --out <file>.secretless-bundle [--only KEY1,KEY2]` |

### `secretless-ai setup`

With no `.secretless` file, the two forms end on different codes: `setup` prints how to write one and reports no failure, and `setup --check` fails. A CI step uses `setup --check`.

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai setup --check` | `0` | `.secretless` requires a name, and it is stored. | `PASS: All required secrets are configured.` |
| `secretless-ai setup --check` | `0` | `.secretless` requires a name, and a variable of that name is set. | `Satisfied: 1 secret(s) (1 from environment)` |
| `secretless-ai setup` | `0` | `.secretless` requires a name, and it is stored. | `PASS: All required secrets are configured.` |
| `secretless-ai setup` | `0` | There is no `.secretless`. Nothing was set up. | `No .secretless manifest found in this directory.` |
| `secretless-ai setup --check` | `1` | There is no `.secretless`. | `FAIL: No .secretless manifest to check against.` |
| `secretless-ai setup --check` | `1` | `.secretless` requires a name that is neither stored nor set. | ``` FAIL: Run `secretless-ai setup` to configure missing secrets. ``` |
| `secretless-ai setup` | `1` | `.secretless` requires a name that is neither stored nor set, and there is no terminal to ask on. | `FAIL: Standard input is not a terminal, so setup did not prompt for them.` |
| `secretless-ai setup --check` | `1` | `.secretless` holds a line that is not a name. | `FAIL: .secretless could not be parsed. Nothing was checked.` |
| `secretless-ai setup --backend nosuch` | `2` | A backend it does not take. | `Unknown backend type: nosuch.` |

### `secretless-ai trust`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai trust` | `0` | The current directory holds a `.secretless`. | `Its profile: line is now followed. A change to the file untrusts it again.` |
| `secretless-ai trust` | `1` | There is no `.secretless`. | `No .secretless file was found for <path>, so nothing was trusted.` |
| `secretless-ai trust` | `2` | A flag it does not have, here `--jsno`. | `Unknown option: --jsno` |

### `secretless-ai hook`

`hook --check-only` and `hook --check-prompt` are run by Claude Code, which reads their code `2` as a block.

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai hook install` | `0` | A git repository with no pre-commit hook. | `Pre-commit hook installed.` |
| `secretless-ai hook install` | `1` | The current directory is not in a git repository. | `Not a git repository (no .git directory).` |
| `secretless-ai hook install` | `1` | A git repository with a pre-commit hook of another origin. | `A pre-commit hook already exists (not from secretless).` |
| `secretless-ai hook status` | `0` | The hook is not installed. | `Pre-commit hook: not installed` |
| `secretless-ai hook status` | `0` | A git repository where the hook is installed. | `Pre-commit hook: installed` |
| `secretless-ai hook uninstall` | `0` | A git repository where the hook is installed. | `Pre-commit hook removed.` |
| `secretless-ai hook uninstall` | `1` | A git repository with no pre-commit hook. | `No pre-commit hook found.` |
| `secretless-ai hook --check-only` | `0` | No session was ever warmed. | none |
| `secretless-ai hook --check-only` | `0` | The session is warm. | none |
| `secretless-ai hook --check-only` | `2` | The session file fails its integrity check. | `Secretless session file failed integrity check (tampered). Run: secretless-ai warm` |
| `secretless-ai hook --check-only` | `2` | The session has expired. | `Secretless session expired. Run: secretless-ai broker start, then: secretless-ai warm` |
| `secretless-ai hook --check-prompt` | `0` | The prompt on standard input holds no credential. | none |
| `secretless-ai hook --check-prompt` | `1` | The prompt on standard input holds no credential, and the configuration names a backend this version does not implement, so the prompt was not compared with the stored values. | `Secretless: stored values not compared: backend nosuch is not supported by this version.` |
| `secretless-ai hook --check-prompt` | `2` | The prompt on standard input holds a credential. | `Secretless: prompt not sent: it holds a value that matches the Anthropic API Key pattern.` |
| `secretless-ai hook` | `2` | No subcommand. | `Unknown hook command: (none)` |

### `secretless-ai git-credential`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai git-credential install --host git.example.com --name DEMO_WORD` | `0` | `git` is on `PATH`, as in a git repository here. | `No credential value was written to any file.` |
| `secretless-ai git-credential install --host git.example.com --name DEMO_WORD` | `1` | `git` is not on `PATH`. | `Error: git was not found on PATH, so the git config could not be read or changed.` |
| `secretless-ai git-credential install --host git.example.com` | `2` | No `--name`. | `--name is required: the secret store name holding the token, e.g. --name GITHUB_TOKEN` |
| `secretless-ai git-credential uninstall --host git.example.com` | `0` | `git` is on `PATH`, as in a git repository here, and nothing is installed for the host. | `Nothing was changed.` |
| `secretless-ai git-credential uninstall` | `2` | No `--host`. | `--host is required, e.g. --host github.com` |
| `secretless-ai git-credential get --host git.example.com --name DEMO_WORD` | `0` | The secret is stored, and standard input holds git's request for that host. | `password=placeholder-value` |
| `secretless-ai git-credential get --host git.example.com --name DEMO_WORD` | `0` | Standard input holds git's request for another host. Nothing is answered, so git asks elsewhere. | none |
| `secretless-ai git-credential get --host git.example.com --name DEMO_WORD` | `1` | The secret is not stored, and standard input holds git's request for that host. | `so git was given no credential for git.example.com.` |
| `secretless-ai git-credential store --host git.example.com --name DEMO_WORD` | `0` | Whatever git sends. Nothing is stored. | none |
| `secretless-ai git-credential erase --host git.example.com --name DEMO_WORD` | `0` | Standard input holds git's request for that host. The secret is left in the store. | `git.example.com did not accept the token stored as DEMO_WORD. It was left in the store.` |
| `secretless-ai git-credential` | `2` | No action. | `git-credential needs an action.` |

### `secretless-ai protect-mcp`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai protect-mcp` | `0` | No MCP configuration was found. | `Looked in:` |
| `secretless-ai protect-mcp` | `0` | `~/.cursor/mcp.json` holds a server with a credential. It was encrypted. | `1 secret(s) encrypted across 1 server(s).` |
| `secretless-ai protect-mcp --backend vault` | `1` | `~/.cursor/mcp.json` holds a server with a credential, and `VAULT_ADDR` and `VAULT_TOKEN` are not set. | `Error: Configured backend "vault" is not reachable: VAULT_ADDR and VAULT_TOKEN must be set` |
| `secretless-ai protect-mcp --backend nosuch` | `2` | A backend it does not take. | `Unknown backend type: nosuch.` |

### `secretless-ai mcp-status`

`mcp-status` reports, and its code does not say whether a server is protected: a server with a credential in plain text ends on the code of a run that found none.

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai mcp-status` | `0` | No MCP configuration was found. | `Looked in:` |
| `secretless-ai mcp-status` | `0` | `~/.cursor/mcp.json` holds a server with a credential in plain text. | `! demo: EXPOSED (1 plaintext secret(s))` |
| `secretless-ai mcp-status --history` | `0` | No start of a protected server is recorded. | `No start is recorded.` |
| `secretless-ai mcp-status` | `0` | A flag it does not have, here `--jsno`. It is passed over with a warning. | `Warning: ignoring unknown flag --jsno.` |
| `secretless-ai mcp-status` | `1` | The configuration names a backend this version does not implement. | `Backend: nosuch (unsupported by 0.23.1)` |

### `secretless-ai mcp-unprotect`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai mcp-unprotect` | `0` | `protect-mcp` changed a configuration before. It was restored. | `Restored 1 config(s) to original state.` |
| `secretless-ai mcp-unprotect` | `0` | There is nothing to restore. | `No backups found to restore.` |
| `secretless-ai mcp-unprotect` | `1` | `protect-mcp` changed a configuration before, and the configuration of the tool now names a backend this version does not implement. Nothing was restored. | `Error: Backend "nosuch" is not supported by secretless-ai 0.23.1.` |
| `secretless-ai mcp-unprotect` | `2` | A flag it does not have, here `--jsno`. | `Unknown option: --jsno` |

### `secretless-ai mcp-pin`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai mcp-pin --all` | `0` | `protect-mcp` protected a server that starts a package at one exact version, and pinned it. | `pinned already` |
| `secretless-ai mcp-pin --all` | `1` | No MCP configuration was found. | `No protected server was found.` |
| `secretless-ai mcp-pin --all` | `1` | `protect-mcp` protected a server of `~/.cursor/mcp.json` that names its script by a relative path, which cannot be pinned. | `not pinned: the script is a relative path, which names another file in each directory the client starts it from` |
| `secretless-ai mcp-pin nosuch` | `1` | No server has the name. | `No server is named nosuch in the configs protect-mcp rewrites.` |
| `secretless-ai mcp-pin` | `2` | No server and no `--all`. | `mcp-pin takes one server, or --all. Nothing was pinned.` |
| `secretless-ai mcp-pin` | `2` | A flag it does not have, here `--jsno`. | `Unknown option: --jsno` |

### `secretless-ai inventory`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai inventory` | `0` | The project and the home directory hold no skill and no instruction file. | `0 file(s): 0 new, 0 changed, 0 unchanged, 0 removed.` |
| `secretless-ai inventory --json` | `0` | The same, as JSON. | `"files": []` |
| `secretless-ai inventory` | `1` | An instruction file could not be read. | not run by the test: [src/inventory.test.ts](../src/inventory.test.ts) runs it with a file whose permissions refuse reading, and holds the code. |
| `secretless-ai inventory .` | `2` | A path. It lists the current directory and takes none. | `` `inventory` was not run. Nothing was changed. `` |
| `secretless-ai inventory` | `2` | A flag it does not have, here `--jsno`. | `Unknown option: --jsno` |

### `secretless-ai backend`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai backend` | `0` | The configuration names the `local` backend. | `Current: local` |
| `secretless-ai backend` | `1` | The configuration names a backend this version does not implement. | `Current: nosuch (unsupported by 0.23.1)` |
| `secretless-ai backend set local` | `0` | The backend was set. | `Backend set to: local` |
| `secretless-ai backend set vault` | `1` | `VAULT_ADDR` and `VAULT_TOKEN` are not set. The configuration was not changed. | `Cannot use Vault backend: VAULT_ADDR and VAULT_TOKEN must be set.` |
| `secretless-ai backend set nosuch` | `2` | A backend it does not take. | `Unknown backend type: nosuch.` |
| `secretless-ai backend list` | `0` | A secret is stored. | `Total: 1 entry` |
| `secretless-ai backend list` | `1` | The configuration names a backend this version does not implement. | `Error: Backend "nosuch" is not supported by secretless-ai 0.23.1.` |
| `secretless-ai backend purge` | `0` | A secret is stored. Without `--yes` nothing was deleted. | `This will delete 1 entry from the local backend.` |
| `secretless-ai backend purge --yes` | `0` | A secret is stored. It was deleted. | `Deleted 1 entry from local.` |
| `secretless-ai backend purge --yes` | `1` | The configuration names a backend this version does not implement. | `Error: Backend "nosuch" is not supported by secretless-ai 0.23.1.` |
| `secretless-ai backend purge --prefix nosuch` | `2` | A prefix it does not take. | `Unknown prefix: nosuch. Use 'mcp' or 'secret'.` |
| `secretless-ai backend nosuch` | `2` | A subcommand it does not have. | `Unknown backend command: nosuch` |

### `secretless-ai migrate`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai migrate --from local --to keychain` | `0` | On macOS, with nothing stored. | `No secrets found to migrate.` |
| `secretless-ai migrate --from local --to keychain` | `1` | On macOS, with a secret stored, and the keychain turned off by `SECRETLESS_OS_KEYCHAIN=off`. No secret was copied, and the configuration names the new backend all the same. | `Failed: 1 secret(s)` |
| `secretless-ai migrate --from local --to vault` | `1` | `VAULT_ADDR` and `VAULT_TOKEN` are not set. | `Vault backend requires VAULT_ADDR and VAULT_TOKEN environment variables.` |
| `secretless-ai migrate` | `2` | No `--from` and no `--to`. | `Usage: npx secretless-ai migrate` |
| `secretless-ai migrate --from local --to local` | `2` | One backend given as both. | `Source and destination backends are the same: local` |
| `secretless-ai migrate --from local --to vault` | `0` | Every secret was copied. | not run by the test: it needs a second store, an account or the keychain of the machine. The code is from the source. |

### `secretless-ai cache`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai cache` | `0` | The configuration names the `local` backend. | `Status: Not needed (local backend has no auth prompts)` |
| `secretless-ai cache` | `1` | The configuration names a backend this version does not implement. | `Status: not known, whether the cache applies was not read` |
| `secretless-ai cache ttl 5m` | `0` | The time was set. | `Cache TTL set to 5m.` |
| `secretless-ai cache clear` | `0` | There is no cache file. | `No cache file found.` |
| `secretless-ai cache ttl nope` | `2` | A duration it does not take. | `Invalid duration: "nope". Use: 5m, 1h, 1d, 300, or off` |
| `secretless-ai cache nosuch` | `2` | A subcommand it does not have. | `Unknown cache command: nosuch` |

### `secretless-ai scope`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai scope list` | `0` | No baseline is stored. | `No scope baselines stored.` |
| `secretless-ai scope reset DEMO_WORD` | `0` | There is no baseline of that name. | `No baseline found for "DEMO_WORD".` |
| `secretless-ai scope discover DEMO_WORD` | `1` | The secret is not stored. | `Credential "DEMO_WORD" not found in secret store.` |
| `secretless-ai scope discover DEMO_WORD` | `1` | The secret is stored, and its value is not of a provider the command knows. | `Unable to detect credential provider.` |
| `secretless-ai scope check DEMO_WORD` | `1` | There is no baseline of that name. | `No baseline found for "DEMO_WORD".` |
| `secretless-ai scope discover` | `2` | No name. | `Usage: secretless-ai scope discover <credential-name>` |
| `secretless-ai scope` | `2` | No subcommand. | `discover <name> Discover permissions and save baseline` |
| `secretless-ai scope discover DEMO_WORD` | `0` | The provider answered, and the baseline was saved. | not run by the test: it needs an account of Google Cloud, Vault or AWS. The code is from the source. |
| `secretless-ai scope check DEMO_WORD` | `0` | The provider answered. The code is the same when the scope has grown since the baseline: read the text for `EXPANDED`. | not run by the test: it needs an account of Google Cloud, Vault or AWS. The code is from the source. |

### `secretless-ai broker`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai broker status` | `0` | No broker is running. | `Broker daemon is not running.` |
| `secretless-ai broker stop` | `0` | No broker is running. | `Broker daemon is not running.` |
| `secretless-ai broker start --grant-file missing.json` | `1` | The grant file does not exist. The broker was not started. | `Error: Grant file <path> does not exist. The broker was not started` |
| `secretless-ai broker start --port 0` | `2` | A port it cannot use. | `Invalid port: 0. Must be 1-65535.` |
| `secretless-ai broker start` | `0` | The broker ran until `SIGINT` (Ctrl+C) or `SIGTERM` ended it. | not run by the test: it runs until it is ended. One run by hand for each signal gave the code. |
| `secretless-ai broker try` | `0` | The grant was served, against stand-ins on this machine. | `The agent's side received the API's answer and nothing else. It did not receive the token.` |
| `secretless-ai broker try --replay-refusal` | `1` | The stand-in refused the grant, as the flag asks. | `The grant was refused.` |
| `secretless-ai broker try extra` | `2` | An argument it does not take. | `broker try does not take extra.` |
| `secretless-ai broker try` | `130` | Ctrl+C while it ran. With `SIGTERM` the source has `143` in its place. | not run by the test: the run is over in about a second. The codes are from the source. |
| `secretless-ai broker connect demo-idp --token-endpoint https://idp.example.com/token --grant grant://demo --trust-class demo:read --scope demo.read --audience https://api.example.com --ttl 300 --grant-file grants.json` | `0` | `grants.json` is a grant file that loads. The provider was added, and no request was made. | `ok: added the provider demo-idp and the binding of grant://demo to <path>.` |
| `secretless-ai broker connect demo-idp --token-endpoint https://idp.example.com/token --grant grant://demo --trust-class demo:read --scope demo.read --audience https://api.example.com --ttl 300 --grant-file grants.json` | `1` | `grants.json` does not load. It was not changed. | `Failed to load grants from <path>` |
| `secretless-ai broker connect` | `2` | No id for the provider. | `broker connect needs an id for the new provider.` |
| `secretless-ai broker issuer export --out out --grant-file grants.json` | `0` | `grants.json` is a grant file that loads. | `Publish each file at its URL, unchanged:` |
| `secretless-ai broker issuer export --out out --grant-file grants.json` | `1` | `grants.json` does not exist. | `does not exist, so there is no issuer to export.` |
| `secretless-ai broker issuer` | `2` | No subcommand of `issuer`. | `broker issuer needs a command. Its one command is export.` |
| `secretless-ai broker check demo-idp --grant-file grants.json` | `1` | `grants.json` does not load. | `Failed to load grants from <path>` |
| `secretless-ai broker check demo-idp` | `2` | There is no grant file. | `Name the grant file that holds the provider: --grant-file <path>` |
| `secretless-ai broker check` | `2` | No id of a provider. | `broker check needs the id of a provider in the grant file.` |
| `secretless-ai broker check demo-idp` | `0` | The provider issued a token, and the API answered. | not run by the test: it needs an account of an identity provider. The code is from the source. |
| `secretless-ai broker` | `2` | No subcommand. | `start Start the credential broker daemon (foreground)` |

### `secretless-ai vault`

`vault exec` hands on the exit code of the command it starts, as [`secretless-ai run`](#secretless-ai-run) does. A code of the tool's own is `1` or `2`, and standard error then carries the line of its row, except where a signal ended the command.

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai vault init` | `0` | There is no vault. One was made. | `Identity Vault initialized.` |
| `secretless-ai vault init` | `0` | There is a vault. It was left as it was. | `Vault already initialized for agent` |
| `secretless-ai vault register demo` | `0` | There is a vault, and the value was on standard input. | `Credential registered in namespace "demo".` |
| `secretless-ai vault register demo` | `1` | There is a vault, and no value was on standard input. | `Error: no value provided. Pipe the value on stdin, or use --env NAME.` |
| `secretless-ai vault register` | `2` | No namespace. | `Usage: secretless-ai vault register <namespace> [options]` |
| `secretless-ai vault list` | `0` | There is a vault. | `No credentials in vault.` |
| `secretless-ai vault list` | `1` | There is no vault. | `Error: Vault not initialized. Run:` |
| `secretless-ai vault exec demo -- sh -c 'exit 7'` | `7` | `demo` is registered. The code is that of the command. | none |
| `secretless-ai vault exec demo -- sh -c 'exit 0'` | `0` | `demo` is registered. The code is that of the command. | none |
| `secretless-ai vault exec demo -- sh -c 'kill -TERM $$'` | `1` | `demo` is registered. A signal ended the command. | none |
| `secretless-ai vault exec demo -- no-such-program-here` | `1` | `demo` is registered. The command could not be started. | `secretless: Failed to start no-such-program-here:` |
| `secretless-ai vault exec demo -- sh -c 'exit 7'` | `1` | There is a vault, and `demo` is not registered. The command was not started. | `Error: Vault resolution denied: Namespace "demo" not found` |
| `secretless-ai vault exec demo` | `2` | No `--` and no command. | `Usage: secretless-ai vault exec <namespace> -- <command> [args...]` |
| `secretless-ai vault rotate demo` | `0` | `demo` is registered, and the new value was on standard input. | `Credential rotated for namespace "demo".` |
| `secretless-ai vault rotate demo` | `1` | There is a vault, `demo` is not registered, and the new value was on standard input. | `Error: Cannot rotate: no credential found for namespace "demo"` |
| `secretless-ai vault revoke demo` | `0` | `demo` is registered. | `Namespace "demo" revoked and credential deleted.` |
| `secretless-ai vault revoke demo` | `1` | There is a vault, and `demo` is not registered. | `Error: Namespace "demo" not found` |
| `secretless-ai vault audit` | `0` | There is no vault. | `No audit events found.` |
| `secretless-ai vault scan` | `0` | The folder holds no credential. | `No hardcoded credentials found.` |
| `secretless-ai vault scan` | `0` | The folder holds a credential. Unlike `scan`, the code does not say so. | `Found 1 credential(s) that could be moved to the vault:` |
| `secretless-ai vault scan missing` | `0` | The folder does not exist. Unlike `scan`, the code does not say so. | `1 path(s) could not be read, so they are not known to be clean.` |
| `secretless-ai vault test` | `0` | There is a vault. | `[OK] Vault unlocks with agent identity` |
| `secretless-ai vault test` | `1` | There is no vault. | `[FAIL] No agent identity found` |
| `secretless-ai vault migrate` | `0` | There is a vault, and a secret is stored. | `Migrated: 1, Skipped: 0` |
| `secretless-ai vault migrate --env-file missing.env` | `9` | The file does not exist. Node.js reads `--env-file` from the command line itself and ended the process before the tool started. | not run by the test: the code is that of Node.js, and another version may have another. Two runs by hand with Node.js 26.13.1 gave it. |
| `secretless-ai vault` | `2` | No subcommand. | `init Initialize vault with agent identity` |

### `secretless-ai warm`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai warm --no-broker` | `0` | The session was warmed, with no Touch ID tool on `PATH`. | `Session is warm.` |
| `secretless-ai warm --no-broker` | `0` | The session is warm already. The preload is run again, and the store answers or needs none. | `Session is already warm.` |
| `secretless-ai warm --no-broker` | `0` | On macOS, with the keychain backend and nothing stored. The store answered and holds no entry. | `Cache: nothing stored (the store answered and holds no entry)` |
| `secretless-ai warm --no-broker` | `1` | On macOS, with the keychain backend, one name in its index, and the keychain turned off by `SECRETLESS_OS_KEYCHAIN=off`. The store refused the preload. The session was warmed all the same, with no Touch ID tool on `PATH`. | `Cache: NOT preloaded: /usr/bin/security was not started: SECRETLESS_OS_KEYCHAIN=off is set in this process.` |
| `secretless-ai warm --no-broker` | `0` | The store answered for every entry. | not run by the test: it needs a store other than the encrypted file that holds a secret, so the keychain of the machine or an account. The code is from the source, and the line is `Cache: 3 secrets preloaded` for three. |
| `secretless-ai warm --no-broker` | `1` | The session is warm and the login keychain refused the preload, as it does in a shell signed in over SSH. On a Mac with Touch ID such a shell gets this row for a session that was warmed at the Mac's own screen; for any other it gets the last row of this table, since `warm` starts no session there. The same with no backend configured, where the store is the keychain. | not run by the test: it needs a locked login keychain. The code is from the source, and the line begins `Cache: NOT preloaded: The macOS Keychain would not return`. |
| `secretless-ai warm --no-broker` | `1` | The configuration names a backend this version does not implement. | `Error: Backend "nosuch" is not supported by secretless-ai 0.23.1.` |
| `secretless-ai warm --ttl nope` | `2` | A duration it does not take. | `Invalid TTL: nope. Examples: 300, 5m, 1h, 1d` |
| `secretless-ai warm` | `0` | The session was warmed and the broker was started in the background. | not run by the test: it leaves a process running. One run by hand gave the code. |
| `secretless-ai warm` | `1` | The Touch ID helper did not authenticate: no prompt could be shown, the prompt was dismissed, no answer came within 60 seconds, the helper found no authentication method, or it ended another way. Or there was no helper to run: the Xcode command line tools are not installed, or the compiler did not build it. | not run by the test: a real prompt that is dismissed or left unanswered needs a person at the machine. `src/commands/warm-no-session-without-prompt.test.ts` runs the case where no prompt could be shown with a stand-in helper, and `src/commands/warm-reason.test.ts` the other cases of a helper that ran; the two cases with no helper are handed to `warm` there by a mock. Each gives the code. |

### `secretless-ai install`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai install status` | `0` | The broker is not installed as a login daemon. | `LaunchAgent: not installed` |
| `secretless-ai install uninstall` | `1` | On macOS, with nothing installed. | `Broker daemon is not installed (no plist found).` |
| `secretless-ai install nosuch` | `2` | A subcommand it does not have. | `Unknown install command: nosuch` |
| `secretless-ai install` | `0` | On macOS, the login daemon's file was written. The code is the same when the daemon could not be loaded: read the `Daemon:` line. | not run by the test: it registers a daemon that runs at each login. One run by hand, with `launchctl` not on `PATH`, gave the code and `installed (not loaded)`. A run that loads the daemon was not made. |
| `secretless-ai install` | `1` | Another system than macOS. | not run by the test: the code is from the source, and no run here produced it. |

### `secretless-ai ignore`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai ignore docs/a.md` | `0` | There is no `.secretlessignore`. It was made. | `Created .secretlessignore with "docs/a.md".` |
| `secretless-ai ignore docs/a.md` | `0` | The line is there already. | `Pattern "docs/a.md" already in .secretlessignore. No change.` |
| `secretless-ai ignore ../a.md` | `1` | A path outside the folder. Nothing was written. | `Invalid pattern: "../a.md".` |
| `secretless-ai ignore` | `2` | No path. | `Usage: secretless-ai ignore <path>` |
| `secretless-ai ignore docs/a.md` | `2` | `.secretlessignore` is a symbolic link. Nothing was written. | `Refusing to write through a symlink at <path>` |

### `secretless-ai rules`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai rules` | `0` | There is no `.secretless-rules.yaml`. | `No .secretless-rules.yaml found in this directory.` |
| `secretless-ai rules` | `0` | `.secretless-rules.yaml` holds one rule. | `Custom Rules (.secretless-rules.yaml)` |
| `secretless-ai rules` | `1` | `.secretless-rules.yaml` holds a line this version does not read. | `.secretless-rules.yaml: 1 line not read` |
| `secretless-ai rules init` | `0` | There is no `.secretless-rules.yaml`. It was made. | `Created .secretless-rules.yaml` |
| `secretless-ai rules test 'ACME_*'` | `0` | A pattern it takes. | `Type: environment variable pattern` |
| `secretless-ai rules test` | `2` | No pattern. | `Usage: secretless-ai rules test <pattern>` |
| `secretless-ai rules nosuch` | `2` | A subcommand it does not have. | `Unknown rules subcommand: nosuch` |

### `secretless-ai diff`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai diff` | `0` | A git repository with a commit, and no managed file has changed. | `No secretless-managed files differ from HEAD.` |
| `secretless-ai diff` | `0` | A git repository with a commit, and `init` was run after it. A change does not set the code. | `INTRODUCED .claude/settings.json` |
| `secretless-ai diff` | `0` | A flag it does not have, here `--jsno`, in a git repository with a commit. It is passed over with a warning. | `Warning: ignoring unknown flag --jsno.` |
| `secretless-ai diff 'a;b'` | `1` | A ref with a character it does not take. | `Invalid git ref: "a;b".` |
| `secretless-ai diff` | `2` | The current directory is not in a git repository. | `Not a git repository (or any parent up to mount point).` |
| `secretless-ai diff` | `2` | A git repository with no commit. | `This repository has no commits yet, so there is no HEAD to compare against.` |
| `secretless-ai diff nosuch` | `2` | A git repository with a commit, and without that ref. | `Unknown git ref: nosuch.` |

### `secretless-ai telemetry`

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai telemetry` | `0` | The setting was shown. | `Off for this run: OPENA2A_TELEMETRY is set to turn it off.` |
| `secretless-ai telemetry off` | `0` | The setting was saved. | `Telemetry disabled for secretless-ai.` |
| `secretless-ai telemetry nosuch` | `2` | An action it does not have. | `Unknown telemetry action: nosuch` |

### `secretless-ai feedback`

`feedback` prints three links and opens nothing. No run gave it another code.

| Command line | Exit code | Condition | A line of the output |
|---|---|---|---|
| `secretless-ai feedback` | `0` | No argument. | `Secretless feedback` |
| `secretless-ai feedback` | `0` | A flag it does not have, here `--jsno`. It is passed over with a warning. | `Warning: ignoring unknown flag --jsno.` |

## A step that gates on these codes

```bash
secretless-ai scan
case $? in
  0) echo "no credential found, and the code reports no unread part" ;;
  1) echo "a credential was found, or the scan reported a part it did not read" ;;
  *) echo "the scan did not run: the command line was refused" ;;
esac
```

Exit 0 here is not a statement that everything was read. The runs under [`secretless-ai scan`](#secretless-ai-scan) that exited 0 over a part nobody read, such as an unreadable `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude.json` or `~/.cursor/mcp.json`, end in the first branch. A job that must not pass over those four files checks before this step that `~/.claude` and `~/.cursor` can be searched and that each of the four files that is there can be read.

For a first set-up in CI, `secretless-ai init` and then `secretless-ai status` both exit 0 where every detected tool could be set up, as in an empty folder. `secretless-ai verify` exits 1 there until an API key variable is set in the job's environment, so do not gate a new project on it without one.
