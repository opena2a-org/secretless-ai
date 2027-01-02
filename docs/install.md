# Install

Run Secretless with `npx`, install it from npm or Homebrew, or build it from source. The first section says what works on macOS, Linux and Windows. One section says how to upgrade, the next says what to run after upgrading in each project set up earlier, one says what removing the package leaves behind, and the last says how to check what a release installed and when Secretless reads a value it stores.

## Platform support

What Secretless does on each system, read from the source at version 0.23.1. Each row names the file it was read from. "Not supported" means the code has no path for that system. "Not tested" means the code has a path and nothing in this repository shows it running there.

| | macOS | Linux | Windows |
|---|---|---|---|
| Node.js (`engines` in `package.json`) | 20.19 or later | 20.19 or later | 20.19 or later, not tested |
| OS keychain (`src/backends/factory.ts`) | macOS Keychain, through `/usr/bin/security` | Secret Service, through `secret-tool`, when `secret-tool` is on `PATH` | not supported |
| Where secrets go with no OS keychain (`src/backends/factory.ts`) | Does not arise: the Keychain is taken to be there without a probe | With no `secret-tool` on `PATH`, the AES-256-GCM encrypted file | The encrypted file, not tested |
| Shell profile the hook is offered in (`planShellHook` in `src/env.ts`) | `~/.zshenv`, whatever `SHELL` names | `~/.zshenv` when `SHELL` ends in `/zsh`, `~/.bashrc` otherwise | PowerShell and cmd: not supported. A bash that reads `.bashrc` in the home folder: not tested |
| What `--from-clipboard` needs (`src/clipboard.ts`) | `pbpaste` and `pbcopy`, which ship with macOS | One of `xclip`, `xsel`, or `wl-paste` with `wl-copy` | `powershell.exe` on `PATH` with `Get-Clipboard`, not tested |
| Claude Code guard hook (`src/init.ts`) | Runs | Runs | not tested |
| Transcript watcher (`installWatcher` in `src/watch.ts`) | Started in the background, and again at each login by a LaunchAgent | Started in the background, until the login session ends | The same path as Linux, not tested |
| Desktop notification from the watcher (`notificationCommand` in `src/watch.ts`) | Through `osascript` | Through `notify-send` | not supported |
| Broker started at login by `install` (`src/session/install.ts`) | A LaunchAgent | not supported | not supported |
| Touch ID before `warm` starts a session (`src/session/touchid.ts`) | Asked for when the machine has it | not supported | not supported |

Nothing in this repository runs Secretless on Windows. The CI workflow (`.github/workflows/ci.yml`) runs the build and the tests on Ubuntu with Node.js 20 and 22, and no workflow runs them on macOS or Windows. The docs pages that name the system their outputs were captured on name macOS (`docs/exit-codes.md` is one). Some tests are skipped on Windows (`skipIf(process.platform === 'win32')`, as in `src/docs-install-commands.test.ts`). So each Windows entry the code has a path for is marked not tested.

What stands behind each row:

- **OS keychain.** The tests never start the real `security` or `secret-tool`: `vitest.config.ts` sets `SECRETLESS_OS_KEYCHAIN=off`, and the tests of the two backends run stand-in programs. What the real programs do is recorded as measurements in the comments of `src/backends/keychain-macos.ts` (macOS 26.6.2) and `src/backends/keychain-linux.ts` (libsecret 0.20.5 and 0.21.7 with gnome-keyring). On Windows `backend set keychain` exits 1 (`src/commands/backend.ts`), and the default store is the encrypted file. [Storage backends](use-cases/storage-backends.md) covers the backends and how to switch.
- **When the keychain does not answer.** When a call to the keychain fails, Secretless does not move to the encrypted file by itself. On macOS a refused Keychain call is an error ([Over SSH on macOS](troubleshooting.md#over-ssh-on-macos)). On Linux the choice turns on whether `secret-tool` is on `PATH`, not on whether a Secret Service is running: with `secret-tool` and no service, or a locked keyring, `secret set` fails and the error names `secretless-ai backend set local`, the command that selects the encrypted file (`secretToolStoreError` in `src/backends/keychain-linux.ts`).
- **Shell hook.** These two files are the only ones the code writes the hook to, and the hook line and what `env` prints are POSIX shell syntax (`eval "$(...)"`, `export NAME='value'`). `planShellHook` reads no other profile, and no code names a fish profile, so on macOS a bash user is offered `~/.zshenv`, and elsewhere a user of a shell other than zsh is offered `~/.bashrc`. `planShellHook` has no Windows branch: there it names `.bashrc` in the home folder unless `SHELL` ends in `/zsh`. The two PowerShell profiles are read on Windows, but not for the hook, which is never written to them: `doctor` reads them for variable names Secretless knows, and `init` and `doctor --fix` pass the value of one that is not in the environment to `setx` (`fixProfiles` in `src/doctor.ts`; [Stored secrets and settings outside projects](#stored-secrets-and-settings-outside-projects) covers it). That too is not tested on Windows: `src/doctor.test.ts` passes `platform: 'win32'` in, and calls `fixProfiles` with `dryRun` set, so `setx` is never started. In another shell, answer no (the default) or pass `--no-shell-hook`, and give a command a secret with `run --only`, which `secret set` names when the hook is declined. [The shell profile hook](use-cases/shell-profile-hook.md) covers the hook.
- **`--from-clipboard`.** On Linux the first of `xclip`, `xsel` and `wl-paste` that exists is used, with `wl-paste` tried first when `WAYLAND_DISPLAY` is set. The message for a missing tool names the packages `wl-clipboard` and `xclip`, and the Windows one says `Get-Clipboard` needs Windows PowerShell 5.1 or later. With no tool, or no text in the clipboard, `secret set` stores nothing and exits 1. No test starts a real clipboard program: the tests put stand-ins named `pbpaste`, `pbcopy`, `xclip` and `xsel` on `PATH` (`src/clipboard.test.ts`, `src/commands/secret-set-input.test.ts`), and have none for `wl-paste` or `powershell.exe`.
- **Guard hook.** `init` writes the same file on every system, with no check of the platform: `.claude/hooks/secretless-guard.sh`, a script that starts with `#!/bin/bash`, entered in `.claude/settings.json` as the command `"$CLAUDE_PROJECT_DIR"/.claude/hooks/secretless-guard.sh`. There is no PowerShell or cmd form of it. The script parses its input with `python3` when one is on `PATH` and falls back to `grep` without it. The tests run it with `bash` (`src/init.test.ts`, `src/guard-verdict-snapshot.test.ts`), on Ubuntu in CI, and its comments account for bash 3.2, the `/bin/bash` of macOS, and for bash 5. [Claude Code was blocked](use-cases/claude-code-blocked.md) shows it refusing a file read and a command.
- **Transcript watcher.** `watch install`, and a yes to the question `init` asks on a terminal, start the watcher as a background process on every system. On macOS they also write `~/Library/LaunchAgents/ai.secretless.watch.plist`, so it starts again at each login. On Linux and Windows nothing starts it at login: the last line printed says it ends with the login session and names `watch install`, the command that starts it again (`installWatcherLines` in `src/commands/transcript.ts`). When the watcher redacts a credential it writes a line to `~/.secretless-ai/watch.log` on every system, and shows a desktop notification through `osascript` on macOS and `notify-send` on Linux. On Windows, and on a Linux machine without `notify-send`, the log line is all there is.
- **Broker at login, and Touch ID.** On macOS `install` writes `~/Library/LaunchAgents/com.opena2a.secretless.plist`, which starts the broker at each login. On Linux and Windows `install` writes nothing, says the install is supported on macOS only, names `secretless-ai broker start` and exits 1 (`installDaemon` in `src/session/install.ts`). `warm` asks for Touch ID on macOS when `bioutil` reports the hardware, through a helper it compiles with `swiftc`. On Linux and Windows, as on a Mac where `bioutil` reports no such hardware, is not found, fails or does not answer in 5 seconds, it starts the session without asking (`warmSession` and `isTouchIDAvailable` in `src/session/touchid.ts`). On a Mac with the hardware and no helper built yet, where the Xcode command line tools are not installed or where `swiftc` does not build the helper, `warm` starts no session, prints what `xcode-select` or the compiler said and exits 1. In a remote shell, where no prompt can be shown, it starts no session either, says why and exits 1: [Over SSH on macOS](troubleshooting.md#over-ssh-on-macos) shows it.

**Differences outside the table.** The code branches on the system in these places too:

- `doctor` reads `~/.zshenv`, `~/.zshrc` and `~/.zprofile` when `SHELL` names zsh, and on macOS when it names neither zsh nor bash; otherwise `~/.bashrc`, `~/.bash_profile` and `~/.profile`. On Windows it reads the two PowerShell profiles and no other, whatever `SHELL` names (`resolveProfileSpecs` in `src/doctor.ts`). [Run doctor](use-cases/run-doctor.md) covers what it reports. When no key is in the environment, `verify` makes a shorter check of its own: `~/.zshenv` and `~/.zshrc` on macOS and when `SHELL` names zsh, `~/.bashrc` and `~/.bash_profile` otherwise, Windows included (`quickDiagnosis` in `src/doctor.ts`). On macOS alone, in a remote sign-in with the Keychain as the store in use, `doctor` and `verify` ask the login keychain whether it answers, and report it when it refuses (`remoteKeychainRefusal` in `src/doctor.ts`; [Over SSH on macOS](troubleshooting.md#over-ssh-on-macos)).
- `broker start` refuses a socket path longer than 108 bytes on Linux, and on macOS longer than 253 bytes under libuv 1.53.0 or later and 104 bytes under an earlier one. On Windows no length is checked (`socketPathMaxBytes` in `src/broker/daemon.ts`). [Run the broker](use-cases/run-broker.md) has the message and the fix.
- On macOS and Linux the broker refuses an assertion signing key or an agent credential file whose permission bits let another user read or write it. On Windows the bits are not looked at, because a file there takes its directory's access list (`src/broker/grant-config.ts`, `src/broker/proxy.ts`).
- `run --only` leaves a variable named after a stored secret it was not asked for out of the command's environment. The names are compared exactly on macOS and Linux, and without case on Windows, which reads variable names that way (`withoutUnrequested` in `src/run.ts`).
- A `secret://` reference that names the `keychain` backend is refused on Windows: the error says `OS keychain is not supported on win32`, and the encrypted file is not read in its place (`src/phantom/resolver.ts`).
- A command that the MCP wrapper, `protect-mcp` or `mcp-status` tells you to run is printed on macOS and Linux as the quoted paths of this build's `node` and CLI script, when that script is this package's own. Those quotes are a POSIX shell's, so on Windows the line is `npx secretless-ai@<version>` and the command (`printedCommand` in `src/printed-command.ts`).

Not tested on Windows, as above.

**WSL and containers.** The code detects neither. Its only test is `process.platform`, so each takes the Linux column where Node reports `linux`. Not tested in either. What follows from the rows above:

- The keychain is chosen by `secret-tool` on `PATH` alone. An image without it uses the encrypted file. One with it and no Secret Service running gets the error above until you run `secretless-ai backend set local`.
- The key of the encrypted file is derived from the home folder path and `USER` (`src/backends/local.ts`), so a store written under one home folder or user name is not readable under another.
- `--from-clipboard` tries the Linux tools only. Under WSL it never starts `powershell.exe`.

[Environment variables](environment-variables.md) lists `SECRETLESS_OS_KEYCHAIN`, `SHELL`, `WAYLAND_DISPLAY` and the others named here.

## npm

```bash
npx secretless-ai init          # run once, no install
npm install -g secretless-ai    # install globally
```

Requires Node.js 20.19 or later.

## Homebrew

```bash
brew install opena2a-org/tap/secretless-ai
```

## From source

```bash
git clone https://github.com/opena2a-org/secretless-ai.git
cd secretless-ai
npm install
npm run build && npm test
node dist/cli.js verify
```

In a shell where no known API key variable is set, `node dist/cli.js verify` exits 1 and prints `WARN No API keys found in env vars.` That is expected before you store a key: the build works, and [step 2 of Getting started](getting-started.md#step-2-confirm-the-setup) says which line to read.

To set Secretless up in a container, a CI job or a wrapper script, [Environment variables](environment-variables.md) lists every variable it reads and what each one changes.

Next: [Getting started](getting-started.md) takes a project from `init` to a first command that receives a stored secret, one confirmed step at a time. [Troubleshooting](troubleshooting.md) covers a first-run message that page does not show, and the command that fixes it.

## Upgrade

Take the newer version by the route you installed by, then print the version you now run:

```bash
npm install -g secretless-ai@latest              # installed from npm
brew upgrade opena2a-org/tap/secretless-ai       # installed from the Homebrew tap
npx secretless-ai@latest init                    # run with npx: name the version in each command
secretless-ai --version                          # also -v or -V; with npx: npx secretless-ai@latest --version
```

`--version` prints the version on its first line and the telemetry setting on its second. From the build of this repository, with `OPENA2A_TELEMETRY=off`:

```
secretless-ai 0.23.1
Telemetry: off (turn on: unset OPENA2A_TELEMETRY  •  details: opena2a.org/telemetry)
```

The three upgrade commands were not run for this page, so no output is shown for them.

Upgrading the package changes nothing in your projects. [After upgrading](#after-upgrading) names the command to run in each project an earlier version set up, and how to confirm the project then has the current hooks.

### The pre-commit hook

`init` does not write or change the git pre-commit hook, and `status` has no row for it. In this package only `hook install` writes that file, and `hook status` reports on it (`src/git-hook.ts`), so the hook stays as it was written until `hook install` runs again.

A pre-commit hook this version writes is pinned to the copy of Secretless that wrote it. To see what a project's hook runs, read the last line of `.git/hooks/pre-commit`, the one that ends in `scan-staged`:

```bash
tail -n 1 .git/hooks/pre-commit
```

The line has one of three forms. Each was checked by writing the hook with the published 0.22.1 or with the build of this repository (0.23.1), and against `src/hook-prefix.ts`:

- **Two paths.** Written by `hook install` from an installed copy or a build. The line ends in the node binary and the `cli.js` of that copy as quoted absolute paths, after a test that the `cli.js` file is there. From a copy of the build in a temporary folder, the end of the line:

  ```
  '/opt/homebrew/bin/node' '/private/tmp/secretless-hook-demo/new/node_modules/secretless-ai/dist/cli.js' scan-staged
  ```

  This form holds no version number: the hook runs whatever is at that path. Run the two quoted paths with `--version` after them to print the version. An upgrade that puts the newer version at the same path changes what the hook runs, and one that moves or removes the file leaves a hook that blocks each commit, as shown below. Which of the two each upgrade command above does was not checked for this page.
- **An exact version.** Written by `hook install` from a copy in npm's npx cache, which npm may remove. The line names the version that wrote it, and upgrading the package does not change it:

  ```
  npm_config_offline=true npx --yes secretless-ai@0.23.1 scan-staged
  ```

  This line came from a copy of the build placed under a directory named `_npx`, the name `src/hook-prefix.ts` knows the cache by. `npx` itself was not run to write it, and the `npx` form of the command below was not run for this page.
- **No pin.** The published 0.22.1 wrote `npx secretless-ai scan-staged`, which names no copy and no version, so `npx` chooses one at each commit. In the project checked here it found none and printed `npm warn exec The following package was not found and will be installed: secretless-ai@0.23.0` before the scan ran.

To move the hook to the version you now run, run `hook install` with that version in the project:

```bash
secretless-ai hook install                       # with npx: npx secretless-ai@latest hook install
```

When the hook there is one Secretless wrote, in any of the three forms, `hook install` writes the whole file again, prints `Pre-commit hook updated.` and exits 0. It keeps no copy of the old file, so a line you added to the hook is gone. It does the same when the hook is already the one it writes. `hook install` tells its own hook by a comment that 0.22.1 and this build both write on the second line of the file. A pre-commit hook without that comment is left as it is: `hook install` prints `A pre-commit hook already exists (not from secretless). Append this line to it:` with the line it would have written, and exits 1.

Run it in the folder that holds the repository's `.git` directory. In a folder with no `.git`, a subfolder of the repository included, `hook install` exits 1, prints `Not a git repository (no .git directory).` and writes nothing.

When the copy that a hook names by path is gone, the hook stops the commit with exit code 1 and one line. In a project whose hook named a copy that was then deleted:

```
secretless-ai: pre-commit scanner not found at /private/tmp/secretless-hook-demo/gone/node_modules/secretless-ai/dist/cli.js. Reinstall: npx secretless-ai hook install
```

`hook status` from the 0.23.1 copy then printed:

```
  Pre-commit hook: installed, target missing: /private/tmp/secretless-hook-demo/gone/node_modules/secretless-ai/dist/cli.js
  Verify: ls -l /private/tmp/secretless-hook-demo/gone/node_modules/secretless-ai/dist/cli.js
  Fix:    npx secretless-ai hook install
```

`hook install` from the 0.23.1 copy printed `Pre-commit hook updated.`, and the next commit passed. In every other case here `hook status` printed `Pre-commit hook: installed`, for all three forms, and it names no version, so read the line.

### Stored secrets and settings outside projects

The npm package has no install script (`package.json` defines none), so `npm install -g` replaces the program and nothing else. Your stored secrets, in the OS keychain, in `~/.secretless-ai/store/` or in the service a backend points at, and `~/.secretless-ai/config.json` are left as they are. What the Homebrew formula does is defined in the tap, which this page did not check.

Running `init` again is not limited to the project. Outside it, `init` can write:

- the copy of a hook script it replaced, in `~/.secretless-ai/replaced/`, as [After upgrading](#after-upgrading) says;
- your shell profile, on every run, not only the first (`fixProfiles` in `src/doctor.ts`, called from `runInit` in `src/commands/core.ts`). When an `export` of a variable name Secretless knows is in a profile that non-interactive shells do not read, such as `~/.zshrc` on zsh, and not in the one they do, `init` copies that line to `~/.zshenv` on zsh or `~/.bashrc` on bash (before its interactive-only guard), creating the file if needed. On Windows it reads such a variable from a PowerShell profile and, when it is not set, sets it with `setx`. It removes nothing from the profile it copied from. With an `export OPENAI_API_KEY=...` line in `~/.zshrc` and no `~/.zshenv`, `init` printed:

  ```
    Shell profile fix: copied 1 export from ~/.zshrc to ~/.zshenv
      + OPENAI_API_KEY
      Created ~/.zshenv
      Restart your terminal for changes to take effect.
  ```

  and appended a `# Added by secretless-ai (moved from wrong shell profile)` line and the export to `~/.zshenv`. A second `init` copied nothing more. [The shell profile hook](use-cases/shell-profile-hook.md) covers a different line, the one `secret set` offers to add to the same files;
- the transcript watcher, when Claude Code's transcript directory exists and the watcher is not running: `init` asks on a terminal whether to install it, and it is installed only if you answer yes or press Enter. `init --no-watch` leaves it as it is.

`init` does not read or write the secret store. While telemetry is on, any command, `init` included, may store an install id in `~/.config/opena2a/telemetry.json`; [Turn telemetry off](use-cases/telemetry-off.md) covers that file.

To undo what `init` wrote, see [Remove Secretless from a project](use-cases/remove-from-project.md); for the files outside projects, see [Remove Secretless from a machine](use-cases/remove-from-machine.md).

### MCP servers protected by `protect-mcp`

If `protect-mcp` protects your MCP servers, run it once after upgrading to 0.24.0 or later:

```bash
npx secretless-ai protect-mcp
```

From 0.24.0 the `secretless-mcp` wrapper starts a server only from a config entry that `protect-mcp` has bound to the server's stored secrets. An entry runs the wrapper build its command names, so this check is made where that build is 0.24.0 or later. `protect-mcp` binds the entries it protected and lists each one it cannot bind, with what to change. In the configs it rewrites, it also moves each entry that runs through an earlier build's wrapper, or one whose version it cannot read, onto its own build's wrapper. Until it runs, the wrapper does not start a server from an unbound entry, and it prints this command. `mcp-status` names each entry that runs through a wrapper that does not check its binding, or one whose version it cannot read.

## After upgrading

Upgrading the package changes nothing in your projects. `init` writes these files into a project, and each stays as the version that ran `init` wrote it:

- `.claude/hooks/secretless-guard.sh`, the guard hook;
- `.claude/hooks/secretless-output-check.cjs`, the output check hook;
- the deny patterns and the hook entries in `.claude/settings.json`;
- the Secretless block in `CLAUDE.md` and in the other tools' instruction files.

Claude Code runs the guard script that is in the project, so a project keeps the guard of the version that wrote it, whatever version is installed. Run `init` again in each project an earlier version set up:

```bash
secretless-ai init
```

`init` leaves the git pre-commit hook as it is. [The pre-commit hook](#the-pre-commit-hook) above gives the command for it. It also leaves the shell profile hook and the MCP configs as they are, and an older block in `CLAUDE.md`: [What else an older version leaves](#what-else-an-older-version-leaves) says for each whether you need to do anything.

**What `init` prints.** In a project standing in for one an earlier version set up, the build of this repository (0.23.1) printed these rows, trimmed from the full output. The project was set up by the same build and then changed by hand: the guard script was replaced by a three-line script, the output check script was deleted, and five deny patterns were taken out of `.claude/settings.json` and `Read(.env*)` and `Grep(*.env*)` put in.

```
  Created:
    + .claude/hooks/secretless-output-check.cjs

  Modified:
    ~ .claude/settings.json (added 5 deny patterns, removed 2 deprecated patterns)
    ~ .claude/hooks/secretless-guard.sh (replaced: it differed from the guard secretless-ai 0.23.1 writes)
      previous copy: ~/.secretless-ai/replaced/20261230T151317Z-secretless-guard.sh (sha256 b508e6879fda)
      if you did not change this file: git log -p -- .claude/hooks/secretless-guard.sh
```

It exited 0, and the guard script was then byte for byte the one `init` writes in a new project.

To confirm that a project has the current hooks, run `status` in it:

```bash
secretless-ai status
```

`status` compares both hook scripts with the text the version you run writes. When they are the same, and `.claude/settings.json` holds the entries that run them, it prints `✓ Claude Code hook installed` and `✓ Output check hook installed (PostToolUse)`. When the guard differs it prints `⚠ Claude Code guard script differs from the one secretless-ai 0.23.1 writes: .claude/hooks/secretless-guard.sh` with `→ secretless-ai init` under it, so the same command also tells you, before you run `init`, that a project is behind. The rows it printed for a project an earlier version set up are further down. A second way to confirm is to run `init` once more: it prints `Already up to date. No files changed.` when it finds nothing to write. `verify` and `doctor` report nothing about the hook scripts, as the end of this section says.

**Each part.** What a second `init` does with each part of such a project, checked by setting up a project with the published 0.22.1 and running `init` from the build of this repository (0.23.1), and against `src/init.ts`:

- **Hook scripts.** `init` compares `.claude/hooks/secretless-guard.sh` and `.claude/hooks/secretless-output-check.cjs` with the text it writes. A missing script is created. One that differs is replaced, and its old bytes are kept in `~/.secretless-ai/replaced/` under a UTC timestamp and the file name. `init` cannot tell an older version's script from one you edited, so it keeps the copy either way and prints the start of its sha256 and the `git log` command that shows your own changes.
- **Deny patterns.** In `.claude/settings.json`, `init` adds each deny pattern of this version that is missing and keeps every rule already there, yours included. The only rules it removes are `Read(.env*)` and `Grep(*.env*)`, broad globs an earlier `init` wrote, after adding the list of env files that replaces them.
- **Hook entries.** It adds each Secretless hook entry that is missing from `.claude/settings.json`, and rewrites the Stop hook and prompt check commands an earlier `init` wrote so that they run the copy of Secretless now running `init`.
- **`CLAUDE.md` and the other tools' instruction files.** A file that already holds the Secretless block is left as it is: the block is not refreshed. In the 0.22.1 project, `CLAUDE.md` was byte for byte the same after the second `init`.

The run on the 0.22.1 project (the earlier version had written the guard script, `CLAUDE.md` and 96 deny patterns, and no output check):

```
  Secretless v0.23.1
  Keeping secrets out of AI

  Configured: Claude Code (1 of 1 detected)
    Enforced: Claude Code (guard hook and deny patterns)

  Created:
    + .claude/hooks/secretless-output-check.cjs

  Modified:
    ~ .claude/settings.json (added 52 deny patterns)
    ~ .claude/hooks/secretless-guard.sh (replaced: it differed from the guard secretless-ai 0.23.1 writes)
      previous copy: ~/.secretless-ai/replaced/20261214T024904Z-secretless-guard.sh (sha256 95e02593fd56)
      if you did not change this file: git log -p -- .claude/hooks/secretless-guard.sh

  Next steps:
    Verify: secretless-ai verify
    Scan:   secretless-ai scan
    Status: secretless-ai status

  Transcript watcher not installed: no transcript directory yet. Claude Code creates ~/.claude/projects at its first session.
    Install it then: secretless-ai watch install

  Next: npx secretless-ai status
```

The same run also added the prompt check hook entry and rewrote the Stop hook command; the `settings.json` row names the deny patterns only. Running `init` once more in the same project, now up to date, changed no file and exited 0:

```
  Secretless v0.23.1
  Keeping secrets out of AI

  Configured: Claude Code (1 of 1 detected)
    Enforced: Claude Code (guard hook and deny patterns)

  Already up to date. No files changed.

  Next steps:
    Verify: secretless-ai verify
    Scan:   secretless-ai scan
    Status: secretless-ai status

  Transcript watcher not installed: no transcript directory yet. Claude Code creates ~/.claude/projects at its first session.
    Install it then: secretless-ai watch install

  Next: npx secretless-ai status
```

**What `status` reports before you run `init` again.** In the 0.22.1 project, `status` from the newer build named each part that differed, each ending in `→ secretless-ai init` (trimmed to those rows):

```
  ⚠ Claude Code guard script differs from the one secretless-ai 0.23.1 writes: .claude/hooks/secretless-guard.sh
    → secretless-ai init
  ⚠ Output check hook not installed                                               → secretless-ai init
  ⚠ Prompt check not installed (a credential in a prompt is sent, then redacted)  → secretless-ai init
```

After the second `init`, those rows read `✓ Claude Code hook installed`, `✓ Output check hook installed (PostToolUse)` and `✓ Prompt check installed`.

The Stop hook and prompt check commands name the copy of Secretless that wrote them. When `init` runs from a path, they name that node binary and `cli.js`. If an upgrade moves or removes that file, `status` says so and names the path. In a project set up from a copy that was then deleted:

```
  ⚠ Stop hook installed, target missing (transcripts unredacted)                                   → npx secretless-ai init
    /private/tmp/secretless-upgrade-demo/old/dist/cli.js
  ⚠ Prompt check installed, target missing (a credential in a prompt is sent and is not redacted)  → npx secretless-ai init
    /private/tmp/secretless-upgrade-demo/old/dist/cli.js
```

`init` from the current copy rewrote both commands, and `status` then showed both as installed. When `init` runs from the npx cache, the commands name `npx --yes secretless-ai@` and the exact version that ran it (`src/hook-prefix.ts`), so they run that version until `init` is run again with the newer one.

`verify` does not compare the hook scripts or the deny patterns with the version you run (`src/verify.ts` makes no such comparison): it checks that keys are usable but hidden from the AI. In the 0.22.1 project its output had no line about the hooks. `doctor` does not read the hook scripts either (`src/doctor.ts` reads shell profiles, the environment and git's credential settings): in the stand-in project above, with the three-line guard in place, neither command printed a line about it. Use `status` for a project after an upgrade.

### What else an older version leaves

Do you need to do anything about it after upgrading, and what? Checked against the source and by running the build of this repository (0.23.1) on each case. What an older version wrote was read from the source of 0.22.1 and of 0.23.0, which write the same in each of these four places.

- **Deny patterns in `.claude/settings.json`: yes, run `secretless-ai init` in each project.** A newer version can write more patterns, and until `init` runs again the project keeps the shorter list, which is weaker than a fresh setup. `init` puts back each pattern that is missing, one you took out yourself included, and prints how many it added. `status` prints how many patterns the file holds and does not say that any is missing, and `verify` and `doctor` say nothing about them. `init` also keeps `Grep(credentials*)`, a rule 0.23.0 and earlier versions wrote and this version does not: it covers every file whose name starts with `credentials`, a guide included. This version writes `Grep(credentials/*)` in its place. To search such a file, delete the older rule by hand.
- **The block in `CLAUDE.md` and the other tools' instruction files: nothing stops working, but replace a block from 0.23.0 or earlier.** The block is advice to the AI tool. The guard hook and the deny patterns do not depend on it. The text does change between versions: the block of 0.22.1 and of 0.23.0 says credentials in the conversation are automatically redacted, and the current one says such a value has already reached the model and must be rotated. That older block also lists the known API key variables that were set where `init` ran. No command refreshes an older block or reports it: `status` lists the tool under `Tool instructions` whichever version wrote the block. A current block has a `Written by secretless-ai` line with the version, and a block from 0.23.0 or earlier has none, so a block without that line is one to replace. To replace a block, delete it by hand, from the `<!-- secretless:managed -->` line to the last line of the block, and run `secretless-ai init`, which writes the current one at the end of the file.
- **The shell profile hook in `~/.zshenv` or `~/.bashrc`: only if new terminals no longer receive your secrets.** The hook line names a copy of Secretless by its path, or in an older form, `eval "$(secretless-ai env 2>/dev/null)"`, finds it on `PATH`. While that copy is there the hook works and nothing needs redoing. If the upgrade moved or removed it, new terminals receive no secrets and show no error. `init`, `status`, `verify` and `doctor` do not report that. `secret set` does: run `secretless-ai secret set NAME` in a terminal, with a new secret or an existing one and its current value, and answer `y` to `Point the hook in ~/.zshenv at this copy of secretless-ai? [y/N]`. With the value piped in, it says the hook's command was not found and changes nothing.

  `secret set` misses one case. It looks for the older form's `secretless-ai` on the `PATH` of the terminal you run it in, and a new terminal can read `~/.zshenv` before Homebrew or nvm add their folders to `PATH`. The hook then exports nothing, and `secret set` does not ask. Delete the `# secretless-ai: auto-load secrets from vault` line and the `eval` line under it, run `secretless-ai secret set NAME` in a terminal and answer `y` to `Add a hook to ~/.zshenv`. [The shell profile hook](use-cases/shell-profile-hook.md) shows both lines.
- **MCP config entries `protect-mcp` rewrote: yes, run `secretless-ai protect-mcp` once after an upgrade.** For a project's `.mcp.json`, run it in that project. Each entry names the wrapper of the copy that wrote it by its path. If the upgrade removed that copy, the AI tool cannot start the server. If the copy is still there, the entry keeps running the older wrapper. If the newer version is at the same path and the entry has no binding, the wrapper refuses to start the server, as [MCP servers protected by `protect-mcp`](#mcp-servers-protected-by-protect-mcp) says. `protect-mcp` puts all three right: it prints `now runs through this version's wrapper` for each entry it moved, and it changes no config when nothing needs changing. An entry it cannot bind does not start: it names each one and says what to change. To look first, run `secretless-ai mcp-status`, which marks such an entry with `?`. `init`, `status`, `verify` and `doctor` do not report it.

## Uninstall

Remove the package with the command for the route you installed by:

```bash
npm uninstall -g secretless-ai                 # installed from npm
brew uninstall secretless-ai                   # installed from the Homebrew tap
```

This removes only the program. Nothing else is touched, and the package has no uninstall step of its own that cleans up. These stay until you remove them by hand:

- what `init` wrote into your projects: the hook scripts in `.claude/hooks/`, the deny rules and hook entries in `.claude/settings.json`, and the Secretless block in `CLAUDE.md`;
- the stored secrets, in your OS keychain, in `~/.secretless-ai/store/`, or in the service a backend points at;
- the shell profile hook, if you accepted it when `secret set` asked, in `~/.zshenv` or `~/.bashrc`;
- the telemetry setting file, `~/.config/opena2a/telemetry.json`.

The same goes for the rest of `~/.secretless-ai/`, the login items, and any git credential helpers. Several removal steps run `secretless-ai` itself, so do them before you remove the package, in this order:

1. [Remove Secretless from a project](use-cases/remove-from-project.md): what `init` wrote in a project and how to take each part out. No command undoes `init`, so this is done by hand, and you repeat it in each project.
2. [Remove Secretless from a machine](use-cases/remove-from-machine.md): the stored secrets, the shell profile hook, the telemetry setting file and the other files outside projects. It ends with the package removal above.

## Verifying what was installed

Every release publishes via npm Trusted Publishing with SLSA v1 provenance. No long-lived `NPM_TOKEN`. GitHub Actions exchanges its OIDC token with npm at publish time.

```bash
npm view secretless-ai dist.attestations --json
# Expects non-empty result with predicateType "https://slsa.dev/provenance/v1"
```

Releases after 0.23.0 also ship `dist/sbom.cdx.json`, a CycloneDX list of the npm packages Secretless depends on, with the version and SHA-512 hash of each, for you or a scanner to check. After an npm install it sits at that path inside `node_modules/secretless-ai/`. To read it after a global npm install, run `tail -n +1 "$(npm root -g)/secretless-ai/dist/sbom.cdx.json"`.

Secretless sends no credential value to OpenA2A: [telemetry](../README.md#telemetry) carries no values. It reads a value it manages when a command you run needs it: to give it to a process (`run`, the `env` shell hook, an MCP server set up by `protect-mcp`, git through `git-credential`, a process that asks the `broker`), to compare it with one you are storing (`secret set`), to find and redact it in transcripts (`clean`, `watch`), to print it in an interactive terminal (`secret get`), to ask the service it belongs to what it can reach (`scope discover`, `scope check`, and the `broker` for a rule with `scopeCheck`), or to write it to a store or file you name (`migrate`, `secret sync`, `export`, and `secret push`, which sends it in an HTTPS request body to Azure Key Vault, HashiCorp Vault or GCP Secret Manager). Backends (OS keychain, 1Password, HashiCorp Vault, GCP Secret Manager, AES-256-GCM encrypted file) decrypt a value when one of these commands asks for it. `secretless-ai verify` runs an integrity check of your local install.
