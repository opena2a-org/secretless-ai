# init exited 1: what the refused path line means and what to do next

**Time:** 3 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source)), a project where `secretless-ai init` printed `Not configured:` and exited 1

`secretless-ai init` writes an instruction file for each AI tool it detects in the project. It refuses to write one through a link, or into an entry of the wrong kind. When it refuses, it leaves that tool not configured, still sets up every other tool it found, and exits 1. This page shows what you see, what it means and the steps that clear it.

Every output block below is the real output of the source build at version 0.24.0, run as `secretless-ai`, the name the package's `bin` entry gives it. Blocks marked as trimmed are shortened. Each run used a new temporary home directory and a new temporary project outside the repository, with `OPENA2A_TELEMETRY=off` and `SECRETLESS_OS_KEYCHAIN=off`, so no real configuration or credential was read. No secret was stored for this page.

## 1. What you see

The project here held an empty `.claude/` directory, an empty `.cursor/` directory and a `.windsurfrules` file that was a symbolic link to `../shared/windsurf-rules.md`, a file shared with other projects. From the project, run:

```bash
npx secretless-ai init
```

It printed this and exited 1:

```
  Secretless v0.24.0
  Keeping secrets out of AI

  Configured: Claude Code, Cursor (2 of 3 detected)
    Enforced: Claude Code (guard hook and deny patterns)
    Advisory: Cursor (instruction file, nothing enforces it)

  Created:
    + .claude/hooks/secretless-guard.sh
    + .claude/hooks/secretless-output-check.cjs
    + .claude/settings.json (147 deny patterns)
    + CLAUDE.md
    + .cursor/rules/secretless.mdc

  Not configured: Windsurf
    .windsurfrules is a symbolic link (Windsurf)
    Nothing was written for these tools: init does not write through a
    symbolic or hard link, into an entry of the wrong kind, or outside the
    project.

  Verify: ls -ld -- .windsurfrules
  Fix:    replace the link .windsurfrules with a copy of what it points to, or remove the link, then re-run: npx secretless-ai init .

  Next steps:
    Verify: secretless-ai verify
    Scan:   secretless-ai scan
    Status: secretless-ai status
```

The exit code is the signal: `init` exits 1 when it leaves a tool not configured, and 0 when every detected tool was set up. In a script or a CI step, the run fails at this point.

## 2. What it means

The `Not configured:` line names each tool `init` left alone. The line under it names the path it refused and why, with the tool in brackets. Nothing was written for that tool, and the file at the path was left as it was: here the shared file behind the link still held only its own text.

The other detected tools were still set up. In this run Claude Code got its guard hook and deny patterns, and Cursor got its instruction file, as the `Configured:` and `Created:` lines show. `2 of 3 detected` says one detected tool is missing.

`init` refuses a path for one of these reasons. Each was produced by a run of the built CLI, and each run exited 1:

| What the line says | What was in the project | Why `init` refuses it |
|--------------------|-------------------------|-----------------------|
| `.windsurfrules is a symbolic link (Windsurf)` | `.windsurfrules` was a symbolic link to a file in another folder | Writing through the link would change the file it points to, which may be outside the project or shared with other projects |
| `.clinerules is a symbolic link (Cline)` | `.clinerules` was a symbolic link to a folder outside the project | The same, for a folder on the way to the file `init` writes |
| `.windsurfrules has more than one hard link (Windsurf)` | `.windsurfrules` was a hard link to a file in another folder | A hard link is another name for the same file, and the other name can be anywhere, so appending would change a file you never pointed `init` at |
| `.windsurfrules is not a regular file (Windsurf)` | `.windsurfrules` was a directory | `init` appends its block to a file, and cannot do that to a directory |
| `.cursor/rules is not a directory (Cursor)` | `.cursor/rules` was a file | `init` writes `.cursor/rules/secretless.mdc` inside a directory of that name |

`ls -ld -- <path>`, the `Verify:` command, shows what is at the path. For the symbolic link above it printed (owner and date trimmed):

```
lrwxr-xr-x  ...  .windsurfrules -> ../shared/windsurf-rules.md
```

For the hard link it printed a link count of `2` in the second column, and for the wrong kinds a `d` or a `-` as the first character.

`status` does not show the refusal on its own. In this project, run before the fix, its verdict was `Protected (3 observations need attention)`, because Claude Code was protected. The tool appears only by its absence from this line:

```
  ✓ Tool instructions: Claude Code, Cursor (advisory, not enforced)
```

So read the `Not configured:` lines of `init`, or its exit code, rather than the verdict.

## 3. What to do

Do what the `Fix:` line says for your path, then run `secretless-ai init` again. Each fix below was run, followed by `npx secretless-ai init .`, which then exited 0.

**A symbolic link.** Replace the link with a copy of what it points to, or remove it. Here:

```bash
rm .windsurfrules && cp ../shared/windsurf-rules.md .windsurfrules
npx secretless-ai init .
```

It printed this and exited 0:

```
  Secretless v0.24.0
  Keeping secrets out of AI

  Configured: Claude Code, Cursor, Windsurf (3 of 3 detected)
    Enforced: Claude Code (guard hook and deny patterns)
    Advisory: Cursor, Windsurf (instruction files, nothing enforces them)

  Modified:
    ~ .windsurfrules

  Next steps:
    Verify: secretless-ai verify
    Scan:   secretless-ai scan
    Status: secretless-ai status

  Transcript watcher not installed: no transcript directory yet. Claude Code creates ~/.claude/projects at its first session.
    Install it then: secretless-ai watch install

  Next: npx secretless-ai status
```

Only `.windsurfrules` changed: Claude Code and Cursor were already set up, so the second run left them as they were. The Secretless block was appended below the copied text. The other projects that share the original file did not get it; run `init` in each of them in the same way if they should. The two lines above `Next:` are about the transcript watcher, not the refusal.

**A hard link.** The `Fix:` line gives a command that replaces the file with a copy of itself, so the project holds its own file and the other name keeps the old one:

```
  Fix:    replace .windsurfrules with a copy of itself (t=$(mktemp -- .windsurfrules.XXXXXX) && { cp -p -- .windsurfrules "$t" && mv -- "$t" .windsurfrules || { rm -f -- "$t"; false; }; }), or remove it, then re-run: npx secretless-ai init .
```

After that command, `ls -ld -- .windsurfrules` showed a link count of `1`, and `init` exited 0 with `Configured: Windsurf (1 of 1 detected)` and `~ .windsurfrules` under `Modified:`. The file behind the other name was not changed.

**An entry of the wrong kind.** The `Fix:` line says to move it aside or replace it with the kind `init` needs. For `.cursor/rules` as a file it printed:

```
  Fix:    move .cursor/rules aside, or replace it with a directory, then re-run: npx secretless-ai init .
```

After `mv .cursor/rules .cursor/rules.old`, `init` exited 0 with `Configured: Cursor (1 of 1 detected)` and `+ .cursor/rules/secretless.mdc` under `Created:`. For a `.windsurfrules` directory the line reads `move .windsurfrules aside, or replace it with a regular file`.

## 4. Confirm the project is set up

Two things confirm it. The last `init` exits 0, and its `Configured:` line names every detected tool (`3 of 3 detected` above). Then run:

```bash
npx secretless-ai status
```

In the project from step 1, after the fix, it exited 0 (trimmed to the observations and the verdict):

```
  ── Observations ────────────────────────────────────────────
  ✓ Claude Code hook installed (.claude/settings.json — 147 deny patterns)
  ✓ Output check hook installed (PostToolUse)
  ✓ Stop hook installed (transcript redaction)
  ✓ Prompt check installed (a credential in a prompt is refused before it is sent)
  ✓ Tool instructions: Claude Code, Cursor, Windsurf (advisory, not enforced)
  ✓ No credentials detected in scanned files
  ⚠ Biometric session not initialized                                               → secretless-ai warm
  ⚠ Transcript watcher not running                                                  → secretless-ai watch install
  ⚠ Broker daemon not installed                                                     → secretless-ai install

  ── Verdict ─────────────────────────────────────────────────
  Protected (3 observations need attention)
```

The `Tool instructions:` line now names Windsurf. The three `⚠` lines are optional extras, the same before and after the fix. In a project with no Claude Code, the verdict reads `Advisory only` instead, as [Cursor, Copilot, Windsurf, Cline and Aider](other-ai-tools.md) shows.

## Next steps

- [Cursor, Copilot, Windsurf, Cline and Aider](other-ai-tools.md): what `init` writes for each tool, and what "Advisory only" means
- [Troubleshooting](../troubleshooting.md): other messages met on a first run, including the `.claude/settings.json` that is not strict JSON, which also makes `init` exit 1
- [Protect My Credentials](protect-my-credentials.md): what `init` does for Claude Code
