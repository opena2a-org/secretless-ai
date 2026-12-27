# Remove Secretless from a project: what init wrote, how to take it out, and what status says after

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, `secretless-ai`, a project where `secretless-ai init` ran

Trying Secretless in a project should not commit you to it. This page shows what `secretless-ai init` writes, how to take each of those things out again, and how `secretless-ai status` confirms they are gone. A closing section lists what Secretless can leave on the machine outside the project, and the command or file to check for each.

No command undoes `init`. `clean` redacts session transcripts, `hook uninstall` removes the git pre-commit hook that `hook install` adds, and `mcp-unprotect` restores MCP configs. None of them touches what `init` writes, so the steps below are done by hand.

Every output block below is the real output of the source build at version 0.23.1, run as `secretless-ai`, the name the package's `bin` entry gives it, and every file shown is the real file afterwards. Each run used a new temporary project and a new temporary home directory, with `SECRETLESS_OS_KEYCHAIN=off` and `OPENA2A_TELEMETRY=off`, so no real profile, keychain entry or setting was read or changed. The runs were on macOS: the `Backend` line of `status` differs on other systems. No secret was stored for this page.

## 1. What init wrote

The project held only an empty `.claude/` directory. From the project, run:

```bash
secretless-ai init
```

It printed this and exited 0:

```
  Secretless v0.23.1
  Keeping secrets out of AI

  Configured: Claude Code (1 of 1 detected)
    Enforced: Claude Code (guard hook and deny patterns)

  Created:
    + .claude/hooks/secretless-guard.sh
    + .claude/hooks/secretless-output-check.cjs
    + .claude/settings.json (147 deny patterns)
    + CLAUDE.md

  Next steps:
    Verify: secretless-ai verify
    Scan:   secretless-ai scan
    Status: secretless-ai status

  Transcript watcher not installed: no transcript directory yet. Claude Code creates ~/.claude/projects at its first session.
    Install it then: secretless-ai watch install

  Next: npx secretless-ai status
```

The `Created:` list is everything `init` wrote in the project. A file `init` found already there and added to is listed under `Modified:` instead, marked `~`. In a second project whose `.claude/settings.json` and `CLAUDE.md` already held the user's own content, the same command exited 0 and printed these lists, the rest of its output as above:

```
  Created:
    + .claude/hooks/secretless-guard.sh
    + .claude/hooks/secretless-output-check.cjs

  Modified:
    ~ .claude/settings.json (added 147 deny patterns)
    ~ CLAUDE.md
```

Other AI tools get their own instruction files, also named in these lists (for Cursor, `.cursor/rules/secretless.mdc`). This page covers the Claude Code files.

## 2. Take each one out

### The two hook scripts

`.claude/hooks/secretless-guard.sh` and `.claude/hooks/secretless-output-check.cjs` are files Secretless owns and regenerates on each `init`. Nothing of yours is in them. Remove both, and the `hooks` directory if `init` created it and nothing else is in it:

```bash
rm .claude/hooks/secretless-guard.sh .claude/hooks/secretless-output-check.cjs
rmdir .claude/hooks
```

`rmdir` refuses a directory that still holds a file, so a hook of your own there is kept.

### .claude/settings.json and CLAUDE.md, when they were under Created

When `init` listed them under `Created:` and you have not edited them since, they hold only what `init` wrote. Remove them:

```bash
rm .claude/settings.json CLAUDE.md
```

If you added your own settings or instructions to either file after `init`, treat it as the `Modified:` case below.

### .claude/settings.json, when it holds your own settings

`init` adds to the file and keeps every key that was there. What it adds, as `configureClaudeCode` in [src/init.ts](../../src/init.ts) writes it:

| Where in the file | What `init` added | How to tell it is the one `init` wrote |
| --- | --- | --- |
| `hooks.PreToolUse` | an entry with matcher `Read\|Grep\|Glob\|Bash\|Write\|Edit` | its `command` contains `secretless-guard` |
| `hooks.PostToolUse` | an entry with matcher `Bash` | its `command` contains `secretless-output-check` |
| `hooks.Stop` | an entry with matcher `""` | its `command` ends with `clean --last \|\| echo "secretless-ai clean --last failed (exit $?)" >&2 \|\| true` (an older `init` wrote `npx secretless-ai clean --last 2>/dev/null \|\| true`) |
| `hooks.UserPromptSubmit` | an entry with matcher `""` | its `command` ends with `hook --check-prompt` |
| `permissions.deny` | one rule for each pattern in the list `denyRules` in src/init.ts, plus one for each pattern in the project's `.secretless-rules.yaml` | the rule is in that list |

`init` adds no other key. When the file had no `hooks` or `permissions`, `init` created them to hold the entries above.

The deny rules are the part that is hard to pick out by eye: there are 147. The way to get the exact list your version adds is to run the same `init` in an empty directory and read the rules it writes there. The command below does that, then removes from your `.claude/settings.json` every rule in that list and every hook entry the table names, and drops a hook list, `hooks`, `deny` or `permissions` it leaves empty. Run it from the project, with the same `secretless-ai` that ran `init` there:

```bash
ref=$(mktemp -d)
(cd "$ref" && secretless-ai init > /dev/null)
node -e '
const fs = require("fs");
const file = ".claude/settings.json";
const s = JSON.parse(fs.readFileSync(file, "utf8"));
const added = new Set(JSON.parse(fs.readFileSync(process.argv[1], "utf8")).permissions.deny);
const own = c => typeof c === "string" && (
  c.includes("secretless-guard") ||
  c.includes("secretless-output-check") ||
  c.endsWith(` clean --last || echo "secretless-ai clean --last failed (exit $?)" >&2 || true`) ||
  c === "npx secretless-ai clean --last 2>/dev/null || true" ||
  c.endsWith(" hook --check-prompt"));
for (const [event, entries] of Object.entries(s.hooks || {})) {
  if (!Array.isArray(entries)) continue;
  for (const e of entries) if (Array.isArray(e?.hooks)) e.hooks = e.hooks.filter(h => !own(h?.command));
  s.hooks[event] = entries.filter(e => !Array.isArray(e?.hooks) || e.hooks.length > 0);
  if (s.hooks[event].length === 0) delete s.hooks[event];
}
if (s.hooks && Object.keys(s.hooks).length === 0) delete s.hooks;
if (Array.isArray(s.permissions?.deny)) {
  s.permissions.deny = s.permissions.deny.filter(r => !added.has(r));
  if (s.permissions.deny.length === 0) delete s.permissions.deny;
  if (Object.keys(s.permissions).length === 0) delete s.permissions;
}
fs.writeFileSync(file, JSON.stringify(s, null, 2) + "\n");
' "$ref/.claude/settings.json"
rm -rf "$ref"
```

In the second project the file held an `allow` rule, a `deny` rule and a `PostToolUse` hook of the user's before `init`. After the command it held exactly those again, and nothing else:

```
{
  "permissions": {
    "allow": [
      "Bash(npm test)"
    ],
    "deny": [
      "Read(./private/**)"
    ]
  },
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit",
        "hooks": [
          {
            "type": "command",
            "command": "npx prettier --write ."
          }
        ]
      }
    ]
  }
}
```

Three limits, each from how `init` works:

- The empty directory has no `.secretless-rules.yaml`, so deny rules `init` made from your project's file stay. Remove those by hand: each one names a pattern from that file.
- A deny rule of your own that is word for word one of the rules `init` adds cannot be told apart from it, and is removed with them.
- The file is written back with two spaces per level, as `init` writes it. `init` had already rewritten it that way, so only the content changes.

### CLAUDE.md, when it holds your own instructions

`init` appends one block to the end of the file and leaves the text above it as it was. The block starts with an empty line and then this line:

```
<!-- secretless:managed -->
```

and ends with the section `## Credentials in the conversation`. Everything from that empty line to the end of what `init` appended is the tool's; everything before it is yours. If you wrote nothing after the block, this cuts the file back to what it was before `init`:

```bash
node -e '
const fs = require("fs");
const text = fs.readFileSync("CLAUDE.md", "utf8");
const at = text.indexOf("\n<!-- secretless:managed -->");
if (at === -1) { console.log("no Secretless block in CLAUDE.md"); process.exit(1); }
fs.writeFileSync("CLAUDE.md", text.slice(0, at));
'
```

In the second project the file afterwards was byte for byte the file before `init`. If you added text after the block, delete the block by hand in an editor instead: from the `<!-- secretless:managed -->` line down to the last line of `## Credentials in the conversation`.

## 3. What status prints after

From the project, run:

```bash
secretless-ai status
```

After the removal it printed this, in both projects, and exited 0:

```
  Secretless Status

  ── Resolved ────────────────────────────────────────────────
  Profile   none (default)
  Backend   keychain-macos (default: local, upgraded to the OS keychain while no backend is set)
  Project   none, local has no project (default)
  Identity  this OS user (default)

  ── Observations ────────────────────────────────────────────
  ⚠ Claude Code hook not installed                                                     → secretless-ai init
  ⚠ Output check hook not installed                                                    → secretless-ai init
  ⚠ Stop hook not installed (transcripts unredacted)                                   → secretless-ai init
  ⚠ Prompt check not installed (a credential in a prompt is sent and is not redacted)  → secretless-ai init
  ✓ No credentials detected in scanned files
  ⚠ Biometric session not initialized                                                  → secretless-ai warm
  ⚠ Transcript watcher not running                                                     → secretless-ai watch install
  ⚠ Broker daemon not installed                                                        → secretless-ai install

  ── Verdict ─────────────────────────────────────────────────
  Not protected. Run `secretless-ai init` to install hooks.
```

The four `not installed` lines and the verdict are the sign the removal is complete. Before it, the same command printed these lines instead:

```
  ✓ Claude Code hook installed (.claude/settings.json — 147 deny patterns)
  ✓ Output check hook installed (PostToolUse)
  ✓ Stop hook installed (transcript redaction)
  ✓ Prompt check installed (a credential in a prompt is refused before it is sent)
  ✓ Tool instructions: Claude Code (advisory, not enforced)
```

and the verdict `Protected (3 observations need attention)`. The `Tool instructions` line is gone once the `CLAUDE.md` block is. `status` exits 0 either way, so read the verdict, not the exit code. The `warm`, `watch install` and `install` lines were there before and after: they name things this walk never set up.

## 4. What stays on the machine outside the project

Removing the project files leaves these alone, because none of them is in the project.

**The `~/.secretless-ai` directory.** `status` and `secret list` write there even with nothing stored: in the empty home of this walk, `status` created `~/.secretless-ai/store` and `secret list` created `~/.secretless-ai/cache`. When `init` replaces a hook script that was changed by hand, it keeps the old copy under `~/.secretless-ai/replaced/`.

**Stored secrets.** A secret stored with `secret set` or `import` is kept per user, not per project. List them with:

```bash
secretless-ai secret list
```

In this walk it printed:

```

  No secrets stored.
  Scope: global (keychain-macos backend) — shared across all projects on this machine
  Store one:    npx secretless-ai secret set MY_KEY   (prompts, input hidden)
  Import .env:  npx secretless-ai import .env
```

`secretless-ai secret rm <NAME>` is the subcommand for removing one. Other projects on the machine share the same store, so remove only names you know no other project uses.

**The shell profile hook line.** On a terminal, `secret set` asks before it adds a hook to `~/.zshenv` (macOS or zsh) or `~/.bashrc`; with `--no-shell-hook`, or without a terminal, it leaves the profile alone. If you accepted, check for it with:

```bash
grep -n -s -A1 'secretless-ai: auto-load secrets from vault' ~/.zshenv ~/.bashrc
```

No secret was stored for this page, so `secret set` did not run. Instead the functions it writes the profile with (`planShellHook` and `writeShellHook` in [src/env.ts](../../src/env.ts)) were run against a throwaway home whose `~/.zshenv` held one line of its own. The command above then printed this (paths shortened):

```
/tmp/.../home/.zshenv:3:# secretless-ai: auto-load secrets from vault
/tmp/.../home/.zshenv-4-eval "$('/opt/homebrew/bin/node' '/.../secretless-ai/dist/cli.js' env 2>/dev/null)"
```

Delete those two lines, the marker line and the `eval` line under it. The hook also put an empty line before the marker line (line 2 here), which you can delete too. With no hook in either file, `grep` prints nothing.

**The telemetry setting file.** `~/.config/opena2a/telemetry.json`, or `$XDG_CONFIG_HOME/opena2a/telemetry.json` when that variable is set, holds the on or off setting and, while telemetry is on, an install id. Check it with:

```bash
secretless-ai telemetry status
```

The `config:` line names the file. In this walk, with `OPENA2A_TELEMETRY=off` set for every run, the file was never written. [Run with telemetry off](telemetry-off.md) covers what the file holds.
