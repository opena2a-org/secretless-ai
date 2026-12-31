# A credential reached a Claude Code transcript: check, redact, and turn the watcher on

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source)), Claude Code

Claude Code saves each session as a transcript, a `.jsonl` file under `~/.claude/projects`. A key you pasted into a prompt, or one a command printed, is saved there in plain text. This page shows how to find it, how to redact it, and how to have later ones redacted for you.

**Replace the key at its provider first.** Redacting the file does not revoke the key: it was already sent to the model with the conversation, and it works until the provider replaces it. [Step 3](#3-rotate-the-key) shows how to keep track of that.

Every output block below is the real output of the source build at version 0.23.1, on macOS, trimmed where long. The runs used new temporary home directories, each with the `local` backend and a project where `init` had run, with `OPENA2A_TELEMETRY=off`. The transcripts were made for the walk. The test value was made at run time, shaped like a GitHub token; where it would appear, this page shows `<your-key>`.

## 1. Find out whether a transcript holds a credential

From the project, run:

```bash
secretless-ai verify
```

With the value on line 3 of a recent transcript, it printed this among its lines and exited 1:

```
         files read: CLAUDE.md, .claude/settings.json, 2 recent transcripts
...
  ── Exposed in Transcripts ──────────────────────────────────
  │ ! GitHub Token ~/.claude/projects/-home-work-my-app/session-2.jsonl:3

  FAIL Credentials found in AI context or transcripts.

  ── Next Steps ──────────────────────────────────────────────
  Redact transcripts: npx secretless-ai clean
```

It names the kind of credential, the file and the line, never the value.

`status` reports it as one of its observations:

```bash
secretless-ai status
```

```
  ⚠ 1 credential in the 2 most recent transcripts                                   → secretless-ai clean
...
  Protected (3 observations need attention)
```

It exited 0, and the verdict still read `Protected`: the verdict is about the guard hook, so read the observation, not the verdict or the exit code.

### When no transcript holds one

`verify` prints no `Exposed in Transcripts` section. Its last line then depends on your shell. With a key variable it knows set, here `OPENAI_API_KEY`, it exited 0:

```
  PASS Secrets accessible via env vars, hidden from AI context (source files: run secretless-ai scan).
```

With none set it still exits 1, for that reason and not because of a transcript:

```
  WARN No API keys found in env vars.
```

`status` printed:

```
  ✓ Transcripts clean (2 files scanned)
```

### Both read only the newest transcripts

`verify` reads the five most recent transcripts and `status` the three most recent. With the value in the oldest of four, `status` did not see it, and says what it left out:

```
  ✓ No credentials in the 3 most recent transcripts (4 found; the rest were not read)  → secretless-ai clean --dry-run
```

With the value in the oldest of six, `verify` did not see it either. To read every transcript of every project and change nothing, use the dry run:

```bash
secretless-ai clean --dry-run
```

```
  Scanning Claude Code transcripts...

  ~/.claude/projects/-home-work-my-app/session-2.jsonl
    Line 3:  .message.content → [REDACTED:github-pat]

  Scanned:  2 files in 0.0s
  Found:    1 credential(s) in 1 file(s)
  Mode:     dry-run (no changes made)
  Run without --dry-run to redact.
```

It exits 0 whether or not it finds one, so read the `Found:` line.

## 2. Redact it

End the Claude Code session that holds the key, so nothing writes to the file, then run:

```bash
secretless-ai clean
```

```
  Scanning Claude Code transcripts...

  ~/.claude/projects/-home-work-my-app/session-2.jsonl
    Line 3:  .message.content → [REDACTED:github-pat]

  Scanned:  2 files in 0.0s
  Found:    1 credential(s) in 1 file(s)
  Redacted: 1
```

`Redacted:` equal to `Found:` means each one was replaced. Run the same command again to confirm:

```
  Scanned: 2 files in 0.0s
  No credentials found. Transcripts are clean.
```

**What it changes.** Only the matched text, which becomes a marker naming the pattern. The message on line 3 went from the first line below to the second:

```
Deploy with token <your-key> please
Deploy with token [REDACTED:github-pat] please
```

**What it leaves alone.** The rest of that message, the other lines and the files with no finding were as before. The rewritten file is readable by you only (mode `600`). No backup is kept, so the redaction cannot be undone.

If a file changes while `clean` reads it, `clean` leaves that file as it is, prints an `Aborted:` line that names it and exits 1; run it again once the session has ended. That case is from the source and was not run here.

## 3. Rotate the key

Create a new key at the provider and revoke the old one. If the value is one you had stored with Secretless, `clean` recognises it and adds:

```
  Stored secrets among the redacted values: 1
    GITHUB_TOKEN  marked exposed (transcript ~/.claude/projects/-home-work-my-app/s.jsonl line 3 (found by clean))
  A redacted value still works until it is replaced at its provider.
  Next:     rotate each one at its provider, then  secretless-ai secret set NAME
  Open:     secretless-ai secret list --needs-rotation
```

Store the new value under the same name, typed at the hidden prompt:

```bash
secretless-ai secret set GITHUB_TOKEN
```

```
  Rotated: the exposure recorded 2026-12-31T07:32:20.096Z is closed (rotatedAt 2026-12-31T07:32:21.151Z).
```

To see what is still waiting:

```bash
secretless-ai secret list --needs-rotation
```

It exits 1 while a stored secret is waiting. After the new value was stored it exited 0 and printed:

```
  No exposed secret is waiting for rotation.
```

A key you never stored is not tracked here, so nothing will remind you to rotate it.

## 4. Turn the watcher on

`init` offers the watcher when it runs on a terminal and `~/.claude/projects` exists. Answer `y` or press Enter:

```
  Install the transcript watcher? It redacts a credential that reaches a saved transcript under ~/.claude/projects and shows a desktop notification, now and at each login. [Y/n] y
  Transcript watcher running (watching ~/.claude/projects): a credential that reaches a saved transcript is redacted, logged to ~/.secretless-ai/watch.log and shown as a desktop notification.
  It also starts at each login: ~/Library/LaunchAgents/ai.secretless.watch.plist.
```

With no terminal, `init` does not ask and installs nothing:

```
  Transcript watcher not installed: no terminal to ask on. Install: secretless-ai watch install
```

To turn it on without `init`:

```bash
secretless-ai watch install
```

It prints the same two `Transcript watcher running` and `It also starts at each login` lines. Before Claude Code's first session there is no folder to watch, so it starts nothing and exits 1:

```
  Transcript watcher not installed: no transcript directory to watch (<home>/.claude/projects not found).
  Verify: secretless-ai watch status
```

The login item is for macOS only. On other systems, run `watch install` again after you log in.

Confirm that it runs:

```bash
secretless-ai watch status
```

```
  Watcher: running (watching ~/.claude/projects)
```

`status` then shows `✓ Transcript watcher running (watching ~/.claude/projects)` in place of `⚠ Transcript watcher not running`.

### What it does when a credential arrives

About three seconds after the last write to a transcript, the watcher reads that file and redacts it as `clean` does. With the value added to a transcript while it ran, `~/.secretless-ai/watch.log` held:

```
[2026-12-31T07:32:22.107Z] Redacted 1 credential(s) in ~/.claude/projects/-home-work-my-app/session-1.jsonl
[2026-12-31T07:32:22.107Z]   .message.content → [REDACTED:github-pat]
[2026-12-31T07:32:22.137Z] Stored secret GITHUB_TOKEN marked exposed. Rotate it at its provider, then: secretless-ai secret set GITHUB_TOKEN
```

The last line is there because the value was a stored secret. The text it gave the desktop notification was:

```
Redacted 1 credential (GitHub Token) in ~/.claude/projects/-home-work-my-app/session-1.jsonl. Stored secret GITHUB_TOKEN exposed: rotate at the provider, then secret set.
```

**How this step was run.** The environment used for this page delivered no file-change events, to the tool or to a plain Node.js program, so a small helper polled the folder and passed each change to the built watcher. The redaction, the log and the notification text are the tool's own. The system's own events, and the notification on a screen, were not seen here.

**It does not go back over old files.** A credential already in a transcript when the watcher started was still there afterwards, because that file did not change. Run `secretless-ai clean` once for those.

To stop the watcher and remove the login item:

```bash
secretless-ai watch uninstall
```

```
  LaunchAgent removed. Watcher stopped.
```

### The Stop hook runs without the watcher

`init` also adds a Stop hook to the project's `.claude/settings.json`, without asking. When Claude Code finishes a response it runs `clean --last`, which reads only the newest transcript of each project. Run by hand with two transcripts that each held a value, it redacted the newest and left the older one.

## What none of this covers

- **The key itself.** Every step here edits a file on your machine. What was sent to the model, printed to a terminal or copied elsewhere is not taken back, so rotate the key.
- **A chat in a browser.** The hooks and the watcher are local and act on what Claude Code saves on this machine. A value pasted into a browser chat is outside their reach.
- **Other files Claude Code keeps.** By default only `~/.claude/projects` is read, and `tool-results` folders inside it are skipped. A value in each of these was left in place: a file under `tool-results`, and `~/.claude/history.jsonl`. `secretless-ai clean --path ~/.claude/history.jsonl` did redact the second.
- **A very long line.** A line over 51200 characters is skipped whole. `clean` lists it under `Not read:` and still exits 0; `verify` and `status` do not mention it.
- **A value with no known shape.** `clean` and the watcher find credentials by pattern, or by an assignment such as `NAME_TOKEN=` before the value. A password in an ordinary sentence matches neither, even when it is one you stored.
- **Transcripts of other AI tools.** Only Claude Code's folder is read unless you name another, with `clean --path` or `watch install --dir`.

## Next steps

- [My prompt was refused](prompt-refused.md): the hook that stops a credential before the prompt is sent
- [Track an exposed key until it is rotated](../managing-secrets.md#track-an-exposed-key-until-it-is-rotated): recording an exposure by hand
- [Limits](../limits.md): what else Secretless does not protect
