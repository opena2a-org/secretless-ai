# Track an exposed key until it is rotated

**Time:** 5 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source)), and the exposed key stored in Secretless under a name

A key that was pasted into a chat, shown on a screen or committed works for anyone who saw it until its provider replaces it. Deleting the message does not change that. This page records the exposure, shows what is still waiting for rotation, and closes the record with the new value.

Every output block below is the real output of the source build at version 0.23.1, trimmed only where marked. The commands were run on macOS as `node dist/cli.js`, the file `package.json` names as the `secretless-ai` bin, in a temporary home directory and a temporary project folder, with `SECRETLESS_OS_KEYCHAIN=off` and `OPENA2A_TELEMETRY=off`. The stored values were plain placeholders put together at run time. No command on this page printed a value, so no line had to be replaced.

## When to use this

- A stored key was pasted into a chat or a ticket, shown in a screen share, printed in a log or committed.
- You cannot rotate it this minute, or several keys leaked at once, and you want a list that stays open until each one is done.
- You want a script or a CI job on this machine to fail while any key is still waiting.

If you can rotate the key now, do that first: replace it at its provider, then go to [step 4](#4-rotate-the-key-and-store-the-new-value). The record is a reminder. It does not contact the provider and does not disable the key.

## 1. Check that the key is stored

An exposure is recorded against a stored name, so start with the names. The run first selected the encrypted file store, to stay away from the OS keychain, and stored a placeholder to stand for the key that leaks later. Skip these two commands if your key is already stored:

```
$ npx secretless-ai backend set local

  Backend set to: local
  (two lines on `protect-mcp` and `migrate` follow)
```

```
$ printf '%s' "$OLD_VALUE" | npx secretless-ai secret set OPENAI_API_KEY --no-shell-hook
  Stored: OPENAI_API_KEY (13 chars, printable ASCII)
  Shell profile not changed (--no-shell-hook).
  To give one command this secret:  secretless-ai run --only OPENAI_API_KEY -- <command>
```

`secret list` prints names, never values:

```
$ npx secretless-ai secret list

  1 secret(s):

    OPENAI_API_KEY
  (a line on the scope follows)
```

## 2. Record the exposure

Name the key, and say in a few words where it was exposed. The note is stored in plain text, so never put the value in it:

```
$ npx secretless-ai secret exposed OPENAI_API_KEY --where "pasted into a chat"
  Recorded: OPENAI_API_KEY exposed 2026-12-31T07:31:28.768Z (pasted into a chat)
  The value stays valid until it is replaced at its provider.
  Next:     rotate it at the provider, then  secretless-ai secret set OPENAI_API_KEY
  Open:     secretless-ai secret list --needs-rotation
```

`Recorded:` confirms it, and the command exited 0. The time is now unless you give another. For a key that leaked earlier, add `--at` with a date or an ISO 8601 time:

```
$ npx secretless-ai secret exposed OPENAI_API_KEY --where "pasted into a chat" --at 2026-10-07
  Recorded: OPENAI_API_KEY exposed 2026-10-07T00:00:00.000Z (pasted into a chat)
  Replaces: the open exposure recorded 2026-12-31T07:31:28.768Z (pasted into a chat)
  (the same three lines follow)
```

`Replaces:` appears because each name has one open record. Recording it again overwrites the earlier time and note, so if a key leaked in two places, name both in one note.

Two forms are refused, and record nothing. Each exited 2:

| What was wrong | `secret exposed` printed |
|---|---|
| No `--where` | `--where is required: a short note saying where the value was exposed (for example "pasted into a chat").` |
| `--at 2027-10-07`, a date in the future when this was run | `--at 2027-10-07 is in the future; give the time the value was exposed.` |

`clean` and `watch` also record an exposure, when they redact a stored value from a transcript. That was not run for this page, because it needs a file that holds a credential-shaped value. [Store and use secrets](../managing-secrets.md#track-an-exposed-key-until-it-is-rotated) describes it.

## 3. See what is still waiting

```
$ npx secretless-ai secret list --needs-rotation

  1 exposed secret(s) need rotation:

    OPENAI_API_KEY
      exposed 2026-10-07T00:00:00.000Z  pasted into a chat

  A redacted or deleted copy does not end an exposure; a new value does.
  Fix:     replace each key at its provider, then  secretless-ai secret set '<name>'  with the new value
```

It exited 1, and does so while any exposure is open. That is the answer to the question, not a failure of the command, and it is what lets a script stop on it.

For a script that reads the list, `--json` prints the same records:

```
$ npx secretless-ai secret list --needs-rotation --json
{
  "scope": "global",
  "filter": {
    "needsRotation": true,
    "app": null
  },
  "count": 1,
  "secrets": [
    {
      "name": "OPENAI_API_KEY",
      "exposedAt": "2026-10-07T00:00:00.000Z",
      "exposedWhere": "pasted into a chat",
      "provider": null
    }
  ]
}
```

It exited 1 as well.

`status` counts the open records in one row, here without its other rows:

```
$ npx secretless-ai status
  ⚠ 1 exposed secret not yet rotated                                                   → secretless-ai secret list --needs-rotation
```

`status` exited 0 with that row, so use `secret list --needs-rotation` where the exit code has to say it.

The tool does not hold back an exposed key. While the record was open, `run --only OPENAI_API_KEY` still gave the value to a command.

## 4. Rotate the key and store the new value

Create the new key at the provider and revoke the old one there. The tool cannot do this for you or check that you did. Then store the new value under the same name. In a terminal the prompt hides what you type:

```
$ npx secretless-ai secret set OPENAI_API_KEY
  Enter value for OPENAI_API_KEY (input hidden):
  Stored: OPENAI_API_KEY (17 chars, printable ASCII)
  Rotated: the exposure recorded 2026-10-07T00:00:00.000Z is closed (rotatedAt 2026-12-31T07:31:32.524Z).
  Add a hook to ~/.zshenv that exports every stored secret in each new shell? [y/N] n
  Shell profile not changed.
  To give one command this secret:  secretless-ai run --only OPENAI_API_KEY -- <command>
  To skip this question:  secretless-ai secret set <NAME> --no-shell-hook
```

`Rotated:` confirms that the record is closed. The hook question is separate from the rotation; [The shell profile hook](shell-profile-hook.md) explains it.

### If it says `Still exposed`

Before that, the run stored the old value a second time, as happens when the old key is still what you copied:

```
$ printf '%s' "$OLD_VALUE" | npx secretless-ai secret set OPENAI_API_KEY --no-shell-hook
  Stored: OPENAI_API_KEY (13 chars, printable ASCII)
  Still exposed: this is the value that was already stored, so the exposure recorded 2026-10-07T00:00:00.000Z, pasted into a chat stays open.
  Fix:     replace the key at its provider, then  secretless-ai secret set OPENAI_API_KEY  with the new value
  (the two lines on the shell profile and `run --only` follow)
```

This exited 0, because the value was stored. Read the `Still exposed:` line, or run step 5, and do not go by the exit code of `secret set`.

### If it says neither

A new value under another name closes nothing. When the run stored one as `OPENAI_KEY`, `secret set` printed `Stored: OPENAI_KEY` with no `Rotated:` line, and `OPENAI_API_KEY` stayed on the list. Remove the wrong name with `secret rm`, and store the value under the name the list shows.

## 5. Confirm nothing is waiting

```
$ npx secretless-ai secret list --needs-rotation

  No exposed secret is waiting for rotation.
  Record one:  secretless-ai secret exposed NAME --where "<short note>"
```

It exited 0, and the row in `status` was gone. The secret keeps the time of the rotation:

```
$ npx secretless-ai secret show OPENAI_API_KEY

  OPENAI_API_KEY

    Metadata     rotatedAt=2026-12-31T07:31:32.524Z
    Recorded     2026-12-31T07:31:28.801Z (updated 2026-12-31T07:31:32.540Z)
    Value        stored (local backend), never printed by this command
```

`exposedAt` and `exposedWhere` are removed when the record closes. If you need to keep where the key leaked, write it down elsewhere first.

An empty list means that each stored value changed, or that the name was removed. `secret rm` on a name with an open exposure takes the record with it: the run did that, and the list then printed `No exposed secret is waiting for rotation.` and exited 0. Removing a name does not revoke the key, so revoke it at the provider before you remove it.

## A name the tool does not know

```
$ npx secretless-ai secret exposed OPENAI_KEY --where "pasted into a chat"

  Error: Secret not found: OPENAI_KEY

  Nothing was recorded. An exposure is recorded against a stored value.

  Verify:  secretless-ai secret list
  Fix:     secretless-ai secret set OPENAI_KEY
```

It exited 1. Run the `Verify:` command first: here the stored name was `OPENAI_API_KEY`, and the fix was to use it. Names are matched exactly, so `openai_api_key` was not found either.

If the leaked key was never stored, there is nothing for the tool to track. Rotate it at the provider, then store the new value with the `Fix:` command.

`secret list --needs-rotation` takes no name. With `OPENAI_KEY` after it, it said the list `was NOT filtered by that token` and exited 2.

## The exit codes on this page

| Command | Exit | What it meant here |
|---|---|---|
| `secret exposed` | `0` | The exposure was recorded. |
| `secret exposed` | `1` | The name is not stored. Nothing was recorded. |
| `secret exposed` | `2` | The command line was refused: no name, no `--where`, or a date it cannot use. |
| `secret list --needs-rotation` | `0` | Nothing is waiting. |
| `secret list --needs-rotation` | `1` | At least one key is waiting. |
| `secret list --needs-rotation` | `2` | The command line was refused: a name was given. |
| `secret set` | `0` | The value was stored, whether or not it closed the exposure. |

[Exit codes](../exit-codes.md) lists the codes of the other commands.

## Next steps

- [Store and use secrets](../managing-secrets.md#track-an-exposed-key-until-it-is-rotated): the reference for this flow
- [Store a secret where there is no terminal](store-secret-without-terminal.md): store the new value from a script or a CI job
- [Claude Code was blocked](claude-code-blocked.md): give a command a secret by name, so that the value stays out of the chat
- [Commands](../commands.md): the full command list
