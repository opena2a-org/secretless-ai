# My prompt was refused: what the message means and what to do next

**Time:** 3 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source)), Claude Code

`secretless-ai init` registers a prompt-submit hook for Claude Code. Before a prompt is sent, the hook reads it and refuses it when it holds a value shaped like a credential, or the value of a secret you stored. The refusal comes in the middle of work, so this page shows what it looks like, what it means and what to do next.

Every output block below is the real output of the source build at version 0.23.1, trimmed where long. The run used a new temporary home directory and a new temporary project holding an empty `.claude/` directory, so no real credential was read. The test value was made at run time by joining fragments and is never written in this page. Where it would appear in a prompt, the page shows `<VALUE>`.

## 1. Register the hook and confirm it

From the project, run:

```bash
npx secretless-ai init
```

`init` writes `.claude/settings.json` with a `UserPromptSubmit` entry. Its command runs the built CLI with `hook --check-prompt` (path trimmed here):

```json
"UserPromptSubmit": [
  {
    "matcher": "",
    "hooks": [
      {
        "type": "command",
        "command": "[ -f '<cli.js>' ] || { printf '%s\\n' 'secretless-ai: prompt check not found at <cli.js>. Reinstall: npx secretless-ai init' >&2; exit 1; }; '<node>' '<cli.js>' hook --check-prompt"
      }
    ]
  }
]
```

To confirm it is registered, run `npx secretless-ai status`. This line is among its observations:

```
  ✓ Prompt check installed (a credential in a prompt is refused before it is sent)
```

If the line is missing, run `npx secretless-ai init` again.

## 2. A refused prompt

The hook reads the prompt on standard input and was run with the command from the settings file. Claude Code sends the prompt as JSON, `{"prompt": "..."}`, and the hook also accepts plain text. For a prompt like `Deploy with token <VALUE> please`, where the value was shaped like a GitHub token, it printed this and exited with code 2:

```
{"decision":"block","reason":"Secretless: prompt not sent: it holds a value that matches the GitHub Token pattern. Store the value and refer to it by name: secretless-ai secret set GITHUB_TOKEN, then write $GITHUB_TOKEN in the prompt."}
Secretless: prompt not sent: it holds a value that matches the GitHub Token pattern. Store the value and refer to it by name: secretless-ai secret set GITHUB_TOKEN, then write $GITHUB_TOKEN in the prompt.
```

The first line goes to standard output and the second to standard error. Claude Code shows you the reason, and the prompt is not sent. The message names the pattern that matched, never the value.

A clean prompt, `Add a retry to the fetch helper`, printed nothing and exited 0. A prompt that only refers to a variable by name, `use $GITHUB_TOKEN`, also printed nothing and exited 0.

### A stored secret's value

The hook also compares the prompt with the values of the secrets you stored. This was run: with the `local` backend and one secret, `MY_NOTE`, stored, a prompt holding that value printed:

```
{"decision":"block","reason":"Secretless: prompt not sent: it holds the value of your stored secret MY_NOTE. Refer to it by name instead: write $MY_NOTE in the prompt."}
Secretless: prompt not sent: it holds the value of your stored secret MY_NOTE. Refer to it by name instead: write $MY_NOTE in the prompt.
```

Other backends (1Password, Vault, GCP Secret Manager) were not walked here.

## 3. What to do next

Store the value, then refer to it by name. `secret set` asks for the value with input hidden, so it does not reach the prompt or the screen:

```bash
npx secretless-ai secret set GITHUB_TOKEN
npx secretless-ai secret list
```

`secret list` prints the names only:

```
  1 secret(s):

    MY_NOTE
```

Then write `$GITHUB_TOKEN` in the prompt in place of the value. To give one command the secret, use `secretless-ai run --only GITHUB_TOKEN -- <command>`.

If you have already pasted a real credential into a prompt that was sent by another route, treat it as exposed and rotate it.

## What the hook does not reach

The hook is local: it runs on your machine, in Claude Code, for prompts typed there. A chat in a browser is outside its reach, so a value pasted there is not checked. The transcript watcher was not run for this page and is not described here.

## Next steps

- [Protect My Credentials](protect-my-credentials.md): what `init` does under the hood
- [Commands](../commands.md): the full command list
