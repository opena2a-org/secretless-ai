# broker start was refused: the policy file is malformed

**Time:** 3 minutes
**Prerequisites:** Node.js 20.19+, a source build of this repository ([Install: From source](../install.md#from-source)), a `broker start` that printed `Failed to load policies from` and exited 1

`secretless-ai broker start` reads your policy file before it creates a key, a socket or a token. When it cannot apply the file exactly as written, it does not start: it prints one `Error:` line that names the file and the reason, and exits 1. This page shows that line, what it means, how to correct the file and how to confirm the fix.

Every output block below is from [the captured run](../captures/broker-policy-refused.txt) of the source build at version 0.23.1, made in new temporary home folders with `OPENA2A_TELEMETRY=off` and `SECRETLESS_OS_KEYCHAIN=off`. The home folder is shown as `/Users/you`. Blocks marked trimmed leave out lines.

## When you meet it

You meet it when you run `broker start` and the policy file exists but is malformed. The policy file is `~/.secretless-ai/broker-policies.json`, or the path you gave to `--policy-file`. The usual moment is the first start after you wrote or edited the file, because the broker reads it only at start.

Two other messages about the policy file have a different cause:

- `Policy file <path> does not exist.` The path given to `--policy-file` is wrong. Correct the path.
- `Cannot load policies from <path>: the duplicate-member scanner (@opena2a/atx-verify) could not be loaded`. The installation is at fault, not your file. Leave the file alone and follow the `Verify:` and `Fix:` lines under the message.

These two are read from the code (`src/broker/daemon.ts` and `src/broker/policy.ts`) and are not in the captured run.

## What it prints

The policy file here had a comma after the last member of its rule, `"effect": "allow",`, which JSON does not allow. The broker was started as [Run the broker](run-broker.md#start-the-broker) shows:

```bash
npx secretless-ai broker start
```

It printed this and exited 1:

```

  Secretless Broker

  Starting credential broker daemon...

  Error: Failed to load policies from /Users/you/.secretless-ai/broker-policies.json: Policy file is not a single well-formed JSON value that the duplicate-member scanner can vouch for, so it was not applied. Check the file for truncation, trailing content after the closing brace, or a malformed string escape.

```

| Line | What it means |
|------|---------------|
| `Secretless Broker` | The title of the start screen. It is printed on every start |
| `Starting credential broker daemon...` | The start was attempted. It does not say that the broker runs: a start that worked prints `Broker is running.` under it |
| `Error: Failed to load policies from <path>:` | The broker did not start, and `<path>` is the file it refused. Check that it is the file you meant to edit |
| The text after the path | The reason. Here the file is not valid JSON |

The `Error:` line goes to standard error and the lines above it to standard output, so a script that discards standard output still shows the reason.

## Correct the file

### If the reason says the file is not well-formed JSON

The broker does not say where the JSON breaks. Node does:

```bash
node -e 'JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"))' ~/.secretless-ai/broker-policies.json
```

For the file above it exited 1 and printed this (trimmed):

```
SyntaxError: Expected double-quoted property name in JSON at position 313 (line 13 column 5)
```

Line 13 is the `}` after the extra comma, so the comma to remove is at the end of line 12. Look just before the place named. Common causes are a comma after the last member, a comment, and a file cut off before its last `}`. When the JSON is valid, the command prints nothing and exits 0.

### If the reason names a rule or a field

The file is JSON, but the broker cannot apply it. Each row is one change to the valid file below, and each start exited 1:

| What was in the file | The reason begins | What to do |
|----------------------|-------------------|------------|
| `"contraints"` in place of `"constraints"` | `Rule "scanner-demo-readonly": unknown field "contraints" (did you mean "constraints"?).` | Correct the spelling |
| `"timeWindoww"` in place of `"timeWindow"` | `Rule "scanner-demo-readonly": unknown constraint "timeWindoww".` | Use one of the constraints the message lists |
| `"maxPerMinute": "30"` | `Rule "scanner-demo-readonly": rateLimit.maxPerMinute must be a positive number (got "30")` | Remove the quotes around the number |
| `"start": "9:00"` | `Rule "scanner-demo-readonly": timeWindow.start and timeWindow.end must be "HH:MM", 00:00-23:59` | Write two digits for the hour: `"09:00"` |
| `"effect": "permit"` | `Rule "scanner-demo-readonly": effect must be "allow" or "deny"` | Use `allow` or `deny` |
| `"effect"` twice in one rule | `Policy file has a duplicate member "effect".` | Keep the one you meant |
| `"rule"` in place of `"rules"` | `Policy file must contain a "rules" array or be a JSON array` | Name the list `rules` |
| `"denyRules"` beside `"rules"` | `Policy file has an unknown top-level key "denyRules".` | Move those rules into `rules`, each with `"effect": "deny"` |

The broker stops at the first fault it finds, so a file with two faults is refused twice, each time with its own reason.

### The form of a valid file

This is the corrected file of the run:

```json
{
  "version": 1,
  "rules": [
    {
      "id": "scanner-demo-readonly",
      "agentSelector": "scan-*",
      "credentialSelector": "DEMO_NAME",
      "constraints": {
        "rateLimit": { "maxPerMinute": 30 },
        "timeWindow": { "start": "09:00", "end": "18:00" }
      },
      "effect": "allow"
    }
  ]
}
```

What the broker accepts, from `src/broker/policy.ts`:

| Where | Key | Value |
|-------|-----|-------|
| Top level | `rules` | Required. A list of rules |
| Top level | `version` | Optional. No other top-level key is accepted |
| Rule | `id` | Required. A string that is not empty |
| Rule | `agentSelector`, `credentialSelector` | Required. Strings that are not empty. `*` stands for any characters and `?` for one |
| Rule | `effect` | Required. `"allow"` or `"deny"` |
| Rule | `constraints` | Optional. An object with only the constraints below |
| Rule | a key that starts with `x-` | Optional. A note, as a string. Its name must not resemble a policy field |
| Constraint | `rateLimit` | `{ "maxPerMinute": <number above 0> }` |
| Constraint | `timeWindow` | `{ "start": "HH:MM", "end": "HH:MM" }`, both required, 24-hour |
| Constraint | `minTrustScore` | A number. Needs AIM |
| Constraint | `requireCapability` | A string that is not empty. Needs AIM |
| Constraint | `scopeCheck` | `true`. Needs a baseline from `scope discover` |

A file that is only the list of rules, with no object around it, is accepted too. What each constraint does, and why an unknown key is refused rather than ignored, is in [Run the broker: Write a policy](run-broker.md#write-a-policy).

## Confirm the fix

Start the broker again:

```bash
npx secretless-ai broker start
```

With the corrected file it kept running in the foreground and printed, trimmed:

```
  Broker is running.
```

```
  Resolve:      on, policy file /Users/you/.secretless-ai/broker-policies.json (1 rule)
```

The `Resolve:` row is the line that confirms the fix: it names your policy file and counts the rules loaded from it. Check that the count is the number of rules you wrote. From a second terminal, `npx secretless-ai broker status` prints the same row.

## Nothing to clean up

A refused start leaves no assertion key files. After the refusal above, the broker's folder held only the policy file:

```bash
ls -A ~/.secretless-ai
```

```
broker-policies.json
```

The broker creates its assertion key, `broker-assertion.key`, and the public half, `broker-assertion.key.pub.json`, only when it loads a grant file, so the run was repeated with a grant file in place. After that refusal the folder held the two files that were there before it, and no key:

```
broker-grants.json
broker-policies.json
```

There was no PID file, socket or token either. Correct the policy file and start again; there is nothing to delete first. In the run with the grant file, the start with the corrected policy file was the one that created the key, and it said so (trimmed):

```
  Public key:   /Users/you/.secretless-ai/broker-assertion.key.pub.json
                Register this new key with each provider in the grant file.
```

Key files from an earlier start that worked are yours to keep: a refusal does not remove them.

This holds for a build from this repository since 2026-12-23 (#669). With an older build and a grant file, a refused start could create the key. The next start then treats it as an existing key and does not print the `Register this new key` line, so register the public key yourself.

## Next steps

- [Run the broker](run-broker.md): the start screen, the routes, grants and the audit log
- [Broker terms](broker-terms.md#policy-file-and-its-time-window): what the policy file decides, and what it does not
- [Troubleshooting](../troubleshooting.md): other messages and the page for each
