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

A line that says `Failed to load grants from` is about the grant file, not the policy file. Its bindings are refused in the same way, an OASB level the broker does not recognise among them: see [If the line says `Failed to load grants from`](#if-the-line-says-failed-to-load-grants-from).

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

The loader refuses more than that run made. Each row below is again one change to the valid file below, except the row of the folder. These rows are read from the built loader (`dist/broker/policy.js`), not from a captured `broker start`. A start prints each reason after `Error: Failed to load policies from <path>:`, like the ones above:

| What was in the file | The reason begins | What to do |
|----------------------|-------------------|------------|
| `"effect": allow`, a value without its quotes | `Unexpected token` | The text is the JSON parser's own, and it goes on to name the character. Put the quotes back; the `node -e` command above names the place |
| Only `null` | `Cannot read properties of null (reading 'rules')` | Write the object with its `rules` list |
| No file: the path is a folder | `EISDIR: illegal operation on a directory` | The text is the system's own. Put the policy file at that path, or give `--policy-file` the path of the file |
| A rule that is not an object, such as the string `"scanner-demo-readonly"` alone in `rules` | `Policy rule must be an object` | Write each rule as an object |
| A rule with no `"id"`, or with an empty one | `Policy rule must have a non-empty "id" string` | Give the rule an `id` |
| `"x-": "owned by the platform team"` in the rule | `Rule "scanner-demo-readonly": annotation "x-" has no name after the "x-" prefix.` | Name the note: `"x-note"` |
| `"x-constraints": "office hours only"` in the rule | `Rule "scanner-demo-readonly": annotation "x-constraints" reads like the policy field "constraints".` | Rename the note `"x-note"`. A restriction goes in `constraints` |
| `"x-note": 7` in the rule | `Rule "scanner-demo-readonly": annotation "x-note" must be a string (got number).` | Put the note in quotes |
| `"agentSelector": ""` | `Rule "scanner-demo-readonly": agentSelector must be a non-empty string` | Name the agents, or write `"*"` for every agent |
| `"credentialSelector": ""` | `Rule "scanner-demo-readonly": credentialSelector must be a non-empty string` | Name the credentials, or write `"*"` for every one |
| `"constraints": "office-hours"` | `Rule "scanner-demo-readonly": constraints must be an object` | Write the object, with the constraints inside it |
| `"x-note": "office hours only"` inside `constraints` | `Rule "scanner-demo-readonly": constraints carries the annotation "x-note".` | Move the note out of `constraints`, beside `id` |
| `"timeWindow": "09:00-18:00"` | `Rule "scanner-demo-readonly": timeWindow must be an object with "start" and "end"` | Write `{ "start": "09:00", "end": "18:00" }` |
| `"end": 18` | `Rule "scanner-demo-readonly": timeWindow.start and timeWindow.end must be "HH:MM" strings (got string and number)` | Write the time in quotes: `"18:00"` |
| `"timezone": "UTC"` inside `timeWindow` | `Rule "scanner-demo-readonly": timeWindow has an unknown field "timezone".` | Remove it: `timeWindow` takes `start` and `end` only |
| `"maxPerHour": 600` inside `rateLimit` | `Rule "scanner-demo-readonly": rateLimit has an unknown field "maxPerHour".` | Remove it: `rateLimit` takes `maxPerMinute` only |
| `"rateLimit": 30` | `Rule "scanner-demo-readonly": rateLimit must be an object with "maxPerMinute"` | Write `{ "maxPerMinute": 30 }` |
| `"minTrustScore": "80"` inside `constraints` | `Rule "scanner-demo-readonly": minTrustScore must be a number (got "80")` | Remove the quotes around the number |
| `"requireCapability": ["deploy"]` inside `constraints` | `Rule "scanner-demo-readonly": requireCapability must be a string` | Name one capability, as a string: `"deploy"` |
| `"requireCapability": ""` inside `constraints` | `Rule "scanner-demo-readonly": requireCapability must not be empty` | Name the capability, or remove the key |
| `"scopeCheck": false` inside `constraints` | `Rule "scanner-demo-readonly": scopeCheck must be true (got false).` | Remove the key, or set it to `true` |

A key that starts with `x-` is a note of yours. The broker accepts one on a rule and does not act on it. The messages call it an annotation.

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

### If the line says `Failed to load grants from`

That line is about a second file, the grant file: `~/.secretless-ai/broker-grants.json`, or the path you gave to `--grant-file`. The broker reads it after the policy file and refuses it the same way: nothing starts, and the reason follows `Failed to load grants from <path>:`. Its `bindings` are the policy for grants. Each binding says, in `match`, what an agent's credential must show before the broker acts under the grant. The OASB level an agent must reach is written there, as `oasbLevel`.

This is the binding of the grant file in [Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential), which the broker accepts:

```json
{
  "grant": "grant://orders-db",
  "match": { "trustClass": "orders:read", "minTrustLevel": 3, "oasbLevel": ">=L2" },
  "resolve": {
    "mode": "exchange",
    "providerId": "orders-idp",
    "scope": "orders.read",
    "audience": "https://api.orders.example.com",
    "ttlSeconds": 300
  }
}
```

Each row is one change to that binding. The rows are read from the built loader (`dist/broker/grant-config.js`, which checks the bindings with `src/broker/grant-policy.ts`), not from a captured run. The rows about `labels` and `labelMap` start from the binding with `"labels": ["public"]` and `"labelMap": "orders-api"` added, in a grant file whose `labelMaps` names `orders-api`, a label map that gives the labels `public` and `contact`.

| What was in the binding | The reason begins | What to do |
|-------------------------|-------------------|------------|
| The string `"grant://orders-db"` alone in `bindings` | `Grant binding must be an object` | Write each binding as an object |
| A binding with no `"grant"`, or with an empty one | `Grant binding must have a non-empty "grant" string` | Name the grant: `"grant://orders-db"` |
| `"grant": "orders-db"` | `Grant binding "orders-db": not a grant reference.` | Write `grant://` before the name |
| The binding twice | `Grant binding "grant://orders-db": duplicate binding.` | Keep one binding for each grant |
| `"feilds": ["items[].id"]` in the binding | `Grant binding "grant://orders-db": unknown field "feilds" (did you mean "fields"?).` | Correct the spelling |
| `"oasbLevl"` in place of `"oasbLevel"` | `Grant binding "grant://orders-db": match: unknown field "oasbLevl" (did you mean "oasbLevel"?).` | Correct the spelling |
| `"region": "eu-west-1"` inside `resolve` | `Grant binding "grant://orders-db": resolve: unknown field "region".` | Remove it, or use one of the fields the message lists |
| `"trustClass": "orders:read"` inside `resolve` | `Grant binding "grant://orders-db": resolve: resolve.trustClass is set by the broker` | Remove it. The trust class is the one in `match` |
| `"match": "orders:read"` | `Grant binding "grant://orders-db": match must be an object` | Write the object: `{ "trustClass": "orders:read" }` |
| `"resolve": "orders-idp"` | `Grant binding "grant://orders-db": resolve must be an object` | Write the object, as in the binding above |
| `"trustClass": ""` inside `match`, or no `trustClass` | `Grant binding "grant://orders-db": match.trustClass must be a non-empty string` | Name the capability the agent must carry |
| `"minTrustLevel": "3"` | `Grant binding "grant://orders-db": match.minTrustLevel must be a whole number of zero or more, not "3".` | Remove the quotes. A fraction and a number below zero are refused the same way |
| `"oasbLevel": 2` | `Grant binding "grant://orders-db": match.oasbLevel must be a non-empty string like ">=L2", not a number.` | Write the level as a string: `">=L2"` |
| `"oasbLevel": ">=L4"`, a level the broker does not recognise | `Grant binding "grant://orders-db": match.oasbLevel ">=L4" names a level this build cannot rank.` | Use `L1`, `L2` or `L3`, with or without `>=`. Remove `oasbLevel` to ask for no level |
| `"oasbLevel": ">=l2"` | `Grant binding "grant://orders-db": match.oasbLevel ">=l2" names a level this build cannot rank (did you mean "L2"? levels are case-sensitive).` | Write the level with a capital `L` |
| `"issuerChainIncludes": { "partnersSet": "partners" }` inside `match` | `Grant binding "grant://orders-db": match.issuerChainIncludes is a federation predicate` | Remove it. This broker does not check it, so it loads no binding that asks for it |
| `"jurisdiction": { "in": ["eu"] }` inside `match` | `Grant binding "grant://orders-db": match.jurisdiction is a residency predicate` | Remove it, for the same reason |
| `"mode": "exchnage"` | `Grant binding "grant://orders-db": resolve.mode must be one of retrieve, assume, exchange, not "exchnage" (did you mean "exchange"?).` | Correct the spelling |
| `"scope": ""`. `providerId` and `audience` are refused the same way, under their own names | `Grant binding "grant://orders-db": resolve.scope must be a non-empty string, not ""` | Give the value |
| `"ttlSeconds": "300"` | `Grant binding "grant://orders-db": resolve.ttlSeconds must be a whole number of seconds greater than zero, not "300".` | Remove the quotes. Zero, a fraction and a missing `ttlSeconds` are refused the same way |
| `"ttlSeconds": 86400` | `Grant binding "grant://orders-db": resolve.ttlSeconds must be at most 43200 (12 hours), not 86400.` | Use 43200 or less |
| `"fields": "items[].id"` in the binding | `Grant binding "grant://orders-db": fields must be an array of paths into the answer, such as ["items[].id"], not "items[].id".` | Write a list: `["items[].id"]` |
| `"fields": []` | `Grant binding "grant://orders-db": fields is an empty list.` | Name the fields, or remove `fields` |
| `fields` with 257 paths | `Grant binding "grant://orders-db": fields lists 257 paths; it may list at most 256.` | List 256 paths or fewer |
| `"fields": ["items[].*"]` | `Grant binding "grant://orders-db": fields[0] is "items[].*", which is not a path this build reads: a path has no wildcard` | Name each field: `"items[].id"`. The text after `reads:` says what is wrong with the path |
| `"fields": ["items[].id", "items[].id"]` | `Grant binding "grant://orders-db": fields lists "items[].id" twice.` | List each path once |
| `fields` beside `labels` | `Grant binding "grant://orders-db": carries both fields and labels.` | Keep one of the two |
| `labelMap` with no `labels`. A lone `standIn` is refused the same way, under its own name | `Grant binding "grant://orders-db": labelMap is read only with labels` | Add `labels`, or remove the key |
| `"labels": "public"` | `Grant binding "grant://orders-db": labels must be an array of labels, such as ["public", "contact"], not "public".` | Write a list: `["public"]` |
| `"labels": []` | `Grant binding "grant://orders-db": labels is an empty list.` | Name the labels, or remove `labels` |
| `labels` with 65 labels | `Grant binding "grant://orders-db": labels names 65 labels; it may name at most 64.` | Name 64 labels or fewer |
| `labels` with no `labelMap` | `Grant binding "grant://orders-db": labelMap must be the name of a label map under the grant file's labelMaps, not undefined.` | Add `"labelMap": "orders-api"`, the name of a map under `labelMaps` |
| `"labelMap": "orders"`, a name `labelMaps` does not have | `Grant binding "grant://orders-db": labelMap "orders" is not a label map that was loaded.` | Write the name as it is under `labelMaps` |
| `"labels": ["Public"]` | `Grant binding "grant://orders-db": labels[0] is "Public", which is not a label` | Write the label in lower case. The text after `label:` says what a label is |
| `"labels": ["public", "public"]` | `Grant binding "grant://orders-db": labels names "public" twice.` | Name each label once |
| `"labels": ["internal"]`, a label the map does not give | `Grant binding "grant://orders-db": labels[0] is "internal", and no pattern of the label map "orders-api" gives that label, so nothing would be served under it.` | Check the spelling in the binding and in the label map |
| `"standIn": "hash"` | `Grant binding "grant://orders-db": standIn must be "label" or "token", not "hash".` | Use `label` or `token`, or remove `standIn` |
| `"guard": "credential-patterns"` | `Grant binding "grant://orders-db": guard must be an object such as { "name": "credential-patterns", "outbound": "refuse" }, not "credential-patterns".` | Write the object: `{ "name": "credential-patterns", "outbound": "refuse" }` |
| `"guard": { "outbound": "refuse" }`, a guard with no `name` | `Grant binding "grant://orders-db": guard.name must be the name of a guard, "credential-patterns" or one under the grant file's guards, not undefined.` | Add `"name"`: `"credential-patterns"`, or the name of a guard under `guards` |
| `"guard": { "name": "compliance", "outbound": "refuse" }`, a name `guards` does not have | `Grant binding "grant://orders-db": guard.name "compliance" is not a guard that was loaded.` | Write the name as it is under `guards`, or add the guard and its command there |
| `"guard": { "name": "credential-patterns", "outbound": "block" }` | `Grant binding "grant://orders-db": guard.outbound must be "replace" or "refuse", not "block".` | Write `"replace"` to send the request with a stand-in in place of a match, or `"refuse"` to not send it |

A level the broker does not recognise is refused when the file loads, not when an agent asks. The broker ranks `L1`, `L2` and `L3`. A floor it cannot rank would load as no floor at all, so it stops the start.

The other sections of the grant file (`trust`, `assertion`, `providers` and `labelMaps`) have refusals of their own, which this page does not list. [Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential) says what each section takes. After the correction, the start screen has a `Grants:` row that names the grant file and counts its bindings.

`src/docs-broker-policy-refusals.test.ts` loads a file with each fault of this page and fails when either loader has a refusal that the page lacks.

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
