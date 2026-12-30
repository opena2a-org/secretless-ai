# JSON output

For a script or a coding assistant that reads what the tool prints: which commands take `--json`, the fields each one prints, a sample of each, what arrives when one fails, and what the other commands do with the flag.

## Which commands take it

| Command | What it prints | Exit code beside a document |
| --- | --- | --- |
| [`secretless-ai scan --json`](#scan) | Credentials found in a directory or file | 1 when a credential was found or the scan is incomplete, otherwise 0 |
| [`secretless-ai scan --history --json`](#scan---history) | Credentials found in shell history | 1 when a credential was found, otherwise 0 |
| [`secretless-ai status --json`](#status) | How the project is protected | 0, or 1 when the config names a backend this version does not implement |
| [`secretless-ai secret list --json`](#secret-list) | Stored names with their descriptions and metadata | 1 when an entry could not be read, otherwise 0 |
| [`secretless-ai secret list --needs-rotation --json`](#secret-list---needs-rotation) | Exposed secrets not yet rotated | 1 while any is open, otherwise 0 |
| [`secretless-ai secret list --all-profiles --json`](#secret-list---all-profiles) | The names in every profile | 1 when a profile or an entry could not be read, otherwise 0 |
| [`secretless-ai secret show NAME --json`](#secret-show) | What is recorded for one name | 0 when the name is stored, 1 when it is not |
| [`secretless-ai inventory --json`](#inventory) | The skills and instruction files assistants load, with their hashes | 1 when a file could not be hashed and compared, otherwise 0 |

The flag comes after the command, before or after its other arguments: `secretless-ai scan --json ./src` and `secretless-ai scan ./src --json` are the same command. `scan --format json` is `scan --json`. The SARIF form, `scan --format sarif`, is described in [Scan coverage and exit codes](scanning.md#scan-in-ci).

## How to read it

- When a command prints a document, standard output holds that one JSON document and nothing else. Messages for a person go to standard error.
- Exit 1 can come with a document or without one. A finding exits 1 with a document. A path that does not exist, or a store that `secret list` or `secret show` cannot read, exits 1 with nothing on standard output and the reason on standard error. Check that standard output is not empty before parsing it.
- Exit 2 means the command line was refused and nothing ran. There is no document, and one refusal writes text to standard output, so check for exit 2 first. [When a command fails](#when-a-command-fails) shows it.
- No document holds a stored value or the credential a scan found. A finding's `preview` has the credential replaced by a marker.

### Which fields a script can rely on

Each table below has a column **Held by a test**. **Yes** means a test in this repository reads that field from the JSON, or compares the list of field names, so removing or renaming the field fails the check. A script can rely on it. **No** means no test reads the field from the JSON: it is in the output of this version, and this page does not promise that it stays. Where only some of the fields inside an object are held, the row names them.

The samples were captured from the built tool at version 0.23.1, in a temporary folder with a temporary home directory, and none is trimmed. The credentials in the scanned file and in the history file were joined from fragments at run time, and the stored values were made up.

## `scan`

```bash
secretless-ai scan --json
```

| Field | What it holds | Held by a test |
| --- | --- | --- |
| `tool` | Always `secretless-ai` | Yes |
| `version` | The version that ran | Yes |
| `findings` | One object for each credential found; empty when there is none | Yes |
| `summary` | The counts | Yes, every name in the sample |
| `unreadableFiles` | Paths that could not be read | Yes |
| `unreadableReasons` | The same paths, each as `path` and `reason` | Yes |
| `outOfRootLinks` | Links to a directory outside the scanned one, which were not followed | Yes |
| `outOfRootFileLinks` | Links to a file outside the scanned directory, which was read, each as `path` and `realPath` | Yes |
| `oversizeFiles` | Files skipped for size, each as `path`, `bytes` and `capBytes` | Yes |
| `skippedUnsupportedFiles` | Files that were not opened, each as `path` and `reason` | Yes |
| `notEnteredDirs` | Directories that were not entered, each as `path` and `reason` | Yes |
| `unscannedConfigFiles` | Config files whose names are not on the built-in list | Yes |

The last three lists are samples, not full lists. `summary.skippedUnsupported`, `summary.notEntered` and `summary.unscannedConfig` give the full counts.

Each object in `findings` holds:

| Field | What it holds | Held by a test |
| --- | --- | --- |
| `file`, `line` | Where the credential is | Yes |
| `patternId` | The id of the pattern that matched, such as `anthropic` | Yes |
| `patternName` | The same pattern, named for a person | Yes |
| `severity` | `critical` or `high` | Yes |
| `preview` | The line, cut short when it is long, with the credential replaced by a marker | Yes |
| `fix` | What to do about it, in words | No |
| `confidence` | A score from 0 to 1 | Yes |
| `confidenceTier` | `high`, `medium` or `low` | Yes |
| `looksLikeFixture` | Whether the file looks like a test fixture ([Commands](commands.md#triage-helpers)) | Yes |
| `aliases` | Only when links lead to the same file: its other paths ([details](scanning.md#what-a-directory-scan-opens)) | Yes |
| `realPath` | Only when the file was read through a link out of the scanned directory: its real path | No |
| `duplicateOf` | Only on a copy in a git worktree: the path of the finding it repeats ([details](scanning.md#what-a-directory-scan-opens)) | Yes |
| `validity` | Only with `--check-validity`: whether the provider still accepts the credential ([Commands](commands.md#triage-helpers)). `state` is `live`, `rejected`, `unknown` or `unchecked` | Yes |

What the `summary` counts mean, and which of them set exit 1, is in [Incomplete scans do not report clean](scanning.md#incomplete-scans-do-not-report-clean). With `--check-validity`, `summary` also has `validity`, the count for each state and the hosts that were asked.

One file with a credential in it, exit 1:

```json
{
  "tool": "secretless-ai",
  "version": "0.23.1",
  "findings": [
    {
      "file": "src/client.js",
      "line": 1,
      "patternId": "anthropic",
      "patternName": "Anthropic API Key",
      "severity": "high",
      "preview": "const key = \"[Anthropic API Key REDACTED]\";",
      "fix": "Move to env var ANTHROPIC_API_KEY. Rotate at console.anthropic.com > API Keys.",
      "confidence": 0.97,
      "confidenceTier": "high",
      "looksLikeFixture": false
    }
  ],
  "summary": {
    "total": 1,
    "critical": 0,
    "high": 1,
    "placeholdersSuppressed": 0,
    "minConfidence": 0,
    "confidenceSuppressed": 0,
    "truncated": false,
    "maxFiles": 5000,
    "eligibleFiles": 0,
    "walkBudgetExceeded": false,
    "unreadable": 0,
    "outOfRoot": 0,
    "outOfRootFiles": 0,
    "oversize": 0,
    "ignoreFileExcluded": 0,
    "skippedUnsupported": 0,
    "notEntered": 0,
    "unscannedConfig": 0,
    "distinct": 1
  },
  "unreadableFiles": [],
  "unreadableReasons": [],
  "outOfRootLinks": [],
  "outOfRootFileLinks": [],
  "oversizeFiles": [],
  "skippedUnsupportedFiles": [],
  "notEnteredDirs": [],
  "unscannedConfigFiles": []
}
```

## `scan --history`

```bash
secretless-ai scan --history --json
```

It reads the shell history files in the home directory and takes no path. The document is smaller than the one `scan` prints for a directory.

| Field | What it holds | Held by a test |
| --- | --- | --- |
| `tool` | Always `secretless-ai` | Yes |
| `version` | The version that ran | Yes |
| `findings` | One object for each credential, with exactly `file`, `line`, `patternId`, `patternName` and `preview` | Yes, all five |
| `summary` | `total`, the number of findings, and `filesScanned`, the number of history files read | Yes, both |
| `notRead` | `files`, the history files that could not be read, and `lines`, the runs of lines that were not read. Both are always there | Yes, with what they hold |

An entry of `notRead.files` has `file` and `reason`. An entry of `notRead.lines` has `file`, `firstLine`, `lastLine`, `count` and `reason`. Neither list changes the exit code, so a script that needs the whole history read checks that both are empty.

One history line with a key on it, exit 1:

```json
{
  "tool": "secretless-ai",
  "version": "0.23.1",
  "findings": [
    {
      "file": "~/.bash_history",
      "line": 2,
      "patternId": "anthropic",
      "patternName": "Anthropic API Key",
      "preview": "export ANTHROPIC_API_KEY=[Anthropic API Key REDACTED]"
    }
  ],
  "summary": {
    "total": 1,
    "filesScanned": 1
  },
  "notRead": {
    "files": [],
    "lines": []
  }
}
```

## `status`

```bash
secretless-ai status --json
```

A script that wants one answer reads `summary.verdict`. The exit code does not say whether the project is protected.

A test compares the full list of top-level names, so every field in this table is there in every document. The last column names what is held inside the objects.

| Field | What it holds | Held by a test |
| --- | --- | --- |
| `tool` | Always `secretless-ai` | Yes |
| `version` | The version that ran | Yes |
| `isProtected` | Whether the project counts as protected. It is also `true` for a guard script on disk that no settings file runs, so read `enforcement` with it | Yes |
| `protectionScope` | `project` or `user`, the settings that protect it, or `null` | Yes |
| `enforcement` | `hook`, `ignore-file`, `advisory` or `none`, the strongest protection in place ([How it works](how-it-works.md)) | Yes |
| `hookInstalled` | Whether the guard script is on disk | Yes |
| `hookWired` | Whether the project's settings run it | Yes |
| `guardScript` | `current`, `differs`, `missing` or `unreadable`: the guard script compared with the one this version writes | Yes |
| `outputCheck` | The same four words for the output check | Yes |
| `denyRuleCount` | The number of deny patterns, or `null` when the settings file could not be read as written | Yes |
| `detectedTools` | AI tools found in the project | Yes |
| `configuredTools` | AI tools set up by Secretless | Yes |
| `ignoreFileTools` | Those of `configuredTools` set up by an ignore file | Yes |
| `secretsFound` | Credentials found in the project's files | Yes |
| `scanIncomplete` | `true` when that scan could not read everything, so `secretsFound` is a lower bound | Yes |
| `settingsUnreadable` | `path` and `reason` when `.claude/settings.json` is not a JSON object, otherwise `null` | Yes |
| `settingsAmbiguous` | `path` and `reason` when that file repeats a key, otherwise `null` | Yes, with both |
| `userSettings` | What `~/.claude/settings.json` adds, or `null` when there is none | Yes, with `coversProject`, `guardReachable` and `unreadable` |
| `transcriptProtection` | The transcript hooks, the watcher and the recent transcripts read | Yes, with `stopHookInstalled`, `stopHookScope`, `stopHookTargetMissing`, `promptCheckInstalled`, `promptCheckTargetMissing`, `watcherRunning`, `watcherDirs`, `transcriptFiles`, `transcriptFilesScanned`, `transcriptSecretsFound` and `transcriptsNotRead`, which is there only when a transcript was not read |
| `exposuresOpen` | Exposed secrets not yet rotated, or `null` when the record could not be read | Yes |
| `gitCredentials` | Plaintext git credential files, with paths and line numbers and never a value | Yes, with `files`, `configChecked` and `findings` |
| `backend` | The storage backend in use | Yes |
| `configuredBackend` | The backend the config names, or `null` | Yes |
| `unsupportedBackend` | `name`, `installed` and `firstSupportedIn` when this version does not implement that backend, otherwise `null` | Yes, with all three |
| `gcpProject` | The Google Cloud project and where it was read, or `null` | Yes, with `projectId`, `source` and `from` |
| `resolved` | The `profile`, `backend`, `project` and `identity` in use, each with a `value`, a `source` and sometimes `from` | Yes, with all four and their `value` and `source` |
| `session` | `relevant`, whether the backend uses a biometric session, and `warm`, whether one is open | Yes, with `relevant` |
| `broker` | `installed`, `running`, `pid` and `uptimeSeconds` | Yes, with `installed` and `running` |
| `summary` | `warnings`, a count, and `verdict`: `not-protected`, `protected-clean` or `protected-warnings` | Yes, with both |

A project after `secretless-ai init`, exit 0:

```json
{
  "tool": "secretless-ai",
  "version": "0.23.1",
  "isProtected": true,
  "protectionScope": "project",
  "enforcement": "hook",
  "hookInstalled": true,
  "hookWired": true,
  "guardScript": "current",
  "outputCheck": "current",
  "denyRuleCount": 147,
  "detectedTools": [
    "claude-code"
  ],
  "configuredTools": [
    "claude-code"
  ],
  "ignoreFileTools": [],
  "secretsFound": 0,
  "scanIncomplete": false,
  "settingsUnreadable": null,
  "settingsAmbiguous": null,
  "userSettings": null,
  "transcriptProtection": {
    "stopHookInstalled": true,
    "stopHookScope": "project",
    "stopHookTargetMissing": null,
    "promptCheckInstalled": true,
    "promptCheckScope": "project",
    "promptCheckTargetMissing": null,
    "watcherRunning": false,
    "watcherDirs": [],
    "transcriptFiles": 0,
    "transcriptFilesScanned": 0,
    "transcriptSecretsFound": 0
  },
  "exposuresOpen": 0,
  "gitCredentials": {
    "files": [],
    "unreadable": [],
    "storeHelpers": [],
    "configChecked": true,
    "checked": [
      "~/.git-credentials",
      "~/.config/git/credentials",
      "~/.netrc",
      "~/_netrc"
    ],
    "findings": []
  },
  "backend": "local",
  "configuredBackend": "local",
  "unsupportedBackend": null,
  "gcpProject": null,
  "resolved": {
    "profile": {
      "value": "none",
      "source": "default"
    },
    "backend": {
      "value": "local",
      "source": "user-config",
      "from": "~/.secretless-ai/config.json"
    },
    "project": {
      "value": "none, local has no project",
      "source": "default"
    },
    "identity": {
      "value": "this OS user",
      "source": "default"
    }
  },
  "session": {
    "relevant": false,
    "warm": false
  },
  "broker": {
    "installed": false,
    "running": false,
    "pid": null,
    "uptimeSeconds": null
  },
  "summary": {
    "warnings": 2,
    "verdict": "protected-warnings"
  }
}
```

## `secret list`

```bash
secretless-ai secret list --json
```

| Field | What it holds | Held by a test |
| --- | --- | --- |
| `scope` | `global` | Yes, by name |
| `backend` | The storage backend that was listed | Yes, by name |
| `filter` | `null`, or `{ "app": "NAME" }` with `--app NAME` | Yes, with `--app` |
| `count` | The number of entries in `secrets` | Yes |
| `secrets` | One object for each name: `name`, `description`, `meta`, `recordedAt` and `updatedAt` | Yes, with `name` and `meta` |
| `notRead` | Only when an entry could not be read: the names of those entries | Yes |
| `valuesNotChecked` | Only when names were listed without checking their values (macOS Keychain, Vault, 1Password, Google Secret Manager): how many ([Troubleshooting](troubleshooting.md#over-ssh-on-macos)) | Yes |
| `indexedWithoutEntry` | Only on the macOS Keychain, when names of the key index have no entry in it: how many. They are not in `secrets` | Yes |
| `withoutCurrentVersion` | Only on Vault, when its listing gives names whose latest version is deleted, destroyed or absent: how many. They are not in `secrets`. A deletion time is compared with this machine's clock | Yes |

`scope` and `backend` are held by name: a test compares the whole list of top-level field names of a listing that read every entry, in the order above. That test does not read what the two hold.

`description`, `recordedAt` and `updatedAt` are `null`, and `meta` is `{}`, for a name with nothing recorded. [Record what a credential is for](managing-secrets.md#record-what-a-credential-is-for) says how they are set.

`--long` changes nothing in the document: `secret list --long --json` prints what `secret list --json` prints, which already holds each description and the metadata.

Two stored names, one with a description, exit 0:

```json
{
  "scope": "global",
  "backend": "local",
  "filter": null,
  "count": 2,
  "secrets": [
    {
      "name": "SENDGRID_KEY",
      "description": null,
      "meta": {},
      "recordedAt": null,
      "updatedAt": null
    },
    {
      "name": "STRIPE_KEY",
      "description": "Checkout key",
      "meta": {
        "app": "shop",
        "provider": "stripe"
      },
      "recordedAt": "2026-12-29T02:02:54.408Z",
      "updatedAt": "2026-12-29T02:02:54.408Z"
    }
  ]
}
```

### `secret list --needs-rotation`

```bash
secretless-ai secret list --needs-rotation --json
```

| Field | What it holds | Held by a test |
| --- | --- | --- |
| `scope` | `global` | No |
| `filter` | `needsRotation`, always `true`, and `app`, the name given with `--app` or `null` | No |
| `count` | The number of entries in `secrets` | Yes |
| `secrets` | One object for each open exposure: `name`, `exposedAt`, `exposedWhere` and `provider` | Yes, all four |

There is no `backend` field: this form reads the metadata file and does not open the store.

One open exposure, exit 1:

```json
{
  "scope": "global",
  "filter": {
    "needsRotation": true,
    "app": null
  },
  "count": 1,
  "secrets": [
    {
      "name": "STRIPE_KEY",
      "exposedAt": "2026-12-01T00:00:00.000Z",
      "exposedWhere": "pasted in a chat",
      "provider": "stripe"
    }
  ]
}
```

### `secret list --all-profiles`

```bash
secretless-ai secret list --all-profiles --json
```

| Field | What it holds | Held by a test |
| --- | --- | --- |
| `scope` | `all-profiles` | Yes |
| `profiles` | One object for each profile; empty when none is defined | Yes, with the names below |

Each profile has `name`, `backend`, `selected`, `count`, `secrets` (names only) and `error`. When the store could not be read, `count` and `secrets` are `null` and `error` says why. `notRead`, `valuesNotChecked`, `indexedWithoutEntry` and `withoutCurrentVersion` are there only when they apply, as for `secret list`. [Named profiles](use-cases/named-profiles.md#list-the-names-in-every-profile) says what a profile is and which flags this form refuses.

Two profiles, the second naming a backend that does not exist, exit 1:

```json
{
  "scope": "all-profiles",
  "profiles": [
    {
      "name": "home",
      "backend": "local",
      "selected": true,
      "count": 2,
      "secrets": [
        "SENDGRID_KEY",
        "STRIPE_KEY"
      ],
      "error": null
    },
    {
      "name": "old",
      "backend": null,
      "selected": false,
      "count": null,
      "secrets": null,
      "error": "it names backend \"nosuch\", which this version does not implement (local, keychain, 1password, vault, gcp-sm)"
    }
  ]
}
```

## `secret show`

```bash
secretless-ai secret show STRIPE_KEY --json
```

| Field | What it holds | Held by a test |
| --- | --- | --- |
| `name` | The name asked for | Yes |
| `description` | What was recorded for it, or `null` | Yes |
| `meta` | The recorded metadata, or `{}` | Yes |
| `recordedAt`, `updatedAt` | When the description or metadata was first recorded and last changed, or `null` | No |
| `stored` | Whether the store holds a value under that name; the value is never printed | Yes |
| `backend` | The storage backend that was asked | Yes |

A name that is not stored gives a document too, with `stored` set to `false`, at exit 1.

A stored name with an open exposure, exit 0:

```json
{
  "name": "STRIPE_KEY",
  "description": "Checkout key",
  "meta": {
    "app": "shop",
    "provider": "stripe",
    "exposedAt": "2026-12-01T00:00:00.000Z",
    "exposedWhere": "pasted in a chat"
  },
  "recordedAt": "2026-12-29T02:02:54.408Z",
  "updatedAt": "2026-12-29T02:02:56.460Z",
  "stored": true,
  "backend": "local"
}
```

## When a command fails

Each command of the table at the top of this page, in failures that need no network and no credential. A script handles all of them in this order:

1. Exit 2: do not parse standard output. There is no document, and standard output is not always empty.
2. Standard output is empty: there is no document, and the reason is on standard error.
3. Otherwise standard output is one JSON document. At exit 1 it can be a finding or a failure, so read the fields.

Each row was run in an empty project, with a home directory whose `~/.secretless-ai/config.json` holds `{"backend":"local"}` unless the row says otherwise. The last column quotes a part of the message, with the project shown as `/path/to/project`.

| Command | What is wrong | Exit code | Standard output | Standard error |
| --- | --- | --- | --- | --- |
| `secretless-ai scan nope --json` | The path does not exist | 1 | Empty | `File or directory not found: /path/to/project/nope` |
| `secretless-ai scan --history nope --json` | This form takes no path | 2 | Empty | `--history scans shell history and takes no path; give the path without --history to scan it: nope` |
| `secretless-ai status nope --json` | The directory does not exist | 1 | Empty | `Directory not found: /path/to/project/nope` |
| `secretless-ai status --json` | `~/.secretless-ai/config.json` holds `{"backend":"nosuch"}`, a backend this version does not implement | 1 | JSON, with `configuredBackend`, `unsupportedBackend` and `summary` | Empty |
| `secretless-ai secret list --json` | `~/.secretless-ai/config.json` holds `{"backend":"nosuch"}` | 1 | Empty | `Error: Backend "nosuch" is not supported by secretless-ai` |
| `secretless-ai secret list extra --json` | This command takes no name | 2 | **Text, not JSON** | `but "extra" was given.` |
| `secretless-ai secret list --needs-rotation --json` | `~/.secretless-ai/secret-annotations.json` holds `[`, which is not valid JSON | 1 | Empty | `Error: The secret descriptions and metadata could not be read.` |
| `secretless-ai secret list --needs-rotation extra --json` | This command takes no name | 2 | **Text, not JSON** | `but "extra" was given.` |
| `secretless-ai secret list --all-profiles --json` | `~/.secretless-ai/config.json` holds `{"backend":"local","profiles":{"old":{"backend":"nosuch"}}}` | 1 | JSON, with `scope` and `profiles` | Empty |
| `secretless-ai secret list --all-profiles --app shop --json` | The two flags cannot be combined | 2 | Empty | `--all-profiles lists the names of every profile and cannot be combined with --app. Nothing was listed.` |
| `secretless-ai secret list --all-profiles extra --json` | This command takes no name | 2 | **Text, not JSON** | `but "extra" was given.` |
| `secretless-ai secret show NO_SUCH_NAME --json` | The name is not stored | 1 | JSON, with `name`, `description`, `meta`, `recordedAt`, `updatedAt`, `stored` and `backend` | Empty |
| `secretless-ai secret show 'bad name' --json` | The name has a character that names cannot have | 1 | Empty | `Error: Invalid secret name: "bad name". Only alphanumeric, dash, and underscore allowed.` |
| `secretless-ai inventory nope --json` | This command takes no path | 2 | Empty | `lists the current directory and the home directory, and takes no path` |

A document printed by a failing command has the same top-level fields as the sample in that command's section. There is no top-level `error` field. In `status` the failure is in `unsupportedBackend`, which is `null` otherwise; in `secret list --all-profiles` it is in the `error` of the profile; and in `secret show` it is `stored`:

```bash
secretless-ai secret show NO_SUCH_NAME --json
```

```json
{
  "name": "NO_SUCH_NAME",
  "description": null,
  "meta": {},
  "recordedAt": null,
  "updatedAt": null,
  "stored": false,
  "backend": "local"
}
```

The rows marked **Text, not JSON** are the ones a script cannot parse. `secret list`, in each of its forms, answers an extra word with hints for a person on standard output:

```bash
secretless-ai secret list extra --json
```

```
  List all:  secretless-ai secret list
  By app:    secretless-ai secret list --app <name>
  Filter:    secretless-ai secret list | grep "extra"
```

The reason is on standard error:

```
  `secret list` takes no arguments other than --long, --json, --app <name>, --needs-rotation and --all-profiles, but "extra" was given.
  It lists every stored name, and it was NOT filtered by that token.
```

## `inventory`

```bash
secretless-ai inventory --json
```

| Field | What it holds | Held by a test |
| --- | --- | --- |
| `schema` | The version of this document, `1` | No |
| `project`, `home` | The two directories that were listed: the current directory and the home directory | No |
| `lastListed` | When this project was listed before, or `null` when it was not | No |
| `files` | One object for each file: `path`, `kind` (`skill` or `instructions`), `scope` (`project` or `home`), `assistants` that load it, `sha256` (`null` for a file that is gone or could not be read), `change` (`new`, `changed`, `unchanged`, `removed`, `not-compared` or `unreadable`) and, for a file that could not be read, `reason` | `path` |
| `problems` | What was not listed or not recorded, and why; empty for a whole listing | No |
| `summary` | The counts `files`, `new`, `changed`, `unchanged`, `removed` and `unreadable` | Yes |

The document holds paths and hashes, and nothing of a file's content.

A project with one instruction file, listed for the first time, exit 0. The temporary folder is written as `/tmp/demo` here:

```json
{
  "schema": 1,
  "project": "/tmp/demo/project",
  "home": "/tmp/demo/home",
  "lastListed": null,
  "files": [
    {
      "path": "/tmp/demo/project/CLAUDE.md",
      "kind": "instructions",
      "scope": "project",
      "assistants": [
        "claude-code",
        "vscode"
      ],
      "sha256": "sha256:6d16986bef555209a0cfda5b4834a5471dceb95daab0700d6cbb6a6d4af17a4d",
      "change": "new"
    }
  ],
  "problems": [],
  "summary": {
    "files": 1,
    "new": 1,
    "changed": 0,
    "unchanged": 0,
    "removed": 0,
    "unreadable": 0
  }
}
```

## Commands that do not take it

Any other command given `--json` exits 2 and does not run. Nothing is written to standard output, and standard error says why. For `verify`:

```
  --json is not implemented by this command, so it would have printed human text and exited as though it had answered. Only `inventory`, `scan`, `secret` and `status` produce JSON.
  `verify` was not run. Nothing was changed.
  Supported: --all, --help
  Run `secretless-ai verify --help` for usage.
```

A test holds this refusal for every such command. `scan-history` is one of them: for JSON, use `scan --history`.

The other subcommands of `secret` exit 2 as well, with a message of their own. For `secret get`:

```
  --json is read by `secret list` and `secret show`, not by `secret get`, so it would have been ignored.
  Run `secretless-ai secret --help` for usage.
```

`secret sync` and `secret push` refuse it in other words, and do not name the subcommands that take it. `secret` with no subcommand also exits 2, and prints its usage as text on standard output. So test the exit code, not the message.

`--help` wins over `--json`: a command given both prints its help as text and exits 0. So does `--version`, which prints one line of text. After the `--` of `run`, the flag belongs to the command that `run` starts.
