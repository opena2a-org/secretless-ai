# Scan coverage and exit codes

What `scan` opens, which gaps fail a build, and how a command line the tool cannot bind is refused. The commands themselves are in [Commands](commands.md#triage-helpers).

## Incomplete scans do not report clean

A scan that could not read everything is not a passing scan. If the walk stops at the file cap, or a path cannot be opened, `scan` prints what it missed, exits 1, and says `No credentials found in the files scanned` rather than `No hardcoded credentials found`. In `--json`, `summary.truncated` and `summary.unreadable` carry the same signal, so CI can tell "clean" from "unfinished". After a stop at the file cap, `summary.eligibleFiles` is the `--max-files` value that covers every eligible file when it is 1000000 or less. `--max-files` refuses a value above 1000000 with exit 2, so scan a tree with more eligible files than that one subdirectory at a time. `summary.walkBudgetExceeded` is `true` when the walk's directory limit stopped it instead, which no file cap clears.

**Two kinds of gap, and only one of them gates.** A gap against a claim the scanner made (it said it would read something and did not) sets exit 1: `truncated`, `unreadable`, `oversize`, `ignoreFileExcluded`. The last counts the paths the scanned directory's own `.secretlessignore` excluded and the default-ignore list does not: the tree being scanned wrote that rule, and a `.secretlessignore` holding `*` reported the whole tree as `No hardcoded credentials found` at exit 0 before it was counted. `scan --no-ignore` reads those paths. A boundary the scanner declared and never claimed to cross does not: `outOfRoot`, `skippedUnsupported` (files enumerated but not opened, such as a `.png` or a `.md`), `notEntered` (directories not descended into, such as `node_modules/` or `.turbo/`), and `unscannedConfig` (config-format files whose names are not on the built-in list, such as `secrets.json`, `.npmrc` or `values.yaml`; `scan --include-config` reads them). The second group is reported, sampled and given the command that scans it, but it does not fail your build. Every repository contains at least one of them, so gating on it would fail every build. If you want a declared boundary to gate, test it yourself: `jq -e '.summary.notEntered == 0'`.

## What a directory scan opens

A directory scan checks source files by extension (`.js`, `.ts`, `.py`, `.go`, `.java`, `.rb`, and others), key files (`.pem`, `.key`, `.crt`, `.p12`, `.pfx`, and `.secretless-bundle` files from `export`), and the config files it recognizes by name (`.env` files other than templates such as `.env.example`, `config.json`, `package.json`, `CLAUDE.md`, MCP client configs, `docker-compose.yml`, and others); the full source extension and config name lists are in [`src/patterns.ts`](https://github.com/opena2a-org/secretless-ai/blob/main/src/patterns.ts). It does not open other files, such as `values.yaml`, `main.tf`, `.ipynb` notebooks, GitHub Actions workflows other than one whose file name is a recognized config name (such as `.github/workflows/config.yml`), or most `.md` files. `scan --include-config` also reads config-format files, such as `values.yaml` and `main.tf`, in every directory it reads source files in, and naming a file scans it: `npx secretless-ai scan deploy/values.yaml`. A scan also checks these AI tool configs in your home directory: `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `~/.claude.json`, and `~/.cursor/mcp.json`. It reads `.secretlessignore` at the top of the scanned directory for its ignore rules, unless `--no-ignore` is given.

In a project-level MCP client config (`.mcp.json`, or `mcp.json` on its own or under `.cursor/`, `.vscode/` or `.windsurf/`), a scan also reads each server's `env` by the rule `mcp-status` counts by. A value written in the file under a name `mcp-status` treats as a secret (such as `GITHUB_TOKEN`, or a name ending in `_KEY`, `_TOKEN` or `_SECRET`) is a `critical` finding: a value a credential pattern matches is reported under that pattern's name, once, and any other value as `MCP Server Env Secret` (`mcp-env-secret`), at the line it is written on. An empty value and a whole-value expansion the client fills in (`${NAME}`, `${NAME:-default}`, `${env:NAME}` or `${input:ID}`) are not findings, and a bare `$NAME` is. A value that looks like a placeholder is hidden and counted like a pattern match, and `--show-placeholders` reports it. `scan` reads these configs at any depth, while `verify` reads the root configs only: `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and the `env` of `.windsurf/mcp.json`. `scan-staged` and the pre-commit hook read a staged config as `scan` does. A config in your home directory (the Claude Desktop config, `~/.claude.json`, `~/.cursor/mcp.json` and the others `mcp-status` lists) is read by `mcp-status` alone. The preview of such a finding is built from the key, `"<key>": "[MCP Server Env Secret REDACTED]"`, and never holds a character of the value. No value format matches such a value, so the pattern part of its confidence is 0, and a 40-character random value in `.mcp.json` scores under 0.6, in the `low` tier: `--min-confidence` above its score hides it.

Dot-directories are read for source files like any other directory, `.claude/` and `.github/` included, apart from `.git/`, the dependency and build directories no walk enters (such as `.next/` and `.venv/`), and these hidden caches and worktree directories: `.netlify/`, `.open-next/`, `.turbo/`, `.playwright-mcp/`, `.yarn/`, `.pnpm-store/`, `.cache/`, `.terraform/`, `.parcel-cache/`, `.angular/`, `.serverless/` and `.worktrees/`. Those last twelve are in the `notEntered` group, and inside them key files and the config files the scan recognizes by name are still scanned; source files and other files are not. Naming one scans it: `npx secretless-ai scan .turbo`.

The source files in an entered dot-directory count toward the file cap (`--max-files`, default 5000). The walk reads every directory that is not hidden before it enters a dot-directory, so a scan that stops at the cap leaves files in dot-directories unscanned before any other file. A large generated dot-directory not in the list above, such as `.nuxt/` or `.svelte-kit/`, can still fill the cap: the scan then reports itself incomplete, and `summary.eligibleFiles` is the `--max-files` value that covers it when that is 1000000 or less.

Symlinks are followed inside the scan root. A link to a directory outside it is not followed (otherwise a repo containing `link -> $HOME` would pull the whole home directory into the scan), and each one is listed with the command to scan its target directly, so the boundary is never silent. A link to a file outside it is followed, as a dotfile manager's `pkg/.env -> ../../shared/.env` is, and each file read that way is listed with the absolute real path it was read from: under `outOfRootFileLinks` in `--json`, counted in `summary.outOfRootFiles`, and in a `read through a link out of the scan root` block in the text report. A finding in such a file is reported under the link and carries that real path, under `realPath` in `--json` and on a `Links to:` line in the text report and in `scan --explain`, and the `Fix:` of one in a `.env` file imports the file the link leads to. Neither list affects the exit code; a finding in a linked file does, as any finding does.

When the scan reads one file by more than one path in the scanned directory, through a symlink, a credential in it is one finding. The finding is reported under the path with no symlink in it when the scan found it by that path too, and the other paths it was found by are listed in code-point order: under `aliases` in `--json`, and on an `Also linked as:` line in the text report, which names the first three and counts the rest. It keeps the severity, confidence and fix of the path ranked first, `critical` before `high` and then the higher confidence, so with `.env -> scripts/env.sh` it is reported as `critical` on `scripts/env.sh`, as a credential in `.env` is. When a link path ranked above the path reported, `scan --explain` names it on the `Path:` line, whose score is that path's, and `Verify:` scans it: with `config.yaml -> scripts/app.sh`, the finding on `scripts/app.sh` reads `Path: env or config file (1.00) for config.yaml` and `Verify: npx secretless-ai scan config.yaml`, which reports it on `scripts/app.sh` as `critical` with the same confidence. A path whose match scored below `--min-confidence` is one of the paths the scan found it by as well, so with `--min-confidence 0.86`, which the `scripts/app.sh` match is under, the finding is still reported on `scripts/app.sh` with `config.yaml` under `aliases`. Under `--min-confidence 0.9`, which hides it, `summary.confidenceSuppressed` is 1: a credential is counted once, not once per path that leads to it. A `.secretlessignore` rule is matched against the path the scan reads, so with `src/app.ts` in it and `.alias -> src`, the scan reads that file only as `.alias/app.ts` and reports the finding there.

A key or config file in a checkout under `.worktrees/` is scanned like the same file in the main tree, so a credential in both is one finding for each file. In `--json`, the finding in `<dir>/.worktrees/<name>/<path>` carries `duplicateOf`, the path of the finding in `<dir>/<path>`, when the two files hold the same bytes and that finding has the same line and pattern. No finding is left out: `summary.total`, `critical` and `high` count every one of them, the exit code is the same, and `summary.distinct` is `total` less the findings that carry `duplicateOf`. A finding that is only in a worktree, or in a worktree file that differs from the main one, does not carry it. The text report is unchanged, and so are the results of `--format sarif`, whose run carries the same summary.

## A flag never widens scope

A command line the tool cannot bind is refused with exit 2 before anything runs, rather than partly ignored. That covers an unrecognised flag, a flag given a value it cannot use, and a value-taking flag given no value at all. `--only=NAME`, `--path=DIR` and every other `--flag=value` spelling binds the same way as the spaced form.

`scan`, `scan-staged` and `scan-history` refuse an unrecognised flag rather than warning and continuing, because their output is the answer: a typo in a coverage flag used to produce `No hardcoded credentials found.` at exit 0 over a narrower scan than the one you asked for. `feedback`, `diff` and `mcp-status` still warn, since they report no verdict.

`scan-staged`, and so the pre-commit hook, does not scan a staged file git cannot print, a staged file over 5 MB, or a line over 4096 characters. It names each one and exits 1, since nothing is known about content it did not read. `--allow-skipped` keeps the report and lets the commit through when nothing else was found: a secret found in what was scanned still exits 1. A staged submodule has no content and is not reported. A file whose name git prints in quotes, as it does a name with a non-ASCII character, is read like any other.

`--json` is implemented by `scan`, `status`, `inventory`, `secret list` and `secret show`. Passing it to any other command exits 2 and names the commands that implement it, rather than printing human text and exiting 0. The caller of `--json` is a machine, and a machine reading exit 0 beside prose cannot tell it was ignored.

Exit codes: `0` clean, `1` credentials found (or an incomplete scan, or a `scan`, `status` or `verify` target that is missing or cannot be opened, or a `clean --path` that is missing, cannot be opened, or is a file other than a `.jsonl` or `.md` transcript, or an `init` that left a tool not configured, or a `verify` that found no API key in the environment to check), `2` the command line was refused and nothing ran, such as an unknown command or subcommand, a command given none of the arguments it needs, an argument `clean`, `doctor` or `init` does not take, a backend type, `backend purge` prefix or cache duration it does not take, a `rules test` pattern it does not take, one backend given to `migrate` as both `--from` and `--to`, or a flag it could not bind. Gate CI on `2` separately: it means the tool did not answer the question, not that the answer was clean.

```bash
npx secretless-ai clean --dry-run --path ./transcripts   # reports findings without redacting
```

`--path` takes a directory, which is walked for `.jsonl` transcripts and `session-memory/summary.md` files, or one `.jsonl` or `.md` file. Any other target reads nothing: a path that is not there prints `Error: <path> was not found. Nothing was read.`, and a file such as `transcript.log` prints `Error: <path> is not a transcript (.jsonl or .md). Nothing was read.`, each at exit 1. A directory holding no transcript prints `Scanned: 0 files — nothing to report.` rather than calling it clean. A dry run that finds a credential names its file and line and counts it on the `Found:` line.

Finding a credential does not set the exit of a dry run, so the exit is not a verdict on the transcripts. It is 1 when a transcript file or directory could not be opened or a symbolic link was not followed, each listed under `Not read:`. It can also be 1 when a credential was found and the stored secrets could not be read to compare it with, which a `Not checked:` line says each time. The exit, and the lines beside that one, turn on whether `~/.secretless-ai/config.json` defines a profile:

- No profile defined, and the file names a backend this version does not implement: exit 1, and a `Fix:` line under `Not checked:` gives `secretless-ai backend set local`.
- No profile defined, and the store could not be read for another reason, such as a local store that cannot be decrypted: exit 0. Only the `Not checked:` line and the `Reason:` line under it tell a script that the comparison was not made.
- A profile defined, and the configured store or a profile's store could not be read, for either reason above or because this version cannot use the profile: exit 1, and a `Not compared:` line on standard error names each such store. There is no `Fix:` line here, even when the file names a backend this version does not implement: the `Reason:` line names that backend, and the `Verify:` line under it gives `secretless-ai secret list --profile NAME`.

A profile is defined when the `profiles` key of that file holds an entry, whether or not this version can use it, or holds something other than an object or `null`, such as a list; an empty object and `null` define none.

The stored secrets are read only when a credential was found, so a dry run that finds none prints no `Not checked:` line, whatever state the store is in. In every other case a dry run of a target it reads exits 0, with a credential found or with none.

Exit 0 does not say that every line was read: a line longer than 51,200 characters is not scanned, without changing the exit, so the `Found:` count is of the lines that were read. `Not read:` gives the number of such lines and the number of files that hold them. It then lists at most ten of those files, each with at most ten of its line numbers: `… and N more` at the end of a file's line numbers, and `… and N more files` under the tenth file, count what is not listed.

More is left unread without changing the exit, and no line of the output says so: a line of a `.jsonl` file that is not valid JSON is not scanned and is not listed. Only the string values of a JSON line are scanned, so the name of a field is not scanned and is not listed, and the value of a metadata field such as `uuid`, `signature` or `hash` is not scanned and is not listed (the names are `SKIP_KEYS` in [`src/transcript.ts`](https://github.com/opena2a-org/secretless-ai/blob/main/src/transcript.ts)). In a directory that is walked, a directory named `tool-results` is not entered and is not listed, and a file that is neither a `.jsonl` transcript nor a `session-memory/summary.md` is not opened and is not listed. When a transcript was read, no credential was found and `Not read:` lists nothing, the run prints `No credentials found. Transcripts are clean.` over all of these.

The output does not show a script everything the `Found:` count leaves out: the `Not read:` lines are for lines over that length, for files and directories that could not be opened and for symbolic links that were not followed, and for nothing in the paragraph above.

Mistype that flag as `--dryrun` and `clean` does not run. It exits 2 and prints:

```
  Unknown option: --dryrun (did you mean --dry-run?)
  `clean` was not run. Nothing was changed.
  Supported: --dry-run, --help, --last, --path <value>
  Run `secretless-ai clean --help` for usage.
```

```bash
npx secretless-ai scan --json | jq '.summary'
# { "total": 0, "critical": 0, "high": 0, "placeholdersSuppressed": 0,
#   "minConfidence": 0, "confidenceSuppressed": 0, "truncated": false, "maxFiles": 5000, "eligibleFiles": 0,
#   "walkBudgetExceeded": false, "unreadable": 0, "outOfRoot": 0, "outOfRootFiles": 0, "oversize": 0,
#   "ignoreFileExcluded": 0, "skippedUnsupported": 0, "notEntered": 0, "unscannedConfig": 0,
#   "distinct": 0 }
```

`scan --format sarif` writes the same findings as SARIF 2.1.0, for `github/codeql-action/upload-sarif` and the editors that read SARIF. Each finding is one result: `ruleId` is its `patternId`, `locations[0].physicalLocation` carries its file and line, and `message.text` carries its pattern name and fix; the preview line is not in the document. Each pattern id is one rule, and a rule carries the highest severity of its findings in the scan: `security-severity` `9.0` when one of them is `critical`, and `7.0` when all are `high`, the bands GitHub code scanning shows as Critical and High. Code scanning reads the band from the rule, so a `high` finding of a pattern also found at `critical` in the same scan, such as one key in `.env` and in `client.js`, is shown as Critical; the finding's own severity is its result's `properties.severity`. Every result is level `error`, as every finding sets exit 1. The `summary` above is on the run as `runs[0].properties.summary`, so `truncated` and `unreadable` are in the document, and the exit code is the one `--json` gives. Under `--check-validity` each result carries the finding's `validity` as `properties.validity`: its `state` and `detail`, the `host` when a request was sent, and the `status` when the host answered, the same object `--json` gives under `validity`. A path under the scanned directory is relative to it, with `%SRCROOT%` in `originalUriBaseIds` naming the directory; a home-directory file such as `~/.claude/CLAUDE.md` is an absolute `file:` URI. `--format json` is `--json`. A format the tool does not write, and `--json` beside `--format sarif`, are refused with exit 2 before anything runs. [Scan in CI](#scan-in-ci) shows the upload step.

## Scan in CI

`scan` exits 1 when it finds a credential, so a step that runs it fails the job. `scan --format sarif` writes the same findings as SARIF:

```bash
npx secretless-ai scan --format sarif > secretless.sarif
```

[`github/codeql-action/upload-sarif`](https://github.com/github/codeql-action) sends that file to the repository's Security tab under Code scanning alerts:

```yaml
name: secretless
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npx secretless-ai scan --format sarif > secretless.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: secretless.sarif
```

Each alert carries the file and line, the pattern id as its rule, and the fix. `if: always()` runs the upload after the scan step has failed on a finding.
