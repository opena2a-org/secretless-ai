# Design: an always-on agent session gets its named secrets with no person present

This page is a design. Nothing it proposes is built. It was written on 30 December 2026 against version 0.23.1, commit `8a34e36`. It says "today" only of code and documents that were read for it, each with its file and line.

How commands are written here: a command with the program name, such as `secretless-ai warm`, runs today. A command this page proposes is written without the program name, such as `broker allow`, and a sample line that holds one writes `<cli>` where the program name will stand. A test holds every command a page writes with the program name against the built tool (`src/docs-commands.test.ts:341`), and a proposed command would fail it, as it should.

## The case

An agent session runs day and night in a terminal multiplexer on a Mac. The owner is away. The session's shell is not the session at the Mac's screen, so the login keychain refuses it.

In that shell, `run --only NAME -- /bin/sh -c 'test -n "$NAME"'` stops with the keychain refusal. `status` says `Biometric session not initialized` and `Broker daemon not installed`. No line names a way that works with nobody at the keyboard.

The rules for any answer:

- Never a way that needs the owner's password typed into the agent's shell.
- Never a way that moves or copies every secret.
- No value is written to a new place on disk. No new dependency.
- No existing refusal is weakened. `secret get`, `env` and the guard hook behave as today.

## What the code does today

Each decision below rests on these facts.

| # | Fact | Where |
|---|------|-------|
| T1 | `run --only` reads every stored secret, then filters. `runWithSecrets` calls `loadScoped`, which resolves the whole `secret` prefix and keeps the names after `--only`. On the macOS Keychain, with nothing in the cache, that is a `find-generic-password -w` for each stored entry. | `src/run.ts:50`, `src/secret-store.ts:314`, `src/secret-store.ts:316-325`, `src/backends/keychain-macos.ts:613-635` |
| T2 | A keychain that cannot show its dialog answers status 36. The read throws `KeychainInteractionRefusedError`, and one function builds the text under it. That text names two ways out: `security unlock-keychain` and `backend set local`. It names neither `warm` nor the broker. | `src/backends/keychain-macos.ts:813-825`, `src/backends/keychain-refusal.ts:118-137` |
| T3 | The first line says "signed in over SSH" only when `SSH_CONNECTION`, `SSH_TTY` or `SSH_CLIENT` is set. Otherwise it says the keychain is locked. `doctor` and `verify` ask the keychain only in that remote sign-in, so in a shell that carries none of the three they say nothing of the refusal. | `src/backends/keychain-refusal.ts:34-53`, `src/doctor.ts:601` |
| T4 | `backend set local` moves nothing. New entries go to the encrypted file, and the entries in the keychain stay there until `migrate --from keychain --to local`, which has to read them. | `src/backends/keychain-refusal.ts:133-135`, `docs/limits.md:17`, `docs/troubleshooting.md:156` |
| T5 | `warm` preloads every value under `secret` and `mcp` into one cache file per user, "shared by every shell". The file's key comes from the home path, the user name and a salt file beside it, so any process of the user can make the key. A prefix read is then answered from the cache and the keychain is not asked. That is how a `warm` at the screen serves the agent's shell today. | `src/session/warm.ts:293-359`, `src/backends/cache.ts:57`, `src/backends/cache.ts:150-162`, `src/backends/cache.ts:207-210`, `src/backends/cache.ts:296-311` |
| T6 | The cache serves only the build that wrote it: an entry carries the version and a hash of the install folder. A `warm` from one install does not serve a `run` from another. | `src/backends/cache.ts:104-118`, `src/backends/cache.ts:452-462` |
| T7 | The 8 hour cap holds the session record. `run` does not read that record: `status`, `warm` and `hook --check-only` do. The cache's life is the `cacheTtl` of the config. A run of `warm --ttl` that authenticates raises it to the TTL asked for, to 8 hours at most, and never lowers it; when this page was written the command had no such cap. A library call of `warm()` or `preloadCache` still raises it to the TTL as given. | `src/session/session-state.ts:34`, `src/session/session-state.ts:119-122`, `src/commands/core.ts:1753`, `src/session/hook.ts:80`, `src/session/warm.ts:309-314`, `src/commands/session.ts:70`, `src/backends/config.ts:292-300`, `src/backends/factory.ts:90-105` |
| T8 | `install` writes a login item that runs `broker start` at login and keeps it alive. That broker serves no stored value to `run`: `run` has no broker client, and `POST /resolve` is off until a policy file exists. | `src/session/install.ts:65-106`, `src/session/install.ts:158`, `src/run.ts:8-16`, `src/broker/daemon.ts:292-307` |
| T9 | The broker listens on a Unix socket of mode `0600` and on a loopback HTTP port. Every route needs a bearer token kept in a file of mode `0600`. Any process of the user can read that file. | `src/broker/server.ts:231-237`, `src/broker/server.ts:257-274`, `src/broker/server.ts:376-395` |
| T10 | `POST /resolve` hands the value to any caller that has the token and that a policy rule allows. The agent's id, which the rule is matched against, is a string of the request body. The read goes through the cached store, so a value it serves is also written to the cache file. | `src/broker/server.ts:578`, `src/broker/server.ts:902-921`, `src/broker/resolver.ts:24`, `src/backends/factory.ts:184-187` |
| T11 | The audit log is one signed JSON line for each decision, with fixed members: `timestamp`, `eventType`, `agentId`, `credentialName`, `policyId`, `result`, `reason`, `latencyMs`. `reason` is a code from a closed set. There is no member for a program. The signing key is a file beside the log. | `src/broker/audit.ts:269-328`, `src/broker/types.ts:160-248`, `src/broker/audit.ts:129-154` |
| T12 | `env` and `secret get --force` are refused where one of four variables an agent runtime sets is present. The check can name only the runtimes it knows. | `src/env.ts:53-75`, `src/commands/env-run.ts:71-78`, `src/commands/secrets.ts:879-887` |
| T13 | `status` prints `Biometric session not initialized` with the action `secretless-ai warm`, and `Broker daemon not installed` with the action `secretless-ai install`. Neither says where to run it. | `src/commands/core.ts:2031-2039`, `src/commands/core.ts:2100-2106` |
| T14 | Once `run` has the values it refuses one on the command line, leaves out inherited variables named after secrets that `--only` did not name, refuses a value with a null byte, and starts the child with the values in its environment. It prints no value. | `src/run.ts:86-96`, `src/run.ts:105-108`, `src/run.ts:123-136` |
| T15 | The guard hook treats `.secretless-ai/` as a folder an AI tool must not read. It acts in Claude Code sessions only. | `src/init.ts:24`, `docs/limits.md:7` |

Two of these were measured for this page on the built tool, in a temporary home with `SECRETLESS_OS_KEYCHAIN=off`:

- T7: `preloadCache` called with 30 days left `cacheTtl` at 2592000 seconds. `writeSessionState` called with the same 30 days wrote 28800. So, on that version, `secretless-ai warm --ttl 30d` at the screen let that shell read every stored value for 30 days. Now the command raises `cacheTtl` to 8 hours at most, so it does so for 8 hours, or for longer only where `cacheTtl` was longer already.
- T15: the hook that `init` writes denied `cat ~/.secretless-ai/broker.token`, `curl --unix-socket ~/.secretless-ai/broker.sock http://localhost/status`, and a `curl` that reads the token file in a command substitution. It allowed a `curl` to the HTTP port that names no file, and the broker answers that one 401 (T9).

## 1. Where the access lives

Taken: the broker as a login item in the session at the screen. It asks the keychain and releases a named value to `run` over its Unix socket.

| Way | What it gives | Why taken or not |
|-----|---------------|------------------|
| The broker as a login item, asked by `run` | One named entry at a time, read where the keychain answers, held in memory, sent over a socket only the user can open | Taken. It is the one way where the unit of access is a name. The keychain is read with an exact read of one entry (`src/backends/keychain-macos.ts:613-617`). The login item, the socket, the token and the audit log exist (T8, T9, T11). No password is typed into the agent's shell, and nothing is copied. |
| A longer or renewable warm window | Every value in the cache file for the window | Not taken. It copies every secret into a file any process of the user can read (T5). Renewing needs the keychain, which the agent's shell does not have, so only a person at the screen can renew. A longer window exists today by accident (T7), and step 2 of the build order closes it. |
| A second store for named entries | The named values copied to a store the agent's shell can open | Not taken. It writes values to a new place on disk. The encrypted file store's key is derived from the home directory and the user name (`docs/limits.md:17`), so every process of the user reads it. A value rotated with `secret set` in the keychain stays old in the copy. |

What the taken way costs: the broker must run in the session at the screen, a grant store and a caller check must be built, and `run` gains one more place to ask. The route serves the macOS Keychain only. On any other backend the commands below refuse and say so.

The new route never uses `POST /resolve`. That route trusts an id the caller writes and puts what it reads in the cache file (T10).

## 2. The grant

On this page a grant is the record the owner writes at the screen: which names, which caller, until when, and which program. The broker pages already use the word for another thing, `grant://<name>` and the grant file ([Broker terms](../use-cases/broker-terms.md#grant-grant-reference)). The two share no code. To keep them apart the commands say `allow` and the audit lines say `release`.

Default deny. With no grant the broker releases nothing and behaves as it does today.

### What the owner names

One command, run once at the screen:

`broker allow GITHUB_TOKEN,NPM_TOKEN --caller 4242 --for 7d --program /opt/homebrew/bin/npm`

- The names: one or more stored names. A name the store does not hold is refused, so a typing mistake leaves no dead grant. The check asks each entry for its attributes and never for its value, as `secret list` does (`src/backends/keychain-macos.ts:644-676`).
- `--caller <pid>`: the process the agent session runs under, such as the multiplexer's server. The command asks the system for that process's start time and stores both. A pid that is not a running process of this user is refused.
- `--for <duration>`: how long, in the forms `warm --ttl` takes (`src/backends/config.ts:307-326`). It is required. The longest is 30 days. That number is this page's choice: long enough for an owner who is away for a month, short enough that a forgotten grant ends within one. The command prints the end as a date and time and stores that.
- `--program <path>`: optional. The one program `run` may start with these names, as an absolute path to a file that exists.

The command prints the grant's id, the names, the caller's pid and program name, and the end time. `broker allowed` lists the grants in the same form. Neither prints a value, and neither reads one.

### Where a grant is kept

In the login keychain, one entry for each grant, under a key prefix of its own, `allow/`. It is written with the store call that writes a secret (`src/backends/keychain-macos.ts:569-611`). The entry holds the names, the caller's pid and start time, the end time, the program and the time it was written. It holds no value.

The reason: there is then no grant file. The keychain refuses the agent's shell for a write as it does for a read, so the same refusal that makes this case keeps the agent from writing a grant. The broker reads the entries under `allow/` from the keychain on each request and keeps no copy, so a grant that was ended is gone at the next request. The broker never writes the keychain.

`secret list`, `run` and `env` read the `secret` prefix only (`src/secret-store.ts:23`), so a grant never shows as a secret. A record too long for one keychain line is refused by the check that refuses a long value today (`src/backends/keychain-macos.ts:190-207`).

### Where the command is refused

- Where an AI agent runtime is detected, by the check `env` and `secret get --force` use (T12). It exits 1 before the keychain is opened.
- Where the keychain refuses, which is every shell this case is about. The existing refusal is printed, and nothing is written.
- Where the store in use is not the macOS Keychain.

### How a caller is told apart

A caller is a process tree: every process whose chain of parents, as the system reports it, reaches the process the grant names, with the same pid and the same start time. The start time is there so that a later process that gets the same pid does not get the grant.

Node gives a server no way to ask a Unix socket which process is at the other end, and this design adds no native code. So the broker learns it this way:

1. `run` asks the socket for a one-time word. The broker makes 16 random bytes and remembers them for that connection for a few seconds. The word works only on the connection that asked for it, so a process that sees it in the process list cannot use it.
2. `run` starts one child, the witness, whose only argument is that word. The word is not a secret.
3. `run` sends its request. The broker lists the processes with `/bin/ps` and looks for the word. Exactly one process must hold it. More than one, or none, is a refusal.
4. From the witness the broker follows parent to parent. If it reaches the grant's caller with the right start time, the request is from that tree.
5. `run` ends the witness when the answer arrives.

The parent of a process is a fact the system keeps. A process cannot give itself another parent, so a process outside the tree cannot show a witness inside it.

When `--program` is set, `run` resolves the command it is about to start to an absolute path, sends that path, and starts exactly that path. The broker refuses a path that is not the grant's.

### What is not separated

Said plainly, because a grant is not a wall between two processes of one user:

- Everything the agent starts is inside the tree. A script the agent runs is the caller.
- A process of the same user outside the tree can get inside it: it can type into the multiplexer, or write a file the agent's shell runs.
- A caller that speaks to the socket itself, and not through `run`, gets the granted values in its own hands. It can print them. The `--program` check holds only a caller that uses `run` as shipped.
- A process of the same user can change the program files the login item runs, where the package sits in a folder the user can write. The next start of the broker then runs that code in the session at the screen.
- The token file and the socket are open to every process of the user (T9).
- An agent that runs in the session at the screen, where the keychain answers, needs no grant. It reads through `run` as today.

What a grant does hold: which names, until when, and a record of each release. A value outside the grant stays in the keychain, where that shell cannot read it. Compare the two ways the refusal names today. `security unlock-keychain` in the agent's shell opens every keychain entry to every process of that shell's session. `warm` puts every stored value in the cache file.

## 3. What `run --only` does

Only `run` with `--only` asks the broker. `run` with no `--only` wants every stored secret, and no grant covers that. `secret get`, `secret list`, `secret set` and `env` never ask it. They keep the refusal of today.

`run` asks only after the keychain has refused (T2). In a shell where the keychain answers, nothing changes.

| Case | What happens | Exit |
|------|--------------|------|
| The keychain refuses, and a grant of this caller covers every name after `--only` | The broker reads each named entry by an exact read with the value cache off, as a `source` backend is built (`src/backends/factory.ts:90`). `run` takes from the answer only the names it asked for and goes on as in T14: the values reach the child's environment and nowhere else. Nothing is printed. The refusal for a value on the command line stays as it is (`src/run.ts:86-96`). | The child's own |
| The keychain refuses, the broker answers, and no grant of this caller covers at least one name | Nothing is released, not even the covered names. The child is not started. One line names the command that grants it. The line does not say whether the name is stored. | 1 |
| A grant covers the name and the keychain holds no such entry | The message of today for a name that is not stored (`src/secret-store.ts:452-487`). | 1 |
| The keychain refuses and nothing is set up: no broker answers, or the broker's own session cannot read the keychain | The refusal text of today, with this route named beside the two it names. | 1 |
| `run` with no `--only` | The refusal text of today, with the same added lines. | 1 |

The one line, when no grant covers a name:

```
secretless: no grant covers NPM_TOKEN for this session (caller 4242, tmux). At this Mac's screen:  <cli> broker allow NPM_TOKEN --caller 4242 --for 7d
```

The pid is the oldest parent of the asking tree that is not the system's first process. The broker finds it while it looks for a grant, so the owner does not have to. The owner may name a nearer parent to make the grant narrower.

The refusal text when nothing is set up keeps every line of today and gains these under the `Or:` lines:

```
  Or, for a session no person attends: at this Mac's screen, run
           secretless-ai install
           Then run this command again here. It prints the one line that
           grants this session the names after --only, and no others.
```

`run` waits a bounded time for the broker. When the socket file is there and nothing answers, it says the broker is not running and exits 1. It never falls back to another way.

## 4. The record

Each release and each refusal is one line of the broker's audit log, `~/.secretless-ai/broker-audit.log`, written by the logger that signs every line today (T11). A request for three names writes three lines.

| What the task asks for | Member | What it holds |
|------------------------|--------|---------------|
| Time | `timestamp` | As today. |
| Secret name | `credentialName` | The name, when a grant or the store's name list holds it. Any other text a caller sent is written as `unparsed:<length>`, the rule the log follows today ([Audit log](../use-cases/run-broker.md#audit-log)). |
| Caller | `agentId` | `caller-<pid>` for the process the decision rests on: the grant's caller for a release, the oldest parent for a refusal. `unknown` when no witness was found. |
| Program | `program` | New and optional. The path `run` sent, when it is the path of a grant of this caller. Any other text is written as `unparsed:<length>`. Absent when none was sent. |
| Decision | `result`, `reason` | `allowed` or `denied`, and a code from the closed set. |

`eventType` is `release` and `policyId` is the grant's id. The new codes: `release-allowed`, `release-no-grant`, `release-grant-ended`, `release-caller-not-found`, `release-program-not-granted`, `release-not-stored`, `release-keychain-refused` and `release-not-on-socket`.

Never a value. The code that writes the line is handed names and codes and is never handed the value. A test plants a value made at run time and searches the log for it.

What the record does not prove: the signing key is a file beside the log, so a process of the same user can sign lines of its own (`src/broker/audit.ts:16-20`).

## 5. Ending it

- At once: `broker revoke <id>` at the screen deletes the grant's keychain entry. `broker revoke --all` deletes every one. The broker reads the keychain on each request, so the next request is refused. The command is refused where `broker allow` is refused.
- By itself: on each request the broker compares the grant's end time with its clock. Past it, the answer is a refusal with `release-grant-ended`. The entry is deleted the next time `broker allow`, `broker allowed` or `broker revoke` runs at the screen.
- What ending does not do: a child that already started keeps the value in its environment until it exits. To stop a value now, rotate it at its provider.

A restart of the Mac:

- Every process ends, the agent session and its multiplexer among them. A grant names a pid and a start time, so no process after the restart can match it. Every grant is dead, whatever its end time.
- The broker is a login item. It starts when the owner signs in at the screen, and not before.
- So after a restart the owner signs in, starts the agent session, and writes one grant for it. The setup is once for the life of an agent session.

A restart of the broker alone changes nothing: the grants are in the keychain, and the login item is kept alive (`src/session/install.ts:87-90`).

## 6. What `status`, `doctor` and the assistant page say

`status`, in a shell where the keychain is the store and refuses, prints one row for the case, and the two rows of T13 say that their actions are run at this Mac's screen:

```
  ⚠ The keychain refuses this shell. With nobody at the keyboard, the way is a grant written at this Mac's screen
    → <cli> broker allow NAME --caller 4242 --for 7d
```

A long row prints its action on a line of its own, as rows do today (`src/commands/core.ts:2222-2233`).

With a grant, it asks the broker which names this caller holds and prints names and the end time, never a value:

```
  ✓ Granted to this session until 2027-01-06 09:00: GITHUB_TOKEN, NPM_TOKEN
```

To know that the keychain refuses, `status` asks the question `doctor` asks today, `security show-keychain-info`, which unlocks nothing (`src/doctor.ts:623-641`).

`doctor` asks that question whenever the store is the keychain, and no longer only in a remote sign-in (T3). Its finding keeps its `Fix:` and adds the same line as the `status` row.

`broker status` gains one row, `Keychain: answers` or `Keychain: refuses this session`. It is how the owner sees that the login item was loaded in a session that cannot read the keychain.

`docs/llm-instructions.md` gains one rule under "Rules for an assistant":

> When `run --only` stops with `User interaction is not allowed` in a session no person attends, do not ask for the login password and do not run `backend set local`. Tell the person to run the `broker allow` line the refusal printed, at the Mac's screen.

## 7. Threats

| Threat | What holds it | What does not |
|--------|---------------|---------------|
| Another process of the same user asks the socket | The route is served on the socket only, never on the HTTP port. The request needs the token. The witness must sit under a grant's caller, so a process outside the tree is refused and the refusal is recorded. In Claude Code the guard hook denies a command that reads the token file or names the socket (T15). | A process inside the tree, or one that gets inside it, is the caller. See "What is not separated". |
| The agent asks for a name outside its grant | Default deny, decided in the broker for each name. Nothing is read from the keychain for a refused request. The answer does not say whether the name is stored. One line of the log records it. | Nothing known. |
| The agent runs `env` or a printing program under `run` | `--program` in the grant: `run` as shipped starts only that path. In Claude Code the guard hook refuses the shapes that print the environment (`src/guard-env-print.test.ts`). | `run` hands the value to the process it starts and does not filter what that process prints (`docs/limits.md:15`). A grant with no `--program` leaves this as it is today, for the granted names only. |
| A grant file edited by the agent | There is no grant file. Grants are keychain entries, and the keychain refuses that shell. The key index beside the store is a file (`src/backends/keychain-macos.ts:827-835`): a name added to it points at no entry, and a name removed from it hides a grant, which is a refusal. | An agent in a session where the keychain answers can write a grant if it removes the variable T12 reads. Step 10 asks for the owner's presence. |
| A stale socket | The broker removes a socket file nothing listens on when it starts (`src/broker/server.ts:241-249`). `run` checks that the socket is a socket owned by this user with mode `0600`, waits a bounded time, and exits 1 when nothing answers. From an answer it takes only the names it asked for, so a false broker can feed a wrong value to the child and cannot learn a real one: a request holds names and no value. | A process of the same user can listen at that path while the broker is down. `run` cannot tell it from the broker, because the token is a file that process can read. |
| The cache file read directly | The route writes nothing to the cache: the broker reads with the cache off, and a test looks for the file after a release. Step 2 caps the cache life `warm` writes. | A `warm` at the screen still puts every value in the cache for its window, and that shell can read it (T5). Step 1 puts that cost in the refusal text. |

## 8. Build order

Smallest first. Each step ships alone and says only what is true once it ships.

| Step | What | Files | Test |
|------|------|-------|------|
| 1 | The refusal text and the documents tell the case as it is before any route exists. `keychainRefusalAdvice` gains lines that name `secretless-ai warm --ttl 8h` run at the Mac's screen and say what it costs: every stored value, for the window, from the same install (T5, T6). The pages say the same, and `docs/limits.md` gains the limit. | `src/backends/keychain-refusal.ts`, `docs/troubleshooting.md`, `docs/limits.md`, `docs/llm-instructions.md` | A unit test holds the new lines, that they hold the word "every", and that the two ways of today are unchanged. The tests that hold the pages to the built tool pass. |
| 2 | `warm` caps the cache life it writes at the session cap (T7). | `src/session/warm.ts` | `preloadCache` with 30 days leaves `cacheTtl` at 28800 or less. With 5 minutes it leaves 300. |
| 3 | `doctor` and `status` tell the case in any shell where the keychain refuses, with or without an SSH variable, and the rows of T13 say "at this Mac's screen". | `src/doctor.ts`, `src/commands/core.ts`, `docs/use-cases/run-doctor.md` | With a stand-in for `security` that answers 36 and no SSH variable set, `doctor` prints the finding and `status` prints the row. With one that answers 0, neither does. |
| 4 | `broker status` says whether the broker's own session reads the keychain. | `src/broker/server.ts`, `src/broker/types.ts`, `src/commands/broker.ts` | A server test with the probe stubbed both ways. A capture from a Mac with the screen locked, kept under `docs/captures/`. |
| 5 | `broker allow`, `broker allowed` and `broker revoke` write, list and delete grant entries. Nothing reads them yet. | `src/broker/allow.ts` (new), `src/commands/broker.ts`, `src/argv.ts`, `src/command-help.ts` | With a recorder in place of `security`: one entry is written and it holds no value; with an agent runtime variable set the command exits 1 and starts no child; a name that is not stored is refused; `--for 31d` is refused; `revoke` deletes the entry. |
| 6 | The caller check: the one-time word, the reader of `/bin/ps`, and the walk from the witness to the caller. | `src/broker/caller.ts` (new) | Against a made-up process table: inside the tree matches; outside does not; the same pid with another start time does not; two processes with the word are refused; a chain longer than the bound is refused. |
| 7 | The release route, on the socket only: token, caller check, grant, exact read with the cache off, one audit line for each name. | `src/broker/server.ts`, `src/broker/types.ts`, `docs/use-cases/run-broker.md` | The HTTP port answers 404. No grant: 403, `release-no-grant`, and the recorder shows no read of a value. Covered: the values, and one line each. Ended: 403. A word sent on another connection than the one that asked for it is refused. After a release the cache file does not exist. A value made at run time is in no line of the log. |
| 8 | `run --only` asks the route after the keychain refuses. | `src/run.ts`, `src/commands/env-run.ts` | With `security` answering 36 and a broker started by the test: the child has the value in its environment and the output of `run` holds no part of it; a value on the command line is still refused; one name not covered exits 1 with one line and starts no child; with no broker the text of today is printed; `run` with no `--only`, `secret get` and `env` print what they print today. |
| 9 | The texts name the route: the refusal lines of section 3, the rows of section 6, the rule for assistants, and a use-case page with the real output of each step. | `src/backends/keychain-refusal.ts`, `src/commands/core.ts`, `src/doctor.ts`, `docs/llm-instructions.md`, `docs/use-cases/` | The tests that hold each page's sample output and commands to the built tool. |
| 10 | `broker allow` asks for the owner's presence with the system's own window before it writes: a finger, or the login password typed into that window at the screen. | `src/session/touchid.ts`, `src/broker/allow.ts` | With the helper stubbed to refuse, nothing is written and the exit is 1. Where the helper cannot be built, the command says that presence was not checked. |

## Not measured

- The case itself was not rebuilt for this page. The checks here run with `SECRETLESS_OS_KEYCHAIN=off`, and no real keychain was read.
- That the login item reads the keychain with no dialog while the screen is locked, and which session `launchctl load` puts it in when `install` is run from the agent's shell. Step 4 does not rest on a guess: the broker asks the keychain and reports the answer.
- `/bin/ps`. The place this page was written in refuses to start it, so the form of its output and its cost were not checked. An agent's shell may refuse it too. The design needs it only in the broker.
- The cost of reading the `allow/` entries on each request. Each is one `security` child.
