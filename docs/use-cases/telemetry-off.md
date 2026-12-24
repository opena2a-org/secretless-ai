# Run with telemetry off

**Time:** 2 minutes
**Prerequisites:** Node.js 20.19+, `secretless-ai`

Secretless sends anonymous usage data unless something turns it off. This page answers one question: how do I make sure secretless-ai sends nothing, and how do I check it. The README's [Telemetry](../../README.md#telemetry) section lists what an event holds.

There are three ways to turn it off: a variable for one run, a stored setting for every run, and CI or a test runner, which needs no setting. `npx secretless-ai telemetry status` shows which one is in effect.

Every output on this page was captured from the built tool in a temporary home directory, with telemetry off for every run. Your `config:` path will differ when `XDG_CONFIG_HOME` is set: the file is then `$XDG_CONFIG_HOME/opena2a/telemetry.json`.

## Off for one run: OPENA2A_TELEMETRY=off or DO_NOT_TRACK

Put either variable in front of the command:

```bash
OPENA2A_TELEMETRY=off npx secretless-ai scan
DO_NOT_TRACK=1 npx secretless-ai scan
```

Or export it once, and every command in that shell runs with telemetry off:

```bash
export DO_NOT_TRACK=1
```

`OPENA2A_TELEMETRY` turns telemetry off when it is `off`, `0`, `false` or `no`, in any letter case (`OFF`, `No`).

`DO_NOT_TRACK` turns telemetry off when it is set to anything other than an empty string, `0` or `false`. Spaces around the value are ignored and the letter case does not matter, so `1`, `true`, `yes` and any other word count as set, and `DO_NOT_TRACK=`, `DO_NOT_TRACK=0`, `DO_NOT_TRACK=FALSE` and `DO_NOT_TRACK=" 0 "` do not. This is the [Console Do Not Track](https://consoledonottrack.com) variable.

Check it with `OPENA2A_TELEMETRY=off npx secretless-ai telemetry status`:

```
secretless-ai telemetry
  state:       off
  install_id:  none (one is created on the first run with telemetry on)
  config:      ~/.config/opena2a/telemetry.json
  policy:      https://opena2a.org/telemetry

  toggle: unset OPENA2A_TELEMETRY

  Off for this run: OPENA2A_TELEMETRY is set to turn it off. Unset OPENA2A_TELEMETRY to turn it on.
```

And with `DO_NOT_TRACK=1 npx secretless-ai telemetry status`:

```
secretless-ai telemetry
  state:       off
  install_id:  none (one is created on the first run with telemetry on)
  config:      ~/.config/opena2a/telemetry.json
  policy:      https://opena2a.org/telemetry

  toggle: unset DO_NOT_TRACK

  Off for this run: DO_NOT_TRACK is set to turn it off. Unset DO_NOT_TRACK to turn it on.
```

With both set, the last line names both: `Off for this run: OPENA2A_TELEMETRY and DO_NOT_TRACK are set to turn it off.` When the last line does not name `DO_NOT_TRACK`, its value is one that counts as unset.

## Off for every run: telemetry off

```bash
npx secretless-ai telemetry off
```

The tool printed:

```
Telemetry disabled for secretless-ai.
  state:       off
  install_id:  none (one is created on the first run with telemetry on)
  config:      ~/.config/opena2a/telemetry.json
  policy:      https://opena2a.org/telemetry
```

The setting is stored in the file on the `config:` line and holds for every later run by this user, with no variable set. The `telemetry` command itself never sends a usage event, so running it is safe before the setting is stored.

Check it with `npx secretless-ai telemetry status`, no variable set:

```
secretless-ai telemetry
  state:       off
  install_id:  none (one is created on the first run with telemetry on)
  config:      ~/.config/opena2a/telemetry.json
  policy:      https://opena2a.org/telemetry

  toggle: 'secretless-ai telemetry on'
```

There is no `Off for this run:` line: the stored setting is what turns it off, and the `toggle:` line names the command that turns it back on.

## Off in CI or a test runner, with no setting

Nothing is sent while `CI`, a CI service's own variable (`GITHUB_ACTIONS`, `GITLAB_CI`, `JENKINS_URL`, `TF_BUILD` and others) or a test runner's variable (`VITEST`, `JEST_WORKER_ID`, `NODE_TEST_CONTEXT`) is set. Most CI services set `CI` already, so a pipeline needs no step of its own. The full list is `AUTOMATED_RUN_VARIABLES` in [src/telemetry-gate.ts](../../src/telemetry-gate.ts).

A variable counts as unset when it is empty, `false` or `0`, in any letter case, spaces ignored: `CI=false` and `CI=` leave telemetry as the stored setting or the per-run variables have it.

Check it with `CI=true npx secretless-ai telemetry status`:

```
secretless-ai telemetry
  state:       off
  install_id:  none (one is created on the first run with telemetry on)
  config:      ~/.config/opena2a/telemetry.json
  policy:      https://opena2a.org/telemetry

  Off for this run: CI is set, and no usage event is sent from CI or a test runner.
```

The last line names the variable it found, for example with `GITHUB_ACTIONS=true`:

```
  Off for this run: GITHUB_ACTIONS is set, and no usage event is sent from CI or a test runner.
```

There is no `toggle:` line: nothing set on the command line turns telemetry on in CI or a test runner.

With `CI=false` and a stored `telemetry off`, `npx secretless-ai telemetry status` printed the output of the section above, with no `Off for this run:` line: `CI=false` did not count, and the stored setting is what kept telemetry off.

## How to check

Run `npx secretless-ai telemetry status` with the same variables the real command runs with. Telemetry is off when it reports `state: off`, the second line of the output:

```
  state:       off
```

What turns it off is the last line of the output:

| You set | Last line |
| --- | --- |
| `OPENA2A_TELEMETRY=off` | `Off for this run: OPENA2A_TELEMETRY is set to turn it off. ...` |
| `DO_NOT_TRACK=1` | `Off for this run: DO_NOT_TRACK is set to turn it off. ...` |
| `telemetry off`, no variable | `toggle: 'secretless-ai telemetry on'` |
| `CI`, a CI service's variable or a test runner's | `Off for this run: <variable> is set, and no usage event is sent from CI or a test runner.` |

`state: on` means a command run with the same variables can send a usage event. Set one of the variables above for that run, or run `npx secretless-ai telemetry off`.

## What is written to disk while telemetry is off

The setting file is `~/.config/opena2a/telemetry.json`, or `$XDG_CONFIG_HOME/opena2a/telemetry.json` when that variable is set.

While telemetry is off, Secretless writes no `install_id` to it. A `telemetry status` run with only `OPENA2A_TELEMETRY=off`, `DO_NOT_TRACK=1` or `CI=true` set, in a home with no setting file, left no file behind. After `telemetry off`, the file holds the setting alone:

```
{
  "enabled": false
}
```

An `install_id` an earlier run stored is removed on the next run with telemetry off, and the stored on or off setting is kept. A file that held `"enabled": true` and an `installId` held this after one `OPENA2A_TELEMETRY=off npx secretless-ai telemetry status`:

```
{
  "enabled": true
}
```

The next run with telemetry on creates an `install_id` again.
