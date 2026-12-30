# Grants checked against AIM: what a deny means when AIM is down or does not know the agent

**Time:** 5 minutes
**Prerequisites:** a broker that serves grants ([Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential)) and an AIM server URL

You turned AIM on, and now every grant is refused. This page says why, how to recognise each case in your terminal and audit log, and what fixes it. The refusal is deliberate.

## What it means, and how AIM is configured

When you start the broker with `--aim-url`, every grant is checked against AIM before the policy is evaluated. After the agent's credential verifies, the broker asks AIM for the agent (`GET <aim-url>/api/v1/agents/<agent id>`). The grant goes on only when AIM answers that it knows the agent and reports it as verified: the answer names the agent in `id` and its `status` is `verified`. Any other status (`pending`, `suspended`, `revoked`), an answer with no status, or a status that is not text, is an agent not verified. Without `--aim-url` the step is skipped. The order of the checks is in [Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential).

Both settings are options of `broker start`:

| Option | What it does |
|--------|--------------|
| `--aim-url <url>` | The AIM server. Setting it turns the check on. |
| `--aim-token` | Bearer token for AIM. Prefer env SECRETLESS_AIM_TOKEN, so the value is not in `ps` or shell history. |

The setup, with the token kept out of the command line, is under [AIM-connected mode](run-broker.md#aim-connected-mode). To see the state, run `npx secretless-ai broker status`. Its `AIM:` row reads `not configured`, `configured (reachable)` or `configured (unreachable)`.

Each lookup times out after 5 seconds. A found agent is cached for 60 seconds. A failed lookup is never cached, so the next grant asks AIM again.

## Case 1: AIM is configured but cannot be reached

"Cannot be reached" covers every case where AIM gives no usable answer: no connection, a timeout, a 5xx, a 4xx other than 404 (a 401 from a missing or bad token is the usual one), a body over 1 MB, a body that repeats a member, or a body that does not name the agent in `id`.

**What you see.** Start the broker with `--aim-url` at an address AIM does not answer on. `broker start` prints the state, then a note under it:

```
  AIM:          configured (unreachable) — http://127.0.0.1:19999
                Grants are denied until AIM answers.
```

These two lines are **quoted from the source, not captured**: `formatAimStatus` and `AIM_UNREACHABLE_NOTE` in `src/commands/broker.ts`. The broker could not be started in the sandbox this page was written in, because it refused to open the broker's unix socket (`listen EPERM`). So no run of the broker was captured, for this case or the next. Compare your own start screen with these lines.

At the same time the audit log, `~/.secretless-ai/broker-audit.log`, gets an `aim_unreachable` event with the reason `aim-unreachable`. If AIM answered with a 4xx, an `aim_auth_error` event with a reason such as `aim-unauthorized` or `aim-forbidden` is written for each such answer. Every refused grant then adds a `grant` event with the result `denied` and the reason **`aim-lookup-unavailable`**.

**What the agent sees.** The same answer as for every denial, with no mention of AIM:

```
HTTP 403
{"error":"denied"}
```

This is quoted from `src/broker/daemon-grant.test.ts`, which asserts it for a configured AIM on a port nothing listens on, along with no token exchange and no downstream call. It is not captured from a run here.

**The step that fixes it.**

1. Run `npx secretless-ai broker status` and read the `AIM:` row.
2. If it says `configured (unreachable)`, check the `--aim-url` value and that this machine can reach it.
3. If AIM is up and a 401 is the reason (an `aim_auth_error` with `aim-unauthorized` in the audit log), correct the token. Set `SECRETLESS_AIM_TOKEN` again as [AIM-connected mode](run-broker.md#aim-connected-mode) shows.
4. The broker probes AIM once, at start, but looks AIM up again on every grant. When AIM answers again, grants go on without a restart. The start-up `AIM:` row only shows the state at start, so restart the broker to refresh it.

## Case 2: AIM is reachable but does not know the agent

**What you see.** `broker status` shows `configured (reachable)`. AIM answered 404 for the agent's id. The audit log holds an `aim_auth_error` event with the reason `aim-not-found`, and the refused grant's `grant` event has the reason **`aim-agent-unknown`**.

**What the agent sees.** The same body as in case 1:

```
HTTP 403
{"error":"denied"}
```

Quoted from `src/broker/daemon-grant.test.ts`, not captured. The agent cannot tell this case from case 1, from a policy denial or from a bad credential. Only the audit log tells them apart.

A related reason: AIM knows the agent but does not report it as verified, because the `status` in its answer is not `verified`. The grant is denied with the reason `aim-agent-unverified`, and the fix is the same kind: the agent's status in AIM.

**The step that fixes it.** Register the agent in AIM, and check that the id the broker looks up is the one AIM holds. The broker looks up the agent id from the verified credential, not the id the agent sends in its request. Then send the grant again. A 404 is not cached, so the change takes effect on the next grant.

## The deny is deliberate

The broker does not fall back to allowing a grant when AIM is down. With AIM configured, a grant that AIM cannot vouch for is refused, whether the cause is an outage, a bad token or an unregistered agent. A fall-back would turn an AIM outage, or an attacker who can make AIM fail, into a way to skip the identity check you turned on. The refusal is the same as any other grant step that cannot decide.

If you want grants to go on while AIM is down, the way is to start the broker without `--aim-url`. That removes the AIM check for every agent, so do it as a decision, not as a workaround.

`/resolve` is not changed by this rule: it decides as with no identity, as [Run the broker](run-broker.md#aim-connected-mode) describes. The audit reason codes are listed under [the audit log](run-broker.md#audit-log) in the same page.
