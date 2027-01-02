# Write the broker's decisions as `gen_ai.tool.call.decision` events

**Time:** 5 minutes
**Prerequisites:** a source build of secretless-ai (see [Which version has it](#which-version-has-it)) and a broker you already run ([Run the broker](run-broker.md))

## When you need this

The broker records every decision it makes in its signed audit log, in a form of its own. If you collect telemetry in the OpenTelemetry form, you can have the broker write each decision on an agent's call a second time, as an event named `gen_ai.tool.call.decision`.

**That name comes from a proposal to the OpenTelemetry semantic conventions, not from a released convention. The proposal may change or be withdrawn, and this page does not say it has been accepted.** What secretless-ai took from it is the event's name and nothing else. The proposal's attribute names were not read when this was written, so the attributes carry names of secretless-ai's own, under `secretless.broker.`. Every name is one row of [the table below](#the-table), with where it comes from and the day it was taken. When the proposal changes, that table is the one place that changes.

The setting is off unless you name a file. With it off, the broker writes and answers exactly as it does today.

## Which version has it

Decision events are not listed under any released heading of `CHANGELOG.md`, and `package.json` in the repository reads `0.23.1`. So the published package may not have them. Until a release lists them, build from source, as [Install: From source](../install.md#from-source) shows, and write `node dist/cli.js` wherever this page says `npx secretless-ai`.

## Turn it on

Name the file the events go to in the environment of `broker start`:

```bash
SECRETLESS_BROKER_DECISION_EVENTS="$HOME/.secretless-ai/broker-decisions.jsonl" \
  npx secretless-ai broker start --grant-file <path> --agent-atx <path>
```

A program that starts the broker with `startDaemon` passes the same path as `decisionEventsFile`.

- The broker creates the file if it does not exist, readable and writable by you only, and appends to it. It does not rotate or empty it.
- If the file cannot be opened for writing, the broker does not start, and the error names the file.
- If the file stops being writable while the broker runs, the events of that time are lost: see [When an event cannot be written](#when-an-event-cannot-be-written).
- Unset, or set to nothing, the broker builds no event and creates no file.
- Nothing is sent anywhere. The events are lines in a file on this machine. secretless-ai has no exporter that sends them to a collector, and does not depend on an OpenTelemetry library.

## What a refused call writes

The line below is the output of one run of the built code on one machine, on 2026-12-26, unchanged. A broker was started with a temporary home folder and a grant file with one binding, `grant://orders-db`, which asks for trust level 3 and reads its answers with the label map `orders-api`. The agent's credential held trust level 1. The agent called `GET /g/orders-db/orders?customer=c-1` and got `403 {"error":"denied"}`. No account, provider or real credential was used.

```json
{"timestamp":"2026-12-26T19:43:53.754Z","name":"gen_ai.tool.call.decision","attributes":{"secretless.broker.decision":"deny","secretless.broker.reason":"policy-trust-level-below-minimum","secretless.broker.grant":"grant://orders-db","secretless.broker.upstream":"orders-api"}}
```

Each line is one JSON object with three members:

- `timestamp`: the time of the audit record the event was made from.
- `name`: the event's name.
- `attributes`: at most four, each a string.

| Attribute | What it holds |
|-----------|---------------|
| `secretless.broker.decision` | `allow` or `deny` |
| `secretless.broker.reason` | The reason code of the audit record, such as `policy-trust-level-below-minimum`. The codes are the ones in the table below |
| `secretless.broker.grant` | The grant, as `grant://<name>`, when the broker read which grant the call named and the grant file holds it. See below for when it is absent |
| `secretless.broker.upstream` | The name you gave the upstream under `labelMaps` in the grant file: the label map that grant's binding names. Present whenever the grant is present and its binding names a label map. Absent when the grant is absent, and under a binding that names no label map: a binding has no other name for its upstream |

The grant and the upstream's name are read from the grant the call named, in its URL on the proxy route and in its body on `POST /grant`, and not from the check that decided. So a call refused before the grant's policy is read (an expired or revoked agent credential, an agent AIM does not know) carries the same two values as one refused or run after it. So does a proxied call the broker refuses before the grant checks start: with no broker token, with an agent credential file that cannot be read, or because the duplicate-member scanner did not load.

The grant is absent, and the upstream's name with it, on:

- a call that named no grant of the grant file. The name it sent is not written;
- a `POST /grant` call refused before its body was read as JSON: with no broker token, or because the duplicate-member scanner did not load. The grant is in that body, and the broker did not read it;
- a `/resolve` call, which names a credential and no grant;
- a grant or a denial a program reports through `CredentialEventEmitter`, which names no grant.

The audit record of the same refusal is unchanged by the setting. The event is made from that record after it is written and signed.

## What an event never holds

An event is built from the four values above and from nothing else. It holds no credential, no token, no header, no request or answer body, no field of an answer, no agent id, no credential name and no policy rule id. A grant name the grant file does not hold is not written. The tests plant one marker value in a credential, in headers and in bodies of a call, and then search the events file for it.

The broker's signed audit log is not changed by any of this. Where an event holds a grant that the audit record of the same refusal does not (a proxied call refused with no broker token, for one), the grant is in the event only.

## Which decisions are written

One event is written for each of these, and only one, unless the file cannot be appended to at that moment ([below](#when-an-event-cannot-be-written)):

- a grant, on `POST /grant` or on the proxy route `/g/<grant>/`, refused by any check or run;
- a proxied call refused because the agent's credential file could not be read;
- a `/resolve` call allowed or refused by a policy rule, including its rate limit and its scope check, or refused because the store had no value or failed;
- a call with no broker token;
- a call refused because the duplicate-member scanner did not load;
- a grant or a denial a program reports through `CredentialEventEmitter`.

No event is written for the broker starting or stopping, for an answer AIM gave to a lookup (the call the lookup was made for has its own event), or for the rest of a credential's life: requested, expired, revoked, rotated, leak detected.

No event is written for a request the broker answers as malformed, because the audit log holds no record of one either: a method the proxy route does not serve (`405`), a body that is not JSON or repeats a member, a query that repeats a parameter (`400`), a body that is not `application/json` (`415`), and a path the broker does not serve (`404`).

## When an event cannot be written

An event is appended after its audit record is written and signed. If the append fails, the call is answered as it would have been, the audit record stands, and the event is lost: it is not kept and written later. The case the tests make is a directory put where the file was; other causes were not tried.

The broker says so on its standard error, and counts:

- one line when appending starts to fail, which begins `secretless-ai broker: a decision event could not be appended to`, names the file and gives the error's code (`EISDIR` in the case above);
- one line when appending works again, or when the broker stops, which says how many decision events were not written.

A program that builds its own `AuditLogger` reads the two counts with `decisionEventCounts()`. They are not in `/status` and not in the events file. To find the decisions that have no event, read the audit log for that time: every one of them has a record there.

## The table

Every name an event is written with, and every reason code of the audit log. The column `Upstream name` is what is written; `no event` marks a reason code that is not a decision on a call. `Ours` is the member of the audit record, its value, or its reason code. `Check` says which kind of check made the decision. A test fails when a reason code is added to the broker without a row here, and when this table and the one in `src/broker/decision-event-table.ts` differ.

| Upstream name | Ours | Row | Check | Source | Date |
|---------------|------|-----|-------|--------|------|
| `gen_ai.tool.call.decision` | `decision` | event |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `secretless.broker.decision` | `result` | attribute |  | secretless-ai; a name of its own, because the proposal's name for it was not read | 2026-12-26 |
| `secretless.broker.reason` | `reason` | attribute |  | secretless-ai; a name of its own, because the proposal's name for it was not read | 2026-12-26 |
| `secretless.broker.grant` | `grant` | attribute |  | secretless-ai; a name of its own, because the proposal's name for it was not read | 2026-12-26 |
| `secretless.broker.upstream` | `upstream` | attribute |  | secretless-ai; a name of its own, because the proposal's name for it was not read | 2026-12-26 |
| `allow` | `allowed` | decision |  | secretless-ai; a name of its own, because the proposal's name for it was not read | 2026-12-26 |
| `deny` | `denied` | decision |  | secretless-ai; a name of its own, because the proposal's name for it was not read | 2026-12-26 |
| `gen_ai.tool.call.decision` | `atx-unsupported-version` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `atx-expired` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `atx-revoked` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `atx-untrusted-issuer` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `atx-signature-invalid` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `atx-malformed` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `atx-rejected` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `atx-verifier-error` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `aim-agent-unverified` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `aim-agent-unknown` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `aim-lookup-unavailable` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `aim-lookup-error` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `grant-reference-invalid` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-no-binding` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-capabilities-unsigned` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-no-capability-list` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-trust-class-missing` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-trust-level-not-number` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-trust-level-below-minimum` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-oasb-level-absent` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-oasb-level-unrankable` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-oasb-level-below-floor` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-denied` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `policy-error` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `provider-not-registered` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `provider-mode-unsupported` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `provider-error` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `provider-refused-client` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `provider-refused-grant` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `provider-refused-scope` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `provider-refused` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `provider-returned-no-credential` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `operation-path-refused` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `operation-not-canonical` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `downstream-error` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `answer-unreadable` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `guard-outbound-refused` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `guard-outbound-failed` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `guard-outbound-timed-out` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `guard-outbound-unreadable` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `guard-inbound-failed` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `guard-inbound-timed-out` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `guard-inbound-unreadable` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `resolved-retrieve` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `resolved-assume` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `resolved-exchange` | reason | grant | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `aim-unauthorized` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `aim-forbidden` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `aim-not-found` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `aim-rate-limited` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `aim-client-error` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `aim-unreachable` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `broker-started` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `broker-stopping` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `auth-refused-socket` | reason | auth | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `auth-refused-http` | reason | auth | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `scanner-unavailable-resolve` | reason | scanner | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `scanner-unavailable-grant` | reason | scanner | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `proxy-agent-credential-unreadable` | reason | proxy | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-allow` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-deny` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-default-deny` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-outside-time-window` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-agent-unverified` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-trust-score-no-identity` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-trust-score-below-minimum` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-capability-no-identity` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-capability-missing` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-rate-limit-exceeded` | reason | rate-limit | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-scope-lookup-failed` | reason | scope | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-scope-lookup-timed-out` | reason | scope | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-scope-no-baseline` | reason | scope | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `rule-scope-expanded` | reason | scope | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `credential-not-found` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `backend-error` | reason | resolve | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `credential-requested` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `credential-granted` | reason | credential-event | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| `gen_ai.tool.call.decision` | `credential-denied` | reason | credential-event | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `credential-expired-after-use` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `credential-expired-unused` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `credential-revoked` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `credential-rotated` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |
| no event | `credential-leak-detected` | reason |  | OpenTelemetry semantic conventions, a proposal (pull request 535); the name was passed on, not read at the source | 2026-11-25 |

## What is not done

- The proposal was not read at its source for this work. Its number, its attribute names and its values need reading there before anyone tells its authors that this broker emits their event.
- There is no exporter. Sending the lines to a collector is a separate change.
- An event that could not be appended is not written later, and the count of them is not in `/status`.
- The file is not signed. The signed account of a decision is the audit log ([Run the broker: Audit log](run-broker.md#audit-log)).

## Related guides

- [Run the broker](run-broker.md): the routes, the policy file and the audit log.
- [Point an agent's API base URL at the broker](broker-proxy.md): the proxy route, field lists and label maps.
- [Broker terms](broker-terms.md): grant, binding, proxy route and the other words used here.
