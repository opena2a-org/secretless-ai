# Broker terms

**Time:** 3 minutes to scan
**Prerequisites:** none

Each word below is defined once, as the code under `src/broker` and `src/grant` and the built tool's own help and messages use it. The link after each definition is the page that shows the word in use. The broker pages were written one at a time, so a word may be defined on one page and only used on another.

## Grant file

One JSON file that turns on `POST /grant` and the proxy route. Its default path is `~/.secretless-ai/broker-grants.json`, and `--grant-file <path>` names another. It has a `version` and four sections: `trust`, `assertion`, `providers` and `bindings`. The broker reads it once, at start, so a change takes effect on restart. A member the broker does not read, or one written twice, stops the load with a line that names it. Seen in [Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential).

## Grant, grant reference

A grant is a logical resource an agent may ask for, written `grant://<name>`. The name holds letters, digits, `.`, `_`, `~` and `-` only, so it names no host, path or backend. The broker maps it to a binding. Seen in [Point an agent's API base URL at the broker](broker-proxy.md).

## Binding

One entry of the grant file's `bindings` list: a grant name plus two parts. `match` is what the agent's verified credential must carry (`trustClass`, `minTrustLevel`, `oasbLevel`). `resolve` is how the broker gets the token: `mode`, `providerId`, `scope`, `audience` and `ttlSeconds`. `ttlSeconds` is a whole number from 1 to 43200 (12 hours). An optional third part, `fields`, lists the fields of the JSON answer the agent may read; every other value reaches the agent as a stand-in ([Let the agent read only some fields](broker-proxy.md#let-the-agent-read-only-some-fields)). In place of `fields`, a binding may carry `labels` and `labelMap`: the kinds of data the agent may read, and the label map that gives each field of the answer its kind ([Let the agent read by label](broker-proxy.md#let-the-agent-read-by-label)). A binding may also carry `guard`, which names a guard that reads the agent's request and the answer for what its rules describe ([Put a guard on what enters and what leaves](broker-proxy.md#put-a-guard-on-what-enters-and-what-leaves)). A grant with no binding is denied, and a grant named by two bindings is refused at load. Seen in [Add a provider and its binding to the grant file](broker-connect.md).

## Exchange provider

An entry under the grant file's `providers`, with `mode: "exchange"`: an OAuth token endpoint that accepts an RFC 8693 token exchange with the broker's assertion as the subject token. `exchange` is the only mode with a provider in this build. `assume` and `retrieve` are refused at load. A binding reaches its provider through `providerId`. Seen in [Connect the broker to your identity provider](broker-exchange.md).

## Adapter

A built-in name a provider writes under `adapter`, in place of `tokenEndpoint`, with `adapterOptions`. It only builds the token endpoint URL when the file loads, and the exchange is the same whichever way the URL was named. A provider takes `tokenEndpoint` or `adapter`, not both. This build has one adapter, `okta`. Seen in [Connect the broker to your identity provider: the grant file fields that choose the token endpoint](broker-exchange.md#the-grant-file-fields-that-choose-the-token-endpoint).

## Assertion and assertion key

The broker assertion is a JWT the broker signs about the agent and sends as the `subject_token` of an exchange. Its `iss` is the grant file's `assertion.issuer` and its `kid` is `assertion.keyId`. The assertion key is the Ed25519 private key that signs it. It is `~/.secretless-ai/broker-assertion.key` (mode `0600`), or `assertion.keyFile` when set, and the first start with a grant file creates it. Its public half sits beside it as `broker-assertion.key.pub.json`. Seen in [Connect the broker to your identity provider](broker-exchange.md#what-the-broker-sends-to-the-token-endpoint).

## Client assertion, and the key that signs it

A JWT with which the broker proves to the token endpoint that it is the registered client (RFC 7523). It is sent as `client_assertion` when the provider has a `clientId`. Its `iss` and `sub` are the client id, its `aud` is the token endpoint URL, it lives 60 seconds, and a new one is signed for each exchange. The key that signs it is the assertion key above, with `EdDSA` and the same `kid`. There is no separate client key. Seen in [Connect the broker to your identity provider: how the broker authenticates as a client](broker-exchange.md#how-the-broker-authenticates-as-a-client).

## Client authentication

How the broker proves who it is to the token endpoint. This build has one way, the client assertion, and it is on only when the provider has a `clientId`. Without `clientId` the exchange carries no client authentication. There is no client secret field, no HTTP Basic and no mutual TLS. Seen in [Connect the broker to your identity provider](broker-exchange.md#how-the-broker-authenticates-as-a-client).

## Agent credential (ATX)

The signed credential an agent presents. The broker verifies it against the grant file's `trust` section: the `trustedIssuers`, their `publicKeys`, and the `crl` list of revoked agents. For the proxy route, `--agent-atx <path>` names the file that holds it. Seen in [Run the broker: Point an agent's API base URL at the broker](run-broker.md#point-an-agents-api-base-url-at-the-broker).

## Refusal code

A code from a closed set that names the check that decided. There are two kinds, and the broker pages call both a code:

- **Audit reason.** The `reason` of each record in `~/.secretless-ai/broker-audit.log`, from `AUDIT_REASONS` in `src/broker/types.ts`, such as `policy-no-binding`, `provider-refused-client` or `rule-default-deny`. The agent is told only `403 {"error":"denied"}`, so the reason is the only place the cause is recorded. Seen in [Run the broker: Audit log](run-broker.md#audit-log), with the AIM codes in [Grants checked against AIM](broker-aim-grants.md).
- **Token endpoint error.** The `error` member of a refused exchange, kept when it is lower-case letters and `_` and at most 64 characters. The broker maps `invalid_client`, `invalid_grant` and `invalid_scope` or `invalid_target` to the audit reasons `provider-refused-client`, `provider-refused-grant` and `provider-refused-scope`, and any other code to `provider-refused`. `broker check` prints the code in its `failed:` line. Seen in [Connect the broker to your identity provider: what a refusal prints](broker-exchange.md#what-a-refusal-prints).

## Issuer

The word names two things. The assertion issuer is the grant file's `assertion.issuer`: the URL that is the `iss` of every assertion the broker signs, and the address a verifier reads the broker's keys from. A trusted issuer is an entry of `trust.trustedIssuers`: an authority whose agent credentials the broker accepts. Seen in [Publish the broker's discovery document and key set](broker-issuer-export.md).

## Discovery document and key set

The two files `broker issuer export --out <dir>` writes under `.well-known/`, for the operator to publish at the assertion issuer URL. The discovery document, `openid-configuration`, has five members and names the key set's URL in `jwks_uri`. The key set, `jwks.json`, holds the broker's current public key, found by `kid`, and the previous key for 24 hours after a key change. Neither holds a private key member. The command serves nothing. Seen in [Publish the broker's discovery document and key set](broker-issuer-export.md).

## Proxy route

`/g/<grant>/<path>` on the broker's HTTP port. It is on when the broker starts with a grant file and `--agent-atx`. A call on it runs as an operation under `grant://<grant>`, with the same checks, audit record and denial as `POST /grant`. The path joins the origin of the binding's `audience`, and the methods are `GET`, `POST`, `PUT`, `PATCH` and `DELETE`. Any other method answers 405. Seen in [Point an agent's API base URL at the broker](broker-proxy.md).

## Policy file, and its time window

The policy file is `~/.secretless-ai/broker-policies.json`, or the path of `--policy-file`. It turns on `POST /resolve` only, the route that returns a credential value. It holds `rules`, each with an `agentSelector`, a `credentialSelector`, an `effect` of `allow` or `deny`, and `constraints`. The grant path and the proxy route do not read it: they decide by the grant file's bindings. With no rule that allows, the answer is a deny.

A time window is the constraint `timeWindow` of a rule, `{ "start": "HH:MM", "end": "HH:MM" }` in 24-hour form. Both ends are inside the window, the time is the broker machine's local time, and a window whose `start` is after its `end` runs overnight. Outside it the audit reason is `rule-outside-time-window`. Seen in [Run the broker: Write a policy](run-broker.md#write-a-policy).

## Audience, scope and trust class

These are `resolve` and `match` members of a binding. `audience` is the origin of the API the token is for, and the broker sends the operation there. `scope` is what the broker asks the provider for. `trustClass` is the capability an agent must hold for the grant, and it becomes the assertion's `trust_class` claim. Seen in [Add a provider and its binding to the grant file](broker-connect.md).

## Where this page differs from the others

[Grants checked against AIM](broker-aim-grants.md) says the grant is checked against AIM "before the policy is evaluated". In the code that policy is the grant policy built from the bindings, not the policy file. Other pages use "policy" for the bindings' `match` and for the policy file. This page uses it for the policy file only.
