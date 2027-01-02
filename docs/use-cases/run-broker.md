# Run the broker

**Time:** 3 minutes
**Prerequisites:** Node 20+, a storage backend configured ([Bring Your Own Vault](bring-your-own-vault.md))

The broker is a local daemon that mediates credential access for one or more agents. Policy rules gate every resolve: agent ID, credential name, time window, rate limit, optional AIM trust score and capabilities.

Each word the broker pages use is defined once in [Broker terms](broker-terms.md).

## See one grant work first

One command shows a grant work end to end on this machine. It needs only Node:

```bash
npx secretless-ai broker try
```

It makes a temporary folder with a test issuer key, a signed agent credential and a grant file. It starts the broker, a stand-in token endpoint and a stand-in API on loopback, each on a free port. Then it runs one grant through the broker's own grant path, prints what happened, stops everything and removes the folder. It does not use the broker's usual port or socket, and it does not read or write `~/.secretless-ai`, so a broker that is already running is left alone.

This is the output of a real run:

```
  Secretless Broker: try

  The stand-in answers are documented examples of the token exchange standard (RFC 8693), not recordings from a live identity provider.

  Started on loopback, each on a free port:
    broker                   127.0.0.1:56639
    stand-in token endpoint  127.0.0.1:56637
    stand-in API             127.0.0.1:56638

  The agent asked for:
    grant       grant://orders-db
    operation   GET /orders?customer=c-123
    agent       did:opena2a:agent:example/orders-reader
    credential  signed by did:opena2a:authority:stand-in-issuer, trust level 4, capabilities orders:read

  The broker signed an assertion and sent it to the stand-in token endpoint. Its claims:
    iss           https://broker.example
    sub           did:opena2a:agent:example/orders-reader
    aud           http://127.0.0.1:56638
    scope         orders.read
    trust_class   orders:read
    issuer_chain  did:opena2a:authority:stand-in-issuer
    trust_level   4
    iat           1796358887 (2026-12-04T04:34:47Z)
    exp           1796359187 (2026-12-04T04:39:47Z)
    jti           e35c79890bcbc53367db74fac11b91cb

  The stand-in API answered (status 200):
    {"orders":[{"id":1,"customer":"c-123","total":42}]}

  The agent's side received the API's answer and nothing else. It did not receive the token.
```

In order, you see what the agent asked for, the claims of the assertion the broker signed and sent to the token endpoint, the API's answer, and what the agent's side received. The broker traded the agent's signed credential for a short-lived token and called the API with it. The token stayed with the broker: it is not printed, and the agent never held it.

The saved output of another run is in [docs/captures/broker-try.txt](../captures/broker-try.txt). That run used the built CLI in a new temporary HOME, with no account and no real credential. Its output differs from the sample above only in the ports, the times and the jti, and the saved file shows the jti as a placeholder.

To see a grant refused, run `npx secretless-ai broker try --replay-refusal`. The stand-in token endpoint gives its refusal, the command prints the refusal's words and the reason in the broker's audit log, the agent gets `403 {"error":"denied"}`, and the command exits 1.

What this does not prove: no live identity provider is contacted. The stand-in answers from documented examples of the token exchange standard (RFC 8693). They are not recordings from a live provider, and the command was not checked against one. To use a real provider, write a grant file as [Grants](#grants-run-an-operation-without-handing-over-the-credential) shows.

To run the broker for real, go on to [Start the broker](#start-the-broker) below, then [Grants](#grants-run-an-operation-without-handing-over-the-credential) and [Check a provider against the real system](#check-a-provider-against-the-real-system).

To connect a real provider, [Add a provider and its binding to the grant file](broker-connect.md) adds one exchange provider and one binding to your grant file with `broker connect`, and leaves the file as it was when the result would not load.

Next step for a real provider: [Check an exchange provider before you rely on it](broker-check.md) tests your own token endpoint and API with `broker check`.

## When do I need the broker?

For most workflows you don't: `vault exec` (Tier 2) is enough. Reach for the broker when:

- **Multiple long-lived agents** need credentials in the same session, and you want one policy to govern all of them
- You need **per-agent rate limits** (e.g. "scan-bot gets at most 10 resolves per minute on GITHUB_*")
- You want an **audit log** of every credential access, not just the run
- You plan to wire AIM trust-score policy later

If you're running one short-lived script, skip the daemon: `secretless-ai run --only KEY -- cmd` is simpler.

## Storage: two separate stores

Important architectural note before you start:

- **Identity Vault** (`~/.aim/vault`): what `vault register` and `vault exec` use. Ed25519 identity-bound, XSalsa20-Poly1305.
- **SecretStore** (your configured backend: local, keychain, 1password, vault, gcp-sm): what `secret set`, `run --only`, and the broker's `/resolve` endpoint use.

The broker does **not** read from the Identity Vault. `vault exec` does. They're two independent storage paths. Pick the one that fits your use case; most broker users will put credentials in SecretStore.

## Start the broker

```bash
npx secretless-ai broker start
```

```
  Secretless Broker

  Starting credential broker daemon...
  Broker is running.

  PID:          12345
  HTTP port:    19421
  Socket:       /Users/you/.secretless-ai/broker.sock
  Token file:   /Users/you/.secretless-ai/broker.token
  AIM:          not configured
  Grants:       off, no grant file
  Resolve:      off, no policy file

  Press Ctrl+C to stop.
```

The daemon is foreground by default. In a second terminal:

```bash
npx secretless-ai broker status
```

```
  Secretless Broker Status

  Status:       running
  PID:          12345
  Uptime:       5s
  Started at:   2026-10-11T09:30:00.000Z
  HTTP port:    19421
  Socket:       /Users/you/.secretless-ai/broker.sock
  AIM:          not configured
  Grants:       off, no grant file
  Resolve:      off, no policy file
  Policies:     0
  Requests:     1
```

`Requests` counts every request the broker has received, this status query included.

Stop the daemon:

```bash
npx secretless-ai broker stop
```

## Authenticate to the broker

The broker generates a random bearer token on start and writes it to `~/.secretless-ai/broker.token` (mode `0600`). Any client resolving a credential must pass it:

```bash
TOK=$(cat ~/.secretless-ai/broker.token)
curl -H "Authorization: Bearer $TOK" http://127.0.0.1:19421/status
```

HTTP routes:

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/health` | Health check |
| `GET` | `/status` | Uptime, request count, policy count, AIM state |
| `POST` | `/resolve` | `{agentId, credentialName}` -> `{value}` or 403. Answers 404 until a policy file is loaded ([Write a policy](#write-a-policy)), and under `--no-resolve` |
| `POST` | `/grant` | `{agentId, atx, grant, operation}` -> `{result}` or 403. Answers 404 until a grant file is loaded ([Grants](#grants-run-an-operation-without-handing-over-the-credential)) |
| `GET`, `POST`, `PUT`, `PATCH`, `DELETE` | `/g/<grant>/<path>` | The request itself, run under the grant -> the API's status and body, or 403. Answers 404 unless a grant file is loaded and the broker was started with `--agent-atx` ([Point an agent's API base URL at the broker](#point-an-agents-api-base-url-at-the-broker)) |

Both the HTTP port and a Unix socket at `~/.secretless-ai/broker.sock` accept the same routes. The socket is `0600`, same user only.

## Write a policy

Default deny. Without a policy file, `/resolve` is off and answers 404. With one, `/resolve` answers 403 to every request no `allow` rule matches.

Create `~/.secretless-ai/broker-policies.json`:

```json
{
  "version": 1,
  "rules": [
    {
      "id": "scanner-github-readonly",
      "agentSelector": "scan-*",
      "credentialSelector": "GITHUB_TOKEN",
      "constraints": {
        "rateLimit": { "maxPerMinute": 30 },
        "timeWindow": { "start": "09:00", "end": "18:00" }
      },
      "effect": "allow"
    }
  ]
}
```

Supported constraints:

- `timeWindow`: 24h, supports overnight (e.g. `22:00`–`06:00`)
- `rateLimit.maxPerMinute`: per agent + credential pair
- `minTrustScore`: AIM-only, see below
- `requireCapability`: AIM-only, see below
- `scopeCheck`: `true` only. Denies when the credential gained a permission since its baseline, see [Deny a credential whose permissions grew](#deny-a-credential-whose-permissions-grew)

A rule is refused if it names anything else, including a constraint this build
cannot apply and a top-level field it does not read. The refusal names the key
and the legal set. This is deliberate: a constraint that is accepted but not
applied drops the restrictive half of your rule and keeps the permissive half,
while every status surface reports the rule loaded.

That includes documentation keys: a bare `comment` or `description` beside `id`
is refused. To keep a note on a rule, put it under a key starting with `x-`:

```json
{
  "id": "scanner-github-readonly",
  "x-comment": "Read-only token for the nightly scanners",
  "agentSelector": "scan-*",
  "credentialSelector": "GITHUB_TOKEN",
  "effect": "allow"
}
```

The broker accepts an `x-` key and does not act on it. It must sit on the rule
itself, beside `id`; it is refused on the file's top level, inside
`constraints` and inside a constraint. Its value must be a string. A name that
resembles a policy field is refused (`x-constraints`, `x-effect`,
`x-timeWindow`), because a note that reads like a restriction would look
applied while restricting nothing. Notes are dropped when the policy loads, so
`broker status`, `/status` and the audit log never show them.

Reload by restarting the daemon. Or pass `--policy-file <path>` on start to use a non-default location. A path named on the command line must exist.

### Deny a credential whose permissions grew

`"scopeCheck": true` allows a resolve only while the credential holds no permission that its stored baseline lacks. The broker asks the credential's provider what the credential can do now, compares the answer with the baseline, and sends the value only when nothing was added.

Save the baseline first. This also accepts the current permissions as the new baseline after a change you meant:

```bash
npx secretless-ai scope discover GCP_DEPLOY_KEY
```

`scope discover` exits 1 and saves no baseline when the store does not hold the credential, or when its provider cannot be told from the value or does not answer.

Then add the constraint to the rule:

```json
{
  "id": "deploy-gcp",
  "agentSelector": "deploy-*",
  "credentialSelector": "GCP_DEPLOY_KEY",
  "constraints": {
    "rateLimit": { "maxPerMinute": 10 },
    "scopeCheck": true
  },
  "effect": "allow"
}
```

**A lookup that does not succeed denies.** The agent gets a 403, and no value, when:

- the credential holds a permission the baseline lacks
- the provider refuses the lookup, cannot be reached, or answers only in part
- the provider has not answered within 5 seconds
- no baseline is stored for the credential, or the stored one is of another provider
- the value is not one of the three kinds the lookup knows, in the table below

So while the provider is down, a rule with `scopeCheck` serves nothing. A credential that lost permissions is still served.

| Credential | What the lookup needs where the broker runs |
|------------|---------------------------------------------|
| GCP service account key (JSON) | Nothing more |
| HashiCorp Vault token (`hvs.` or `s.`) | `VAULT_ADDR` in the environment |
| AWS access key ID of an IAM user | `AWS_SECRET_ACCESS_KEY` of that same key in the environment, and the user allowed `iam:ListAttachedUserPolicies`, `iam:GetPolicy` and `iam:GetPolicyVersion`. A key of a role is denied, because its policies cannot be listed this way |

The lookup runs on every resolve and is not cached, so it adds the provider's response time to each one, and it authenticates to the provider with the credential. It runs after the rule's other constraints pass, and a resolve it denies counts toward `rateLimit`: set one to bound the calls an agent can cause.

What the check does not see: it compares the permission names `scope discover` lists, which are a fixed set for each provider, and not every permission there is. For GCP they are the ones held on the key's own project. For AWS they come from the managed policies attached to the user, so a permission gained through an inline policy or a group, a wider `Resource`, or a removed `Condition` or `Deny` is not noticed.

To see why a lookup fails, run `npx secretless-ai scope check <NAME>` with the broker's environment. It prints the provider's error, and what was added. For AWS it reports what it could read when a policy is refused, where the broker denies.

## Grants: run an operation without handing over the credential

`/resolve` returns a credential value to the agent. `/grant` does not. The agent names a grant and an operation, the broker exchanges the agent's verified identity for a short-lived scoped token at your identity provider, makes the downstream call itself, and returns only the response. The token stays in the broker.

`/grant` is off until the broker loads a grant file, and answers 404 without one. Create `~/.secretless-ai/broker-grants.json`:

```json
{
  "version": 1,
  "trust": {
    "trustedIssuers": ["did:opena2a:authority:opena2a.org"],
    "publicKeys": [
      { "algorithm": "Ed25519", "publicKeyHex": "<the issuer's public key, 64 hex characters>" }
    ],
    "crl": { "entries": [] }
  },
  "assertion": {
    "issuer": "https://broker.example.com",
    "keyId": "broker-key-1"
  },
  "providers": {
    "orders-idp": { "mode": "exchange", "tokenEndpoint": "https://idp.example.com/oauth2/v1/token" }
  },
  "bindings": [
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
  ]
}
```

| Section | What it holds |
|---------|---------------|
| `trust` | The ATX issuers whose agent credentials the broker accepts (`trustedIssuers`), their Ed25519 public keys (`publicKeys`), and the agents whose credentials are revoked (`crl.entries`, each `{"agentId": "...", "reason": "..."}`). When more than one issuer is listed, each key needs a `keyId` of the form `<issuer DID>#<name>`, so one issuer's key cannot sign as another. |
| `assertion` | The identity the broker signs under. `issuer` is the `iss` claim and `keyId` the `kid` of every assertion it sends to an identity provider. Optional `keyFile` moves the signing key; a relative path is resolved against the grant file's directory. |
| `providers` | Identity providers by id. Each is an OAuth token endpoint that accepts an RFC 8693 token exchange with the broker's assertion as the subject token. `exchange` is the only mode with a provider in this version, and the endpoint must be `https` (`http` is accepted for a loopback address). |
| `bindings` | One entry per grant. `match` is what the agent's verified credential must carry; `resolve` names the provider, the scope and lifetime of the token, and the `audience` the operation is sent to. Optional `fields` lists the fields of the JSON answer the agent may read, as paths such as `items[].id`. Optional `labels` and `labelMap` name them by kind of data instead. Optional `guard` names a guard that reads the agent's request and the answer. A grant with no binding is denied. |
| `labelMaps` | Optional. Label maps by a name you choose for the upstream. Each is the name of a file beside the grant file that gives each field of that upstream's JSON answer a label. A binding names one in `labelMap`. Every map is checked when the file loads, and one that cannot be applied stops the start. |
| `guards` | Optional. Command guards by a name you choose. Each is a `command`, the program by its absolute path and then its arguments, and optionally `timeoutMs`. A binding names one in `guard.name`, or names the built-in `credential-patterns`. The load checks how each guard is written, and one that is not written so stops the start: its name (lowercase letters, digits, `.`, `_` and `-`, starting with a letter or a digit, 64 characters at most, and not `credential-patterns`), its `command` (a list of 1 to 64 non-empty strings, the first an absolute path), its `timeoutMs` (a whole number from 50 to 10000), and that it carries no other key. So does a binding whose `guard.name` names no guard. The load does not look for the program and does not start it. A command whose program is missing or cannot be run loads, and every call under a binding that names it is then refused, recorded as `guard-outbound-failed` once the broker tries to start it. |

A provider under `providers` names its token endpoint in one of two ways, and can authenticate the broker as a client:

| Provider field | What it holds |
|----------------|---------------|
| `tokenEndpoint` | The URL of the token endpoint, as written. |
| `adapter`, `adapterOptions` | In place of `tokenEndpoint`: the name of an adapter, and the options it builds the token endpoint URL from. A provider takes `tokenEndpoint` or `adapter`, not both. The URL the adapter builds takes the same checks as one written: `https`, or `http` to a loopback address. An adapter name or an option this version does not have stops the start. |
| `clientId` | Optional. The client id the identity provider registered for the broker. With it, each exchange also carries `client_id` and a client assertion (RFC 7523): a JWT signed with the broker's assertion key, whose `iss` and `sub` are the client id, whose `aud` is the token endpoint URL, and which lives 60 seconds. Register the broker's public key for that client. Without `clientId`, the exchange carries no client authentication. The grant file holds no client secret. |

The adapters in this version:

| `adapter` | `adapterOptions` | Token endpoint it builds |
|-----------|------------------|--------------------------|
| `okta` | `orgUrl` (required), `authorizationServerId` (optional) | `<orgUrl>/oauth2/v1/token`, or `<orgUrl>/oauth2/<authorizationServerId>/v1/token` |

```json
{
  "orders-idp": {
    "mode": "exchange",
    "adapter": "okta",
    "adapterOptions": { "orgUrl": "https://example.okta.com" },
    "clientId": "<the client id registered for the broker>"
  }
}
```

Step by step, with what the broker sends, how it authenticates as a client, and the output of a real exchange and of a refusal: [Connect the broker to your identity provider: the token exchange](broker-exchange.md).

Start the broker. The `Grants:` and `Public key:` rows report what was loaded:

```bash
npx secretless-ai broker start
```

```
  Grants:       on, grant file /Users/you/.secretless-ai/broker-grants.json (1 binding, 1 provider)
  Public key:   /Users/you/.secretless-ai/broker-assertion.key.pub.json
                Register this new key with each provider in the grant file.
  Resolve:      on, policy file /Users/you/.secretless-ai/broker-policies.json (1 rule)
                Pass --no-resolve to serve grants only.
```

Pass `--grant-file <path>` to load a grant file from another location. A path named on the command line must exist.

The first start creates the signing key at `~/.secretless-ai/broker-assertion.key` (Ed25519, mode `0600`) and writes its public half beside it as a JWK. Register that JWK with each identity provider so it accepts assertions signed by this broker. To rotate the key, stop the broker, delete the key file, start again, and register the new public key. The broker refuses to start on a key file that other users can read.

A broker that loads a grant file and no policy file serves grants only: it builds no credential resolver, so `/resolve` answers 404 and no credential is read from the store or the environment. When `~/.secretless-ai/broker-policies.json` exists, pass `--no-resolve` to keep `/resolve` off: `npx secretless-ai broker start --grant-file <path> --no-resolve`. The broker then reads no policy file. `--no-resolve` together with `--policy-file` is refused.

An agent presents its ATX credential, the grant, and the operation. It sends no host and no credential:

```bash
TOK=$(cat ~/.secretless-ai/broker.token)
curl -s -X POST \
  -H "Authorization: Bearer $TOK" \
  -H "Content-Type: application/json" \
  -d @grant-request.json \
  http://127.0.0.1:19421/grant
```

where `grant-request.json` is:

```json
{
  "agentId": "orders-reader",
  "atx": { "...": "the agent's signed ATX credential, version 1.1" },
  "grant": "grant://orders-db",
  "operation": { "method": "GET", "path": "/orders", "query": { "customer": "c-123" } }
}
```

The response carries the downstream status and body, and nothing about where it came from:

```json
{"result":{"status":200,"body":{"rows":[{"id":1,"customer":"c-123","total":42}]}}}
```

The operation's `method` is one of `GET`, `POST`, `PUT`, `PATCH` and `DELETE`, written in capitals, the methods the [proxy route](broker-proxy.md) answers. An operation with another `method` is answered with a 400 before any grant is read: nothing is sent, and no `grant` event is written.

Before the call is made, the broker checks, in order:

1. The credential's signature, expiry, issuer and revocation against `trust`.
2. With `--aim-url`, that AIM answers for the agent and reports it as verified. An agent AIM answers 404 for is denied, and so is every request AIM gives no usable answer for.
3. The binding's `match` predicates against the verified credential. A version 1.0 credential is denied here: its signature does not cover the capabilities and OASB level that bindings match on.

Every denial is the same `403 {"error":"denied"}`, so an agent learns nothing about the policy from it. The reason is in the audit log, in the request's `grant` event. The `grant` event holds the reason as a code that names the check that decided, such as `atx-revoked` or `policy-trust-class-missing` (`GRANT_AUDIT_REASONS` in `src/broker/types.ts` lists every code, and [Refused under a grant](#refused-under-a-grant) says what to change). The `grant` event names the agent by its verified DID once the credential verifies; before that, the `grant` event holds the agent id only when it is a DID. The `grant` event holds the grant only when the grant file names it, and holds `unparsed:<length>` in place of any other agent id or grant. A request the broker cannot parse gets a 400 that says what is missing.

Things to know:

- The grant file is read at start. Restart the broker after any edit, including adding an agent to `crl.entries`.
- A file the broker cannot apply as written stops the start with the reason: a key it does not read, a repeated key, a misspelled predicate, an OASB floor it cannot rank. It does not start without the part it could not read.
- A binding whose `providerId` is not under `providers` loads, and every request for that grant is denied. The audit log records `provider-not-registered`.
- A token endpoint that refuses the exchange is recorded by the `error` code of its answer. The agent gets the same `403 {"error":"denied"}`, and the answer's description and error page are not recorded or shown anywhere:
  - `provider-refused-client`: `invalid_client`. The endpoint did not accept the broker as a client. Check `clientId`, and that the broker's public key is registered for that client.
  - `provider-refused-grant`: `invalid_grant`. The endpoint did not accept the broker assertion. Check that it trusts the broker's public key and `assertion.issuer`.
  - `provider-refused-scope`: `invalid_scope` or `invalid_target`. The endpoint does not grant the binding's `scope` or `audience` to this client.
  - `provider-refused`: any other code, or none.
  A token endpoint that cannot be reached, or that answers with no token, is recorded as `provider-error`.
- A binding with `fields` returns the downstream's JSON answer with a real value only at the listed paths. Every other value is replaced by a stand-in of the form `stand-in:<type>:<32 hex characters>`, the same for equal values within one answer and different in the next. The `grant` event holds `replacedValues`, the number of values replaced, and none of the values. An answer that is not JSON, or is JSON of more than 1 MiB, is denied and recorded as `answer-unreadable`: the operation ran, and none of its answer is returned. A binding without `fields` returns the answer as before. Paths, stand-ins and the output of a run: [Let the agent read only some fields](broker-proxy.md#let-the-agent-read-only-some-fields).
- A binding with `labels` and `labelMap` returns the answer with a real value only where the label map gives the field a label the binding names. A field with no label is withheld under every binding. The `grant` event holds `upstream`, `labelCounts` (per label, the values served and withheld) and `unlabelled`, and none of the values. A binding carries `fields` or `labels`, not both. Maps, labels and stand-ins: [Let the agent read by label](broker-proxy.md#let-the-agent-read-by-label).
- A binding with `guard` has the named guard read the agent's request before it is sent and the answer before it is returned. A match in the answer is replaced by `stand-in:guard:<class>`. A match in the request is replaced or the request is refused, as `guard.outbound` says. A match of `credential-patterns` runs to the next white space, quote or backtick, or to the end of the text; a value that holds one of those is replaced up to it, and what follows is left as written. A private key block is one match from its `BEGIN PRIVATE KEY` line through its `END PRIVATE KEY` line, and to the end of the text where no such line follows. A guard that fails, takes longer than its time bound or cannot read the text is a refusal. The `grant` event holds `guardOutbound` and `guardInbound`, each with counts by class and no value. A refusal by a guard is answered `403 {"error":"denied"}` like every other denial, and is recorded under a `guard-` code the agent is not given: the codes are in [Refused under a grant](#refused-under-a-grant). A guard sees what one of its rules describes and nothing else. Guards, codes and the command's input and output: [Put a guard on what enters and what leaves](broker-proxy.md#put-a-guard-on-what-enters-and-what-leaves).
- `broker status` does not report grants. The two start lines above are where the loaded counts appear.

## Check a provider against the real system

`broker check` tells you whether a provider in the grant file works, from the answers of the provider and the API themselves. It takes the provider's binding from the grant file, exchanges a broker assertion at the provider's token endpoint as a grant would, and makes one `GET` on the binding's `audience` with the token it got:

```bash
npx secretless-ai broker check orders-idp --path /orders
```

```
  ok: orders-idp exchanged the broker assertion for a token (expires in 300 s), and https://api.orders.example.com answered 200. The provider's log shows this check as did:opena2a:agent:example/broker-check.
```

| Option | What it does |
|--------|--------------|
| `<id>` | The provider to check, by its id under `providers`. |
| `--grant <grant://name>` | The binding to check. Needed when several bindings name the provider; the refusal without it lists their grants. |
| `--path <path>` | The path of the `audience` the `GET` is made on, starting with one `/`. Default `/`. A path that would leave the audience's origin, such as `//other.example/x`, is refused before any request. |
| `--grant-file <path>` | The grant file. Default `~/.secretless-ai/broker-grants.json`. |

The check needs no running broker and changes nothing. Its one API call is a `GET`. It writes no file: it refuses a grant file whose assertion key does not exist yet rather than create one. It writes nothing to the broker's audit log. The provider's own log is where a check shows: every check's assertion has the `sub` `did:opena2a:agent:example/broker-check`, the binding's `match.trustClass` as `trust_class`, the binding's `match.minTrustLevel` (or 0) as `trust_level`, and an empty `issuer_chain`. That is what the least trusted agent the binding admits would send.

`ok:` is printed only when both answers were good: the provider gave a token, and the API answered 2xx. The command exits 0 then. It exits 1 on a `failed:` line, and exits 2, before any request, on an argument it cannot act on or when there is no grant file. No token, assertion or API response body is printed; of the API's answer you see only its status.

| Line | What to look at next |
|------|----------------------|
| `failed: <id> could not be reached at <tokenEndpoint> (connection refused)`, or `(timeout)` | The provider's `tokenEndpoint` (or `adapterOptions`) in the grant file, and that this machine can reach it. |
| `failed: <id> refused the client (invalid_client).` | The provider's `clientId`, and that the broker's public key is registered with the provider for that client. |
| `failed: <id> refused the broker assertion (invalid_grant).` | That the provider trusts `assertion.issuer` and the broker's public key, that it accepts the binding's `audience`, and that this machine's clock is right. |
| `failed: <id> refused the scope (invalid_scope).` | The binding's `scope`: the provider must grant it to this client. |
| `failed: <id> refused the exchange (status <status>).` | Any other refusal, by its status and `error` code if it has one. Find the request in the provider's log by its `sub`. |
| `failed: <audience> answered <status> to the issued token.` | The binding's `audience` and `scope`: the token was issued, and the API did not accept it for that path. A 404 can mean only that `--path` names nothing; give a path the API serves. |

## Publish the broker's keys at its issuer URL

Registering the public key by hand works for an identity provider that stores a key. One that trusts the broker by its issuer URL reads two files from that URL instead: a discovery document that says where the keys are, and the key set. `broker issuer export` writes both from the grant file and the signing key:

```bash
npx secretless-ai broker issuer export --out ./issuer-site
```

```

  Secretless Broker: issuer export

  Grant file:    /Users/you/.secretless-ai/broker-grants.json
  Issuer:        https://broker.example.com
  Current key:   broker-key-1
  Previous key:  none on record

  Publish each file at its URL, unchanged:

    /Users/you/issuer-site/.well-known/openid-configuration
      https://broker.example.com/.well-known/openid-configuration
    /Users/you/issuer-site/.well-known/jwks.json
      https://broker.example.com/.well-known/jwks.json

```

Step by step, with the files it writes, a key change and its refusals: [Publish the broker's discovery document and key set](broker-issuer-export.md).

The command loads the grant file as `broker start` does (`--grant-file <path>` names another than the default), writes the two files, and serves nothing. Publish `issuer-site/.well-known/` on the host of `assertion.issuer`, so that each file answers at the URL printed under it. The files hold public keys only.

The export is refused, exits 1 and writes nothing, when there is no grant file, or when `assertion.issuer` is not an `https` URL, or carries a user name, a password, a query, a fragment or a trailing slash. A verifier compares the `iss` of an assertion with the issuer character for character. The broker itself still starts with such an issuer.

### Change the signing key

1. Put the new key in the key file, or delete the key file to have the broker create one, and give the new key a new `assertion.keyId` in the grant file.
2. Restart the broker. It finds the new key and keeps the old public key beside the key file, in `broker-assertion.key.previous.pub.json`, with the time.
3. Run `broker issuer export` again.
4. Publish both files.

For 24 hours from the restart the key set holds both keys, so an assertion the old key signed verifies until it expires. An export made after that holds the current key alone, so export and publish once more to take the old key down. The export is refused when the key changed and `assertion.keyId` did not: a verifier finds a key by its id, and one that holds the old key under that id refuses the new key's assertions.

If the old key may have been exposed, do not publish it. Whoever holds it could sign as the broker for as long as it is in the key set:

```bash
npx secretless-ai broker issuer export --out ./issuer-site --no-previous
```

Like every export, it exits 1 and writes neither file when there is no grant file.

The key set then holds the current key alone, and an assertion the old key signed stops verifying once the files are published. The output says that the previous key was left out. Its file is kept.

## AIM-connected mode

If you run an AIM server and want trust-score / capability policy constraints to work:

```bash
npx secretless-ai secret set SECRETLESS_AIM_TOKEN
npx secretless-ai run --only SECRETLESS_AIM_TOKEN -- npx secretless-ai broker start --aim-url https://aim.oa2a.org
```

`secret set` asks for the token with input hidden (or reads it from a pipe), and `run --only` gives it to the broker in its environment. `--aim-token` also takes the token, but a value on the command line shows in `ps aux` and stays in shell history.

Check AIM wiring:

```bash
npx secretless-ai broker status
```

```
  AIM:          configured (reachable)
```

Three possible AIM states:

| Status | Meaning |
|--------|---------|
| `not configured` | `--aim-url` was not passed |
| `configured (reachable)` | AIM responded to `/health` at startup |
| `configured (unreachable)` | `--aim-url` set but AIM did not respond. Trust-score / capability constraints will never be satisfied, and every grant is denied, until AIM comes back |

With `--aim-url` set, every grant is denied while AIM cannot answer for the agent: when it does not answer, times out, answers 5xx or a 4xx other than 404, or sends a body the broker cannot read as the agent's identity. `broker start` prints `Grants are denied until AIM answers.` under the `AIM:` row when AIM did not answer at start. `/resolve` is not changed: it decides as with no identity.

A rule that sets `minTrustScore` or `requireCapability` is met only by an agent AIM has verified: the `status` in AIM's answer is `verified`. Any other agent is refused with `rule-agent-unverified`, whatever its trust score and capabilities. A rule that sets neither does not read the agent's status.

If AIM returns 4xx on agent identity lookups (typically 401 from a missing or bad token), an `aim_auth_error` event lands in `~/.secretless-ai/broker-audit.log` with the status and URL. Check the audit log if your trust-score rules appear to never match.

Every grant refused while AIM is down or does not know the agent, how to recognise each case and the step that fixes it: [Grants checked against AIM](broker-aim-grants.md).

## Audit log

Every resolve, every auth failure, every startup and shutdown: `~/.secretless-ai/broker-audit.log`, one JSON event per line.

```bash
tail -f ~/.secretless-ai/broker-audit.log
```

```json
{"timestamp":"...","eventType":"resolve","agentId":"scan-01","credentialName":"GITHUB_TOKEN","policyId":"scanner-github-readonly","result":"allowed","reason":"rule-allow","latencyMs":3,"prevHash":"...","sig":"..."}
{"timestamp":"...","eventType":"auth","agentId":"unknown","credentialName":"","policyId":"","result":"denied","reason":"auth-refused-http","latencyMs":0,"prevHash":"...","sig":"..."}
```

Every record's `reason` is a code from one closed set, `AUDIT_REASONS` in `src/broker/types.ts`: the `grant` codes, then the codes below. No record carries an address, an AIM URL, or a module loader's or store's message, and a record holds an id or a name an agent sent only in the parsed forms this page describes. The detail a code stands for is on your own terminal: the table says where.

A `resolve` record holds the `agentId` as sent only when it is at most 128 bytes and is a DID or a name of letters, digits, `.`, `_`, `~` and `-`. It holds the `credentialName` as sent only when the broker returned a value for it or a rule's `credentialSelector` is exactly that name. Any other value is written as `unparsed:<length>`, its length in bytes: a request for `PROD_DB_PASSWORD` that a `PROD_*` rule denies is recorded as `unparsed:16`. The policy decision, the AIM lookup and the store read use the values as sent, and the 403 body the agent receives still carries the decision as text.

| Code | Written when | Where to look |
|------|--------------|---------------|
| `broker-started`, `broker-stopping` | The broker started, or is stopping (`startup`, `shutdown`) | `npx secretless-ai broker status` |
| `auth-refused-socket`, `auth-refused-http` | A request came without the broker's bearer token, on the Unix socket or the HTTP port (`auth`) | The client must send the token in `~/.secretless-ai/broker.token`; each start writes a new one ([Authenticate to the broker](#authenticate-to-the-broker)) |
| `aim-unreachable` | AIM did not answer the reachability probe at start (`aim_unreachable`) | `npx secretless-ai broker status` shows AIM as `configured (unreachable)`; check the `--aim-url` value |
| `aim-unauthorized`, `aim-forbidden` | AIM answered 401 or 403 to the broker (`aim_auth_error`) | The `--aim-token` value |
| `aim-not-found` | AIM answered 404: it holds no agent by the id the broker looked up (`aim_auth_error`) | The agent's registration in AIM, and the `agentId` the agent sends |
| `aim-rate-limited`, `aim-client-error` | AIM answered 429, or another 4xx (`aim_auth_error`) | AIM's own log for the request |
| `aim-agent-unknown` | AIM answered 404 for the agent, and the grant was denied (`grant`) | The agent's registration in AIM |
| `aim-lookup-unavailable` | AIM gave no usable answer for the agent, and the grant was denied (`grant`) | The `aim_auth_error` or `aim_unreachable` records beside it, and `npx secretless-ai broker status` |
| `proxy-agent-credential-unreadable` | A call to `/g/<grant>/...` came, and the broker could not read the agent's credential from the `--agent-atx` file; the call was refused with a 503 (`proxy`) | `ls -l <the --agent-atx path>`: the file must exist, hold the credential as one JSON object, and be readable by you only ([Point an agent's API base URL at the broker](#point-an-agents-api-base-url-at-the-broker)) |
| `scanner-unavailable-resolve`, `scanner-unavailable-grant` | The duplicate-member scanner (`@opena2a/atx-verify`) did not load, and the request was refused with a 503 (`error`) | Run `node -e "import('@opena2a/atx-verify').then(() => console.log('ok'))"` where the broker runs: it prints the loader's message |
| `rule-allow`, `rule-deny` | The rule named in `policyId` allowed or denied (`resolve`) | That rule in your policy file |
| `rule-default-deny` | No allow rule matched (`resolve`) | [Write a policy](#write-a-policy) |
| `rule-outside-time-window` | The rule's `timeWindow` does not hold the broker's local time (`resolve`) | The rule's `timeWindow` |
| `rule-agent-unverified` | The rule sets `minTrustScore` or `requireCapability`, and AIM knows the agent and has not verified it (`resolve`) | The agent's status in AIM: only `verified` counts |
| `rule-trust-score-no-identity`, `rule-capability-no-identity` | The rule sets `minTrustScore` or `requireCapability`, and AIM gave no identity for the agent (`resolve`) | The `aim_auth_error` or `aim_unreachable` records beside it, and `npx secretless-ai broker status` |
| `rule-trust-score-below-minimum` | The agent's AIM trust score is below the rule's `minTrustScore` (`resolve`) | The agent's trust score in AIM |
| `rule-capability-missing` | The agent's AIM capabilities lack the rule's `requireCapability` (`resolve`) | The agent's capabilities in AIM |
| `rule-rate-limit-exceeded` | The agent read the name more times in a minute than the rule's `rateLimit` allows (`resolve`) | The rule's `rateLimit` |
| `rule-scope-expanded` | The rule sets `scopeCheck`, and the credential holds a permission its baseline lacks (`resolve`) | `npx secretless-ai scope check <NAME>` lists what was added |
| `rule-scope-no-baseline` | The rule sets `scopeCheck`, and no baseline of the credential's provider is stored (`resolve`) | `npx secretless-ai scope list` |
| `rule-scope-lookup-failed`, `rule-scope-lookup-timed-out` | The rule sets `scopeCheck`, and the provider gave no complete answer, or none within 5 seconds (`resolve`) | [Deny a credential whose permissions grew](#deny-a-credential-whose-permissions-grew) |
| `credential-not-found` | The policy allowed the request, and the store holds no value for the name; the agent got a 404 (`resolve`) | `npx secretless-ai secret list` lists the names the store holds |
| `backend-error` | The store failed while reading the name; the agent got a 500 (`resolve`) | `npx secretless-ai secret show <NAME>` reads that name from the same store on your terminal and prints the store's error there. It never prints the value |
| `credential-requested`, `credential-granted`, `credential-denied`, `credential-expired-after-use`, `credential-expired-unused`, `credential-revoked`, `credential-rotated`, `credential-leak-detected` | An application that embeds `CredentialEventEmitter` emitted the event of that type | That application |

Every line is signed. `sig` is an Ed25519 signature over the line without `sig`, and `prevHash` is the SHA-256 of the line before it in the same file (all zeros for the first line), so changing, inserting, moving or removing a line makes verification fail at the first line it affects. The broker creates the signing key on its first write: `broker-audit.log.key` (readable by you only) and its public half `broker-audit.log.pub`, both beside the log. Verify a log from Node:

```js
const fs = require('fs');
const { verifyAuditLog } = require('secretless-ai');
const log = `${process.env.HOME}/.secretless-ai/broker-audit.log`;
console.log(verifyAuditLog(log, fs.readFileSync(`${log}.pub`, 'utf-8')));
// { valid: true, records: 2 }
// on failure: { valid: false, records: 2, failedLine: 3, reason: 'record is not signed' }
```

To verify against a key an attacker on this machine cannot replace, copy `broker-audit.log.pub` somewhere else and pass that copy. Verification cannot show that lines were cut from the end of a file, and it does not hold against someone who can read `broker-audit.log.key`. A log written by an earlier version starts with unsigned lines and fails at line 1; move it aside to start a log that verifies. After a rotation each file starts its own chain, so verify `broker-audit.log.1` and the others one file at a time.

## Client integration

An agent resolving a credential from the broker makes a POST with its agent ID and the credential name. Example in shell:

```bash
TOK=$(cat ~/.secretless-ai/broker.token)
curl -s -X POST \
  -H "Authorization: Bearer $TOK" \
  -H "Content-Type: application/json" \
  -d '{"agentId":"scan-01","credentialName":"GITHUB_TOKEN"}' \
  http://127.0.0.1:19421/resolve
```

```json
{"value":"ghp_..."}
```

Denied requests return HTTP 403 with a reason ([what each one means and what to change](#refused-by-a-policy-rule)):

```json
{"error":"Access denied","reason":"No matching allow rule (default deny)"}
```

## Point an agent's API base URL at the broker

`/grant` asks the agent to build a request its API client never sends. The proxy route takes that step away: the agent keeps calling its API the way it always has, and only the base URL changes. A call to `/g/<grant>/<path>` runs as an operation under `grant://<grant>`, with the checks, the audit record and the denial of `/grant`. The broker is the one place that holds the credential and adds it.

Put the agent's signed ATX credential in a file that only you can read, and name it at start, beside a grant file ([Grants](#grants-run-an-operation-without-handing-over-the-credential)):

```bash
chmod 600 ~/.secretless-ai/agent.atx.json
npx secretless-ai broker start --agent-atx ~/.secretless-ai/agent.atx.json
```

The start screen prints one more row when the route is on:

```
  Proxy:        on, http://127.0.0.1:19421/g/<grant>/
```

`broker start` exits 1, and no broker is left running, when the credential file does not exist.

The agent's API base URL is then `http://127.0.0.1:19421/g/<grant>`, and the bearer token it sends is the broker token:

```bash
TOK=$(cat ~/.secretless-ai/broker.token)
curl -s -H "Authorization: Bearer $TOK" \
  "http://127.0.0.1:19421/g/orders-db/orders?customer=c-123"
```

```json
{"rows":[{"id":1,"customer":"c-123","total":42}]}
```

With the grant file above, the API at `https://api.orders.example.com` received `GET /orders?customer=c-123` with the scoped token, and the agent received the API's status and body. For an agent that reads its settings from the environment, set the variable its client reads the base URL from to `http://127.0.0.1:19421/g/orders-db`, and the one it reads its API key or bearer token from to the content of `~/.secretless-ai/broker.token`. Each start of the broker writes a new token.

How a request becomes an operation:

| Part of the request | What the broker does with it |
|---------------------|------------------------------|
| `Authorization: Bearer <broker token>` | Checked as on every route. Without it the answer is 401. It is never sent to the API |
| `<grant>`, the first segment after `/g/` | The grant `grant://<grant>`, as written. A grant the grant file does not name is denied |
| Method | `GET`, `POST`, `PUT`, `PATCH` or `DELETE`. Any other answers 405 |
| The path after the grant | The operation's path, `/` when there is none. A path that would leave the binding's `audience` is denied and nothing is sent |
| Query | The operation's query. A parameter that appears twice answers 400 |
| Body | Sent on as JSON. The request must carry `Content-Type: application/json`, or the answer is 415. A body that repeats a member, or is not JSON, answers 400. The limit is 64 KB |

What is not forwarded:

- **Request headers.** No header the agent sends reaches the API, `Authorization`, `Cookie` and `X-Api-Key` included. The broker builds the request's headers itself: `Authorization` with the scoped token, `Accept: application/json`, and `Content-Type: application/json` when there is a body.
- **Bodies that are not JSON.** A form, a file upload or plain text is refused with a 415 and not sent.
- **Response headers.** The answer carries the API's status and body and none of its headers. A body the broker could read as JSON comes back as `application/json`, and any other as `text/plain`. Streamed and binary responses are not supported.
- **Values a binding's `fields` does not name.** When the binding lists `fields`, every other value of the API's JSON answer is replaced by a stand-in before the answer is returned, and an answer that is not JSON is denied ([Let the agent read only some fields](broker-proxy.md#let-the-agent-read-only-some-fields)).
- **Values a binding's `labels` do not name, and values with no label.** When the binding names `labels`, a value is returned only where the label map gives its field one of those labels. Every other value is replaced by a stand-in. A value the upstream puts inside free text of an allowed field is not seen by labels ([Let the agent read by label](broker-proxy.md#let-the-agent-read-by-label)).

Things to know:

- One broker serves one agent through this route: the agent whose credential is in the `--agent-atx` file. Other agents keep using `/grant`.
- The file must exist at start and must not be readable or writable by other users, or the broker does not start. It is read again on each call, so a renewed credential written to the same path is used without a restart. When a call finds the file missing, open to other users, or not a credential, the answer is a 503 and the audit log records `proxy-agent-credential-unreadable`.
- A denial is `403 {"error":"denied"}`, as on `/grant`, with the reason in the audit log's `grant` event. A 403 that the API itself answers comes back with the API's body.
- Without `--agent-atx`, or without a grant file, `/g/` answers 404. With `--agent-atx` and no grant file, the start screen prints `Proxy: off, no grant file`.
- `broker status` does not report the route. The `Proxy:` row of the start screen is where it appears.

## When a call is refused

Find the reason you were shown in one of the two tables below. The policy file and the grant file are read at start, so restart the broker after you change either one.

### Refused by a policy rule

A `/resolve` call the policy refuses gets a 403 whose `reason` is one of these sentences. The `resolve` record in the [audit log](#audit-log) holds the code beside it, and the rule's `id` in `policyId`. The names and numbers here come from an example rule, and yours show your own. The first `allow` rule that matches the agent and the credential name decides: when one of its constraints fails, no later rule is tried.

| Reason | Code | What it means | What to change |
|--------|------|---------------|----------------|
| `No matching allow rule (default deny)` | `rule-default-deny` | No rule matches both the agent ID and the credential name of the request. | Add an `allow` rule whose `agentSelector` and `credentialSelector` match them. |
| `Denied by rule "scanner-github-readonly"` | `rule-deny` | The named `deny` rule matches the request, and `deny` rules are checked before every `allow` rule. | Narrow that rule's `agentSelector` or `credentialSelector`, or remove the rule, and have an `allow` rule that matches. |
| `Outside allowed time window (09:00-18:00)` | `rule-outside-time-window` | The time on the broker's machine, in its local time zone, is not in the rule's `timeWindow`. | Widen the rule's `timeWindow`, or make the call inside it. |
| `AIM has not verified this agent` | `rule-agent-unverified` | The rule sets `minTrustScore` or `requireCapability`, and the agent's status in AIM is not `verified` (it is `pending`, `suspended` or `revoked`, or the answer gives none). | If the agent should have access, verify it in AIM. AIM's answer is cached for 60 seconds. |
| `Trust score required (min 0.7) but no agent identity available` | `rule-trust-score-no-identity` | The rule sets `minTrustScore`, and the broker has no identity for the agent from AIM. | Start the broker with `--aim-url`, register the agent in AIM and check that AIM answers, or remove `minTrustScore` from the rule. |
| `Trust score 0.5 below minimum 0.7` | `rule-trust-score-below-minimum` | The trust score AIM gives the agent is lower than the rule's `minTrustScore`. | Raise the agent's trust score in AIM, or lower the rule's `minTrustScore`. |
| `Capability "deploy" required but no agent identity available` | `rule-capability-no-identity` | The rule sets `requireCapability`, and the broker has no identity for the agent from AIM. | Start the broker with `--aim-url`, register the agent in AIM and check that AIM answers, or remove `requireCapability` from the rule. |
| `Agent lacks required capability "deploy"` | `rule-capability-missing` | The capabilities AIM lists for the agent do not include the rule's `requireCapability`. | Give the agent that capability in AIM, or change the rule's `requireCapability`. |
| `Rate limit exceeded (30/min)` | `rule-rate-limit-exceeded` | The agent has already used the rule's `rateLimit` for this credential name in the last 60 seconds. | Wait until older calls are more than 60 seconds old, or raise the rule's `rateLimit.maxPerMinute`. |
| `Scope check: the permission lookup failed` | `rule-scope-lookup-failed` | The rule sets `scopeCheck`, and the broker could not read the credential's full permissions at its provider ([when that happens](#deny-a-credential-whose-permissions-grew)). | Run `npx secretless-ai scope check <NAME>` with the broker's environment and fix the error it prints, or remove `scopeCheck` from the rule. |
| `Scope check: the permission lookup ran out of time` | `rule-scope-lookup-timed-out` | The rule sets `scopeCheck`, and the provider did not answer within 5 seconds. | Call again once the provider answers in time, or remove `scopeCheck` from the rule. |
| `Scope check: no baseline is stored for this credential` | `rule-scope-no-baseline` | The rule sets `scopeCheck`, and the broker's user has no baseline for the name, or has one of another provider. | Save one with `npx secretless-ai scope discover <NAME>`, as the user the broker runs as. |
| `Scope check: the credential holds permissions its baseline does not` | `rule-scope-expanded` | The credential gained a permission since its baseline was saved. | Take the added permission away at the provider, or accept it by running `npx secretless-ai scope discover <NAME>` again. |

### Refused under a grant

A refused call to `/grant` or `/g/<grant>/...` gets `403 {"error":"denied"}` and no reason. The reason is the code in the `grant` record of the [audit log](#audit-log). `match`, `resolve`, `trust` and `providers` below are sections of the [grant file](#grants-run-an-operation-without-handing-over-the-credential).

The agent's credential did not verify:

| Code | What it means | What to change |
|------|---------------|----------------|
| `atx-unsupported-version` | The credential's `atcVersion` is neither `1.0` nor `1.1`. | Have the issuer issue a version 1.1 credential. |
| `atx-expired` | The credential's `expiresAt` is in the past by the broker's clock. | Have the issuer renew the credential, and check the clock of the broker's machine. |
| `atx-revoked` | The credential says it is revoked, or its agent is listed in `trust.crl.entries`. | If the agent should have access, remove its entry from `trust.crl.entries`, or have the issuer issue a credential that is not revoked. |
| `atx-untrusted-issuer` | The credential's `issuerDid` is not in `trust.trustedIssuers`. | If you trust that issuer, add its DID to `trust.trustedIssuers` and its key to `trust.publicKeys`. |
| `atx-signature-invalid` | The credential has no Ed25519 signature, or has one that no key in `trust.publicKeys` for its issuer verifies. | Put the issuer's current public key in `trust.publicKeys`, and present the credential exactly as it was issued. |
| `atx-malformed` | The credential has an `expiresAt` that is not a timestamp, or content its signature cannot be checked over. | Present the credential exactly as it was issued, or have the issuer issue it again. |
| `atx-rejected` | The verifier refused the credential and gave no cause this version knows. | The broker's own verifier always gives one, so look at the verifier your program passes to `GrantResolver`. |
| `atx-verifier-error` | The verifier failed on the credential, as it does when `signatures` is not a list. | Present the credential exactly as it was issued, or have the issuer issue it again. |

AIM or the grant reference stopped the call. The other AIM codes are in [Grants checked against AIM](broker-aim-grants.md):

| Code | What it means | What to change |
|------|---------------|----------------|
| `aim-lookup-error` | The AIM client failed with an error in place of an answer. | The broker's own client answers `aim-lookup-unavailable` instead, so look at the AIM client your program passes to `GrantResolver`. |
| `grant-reference-invalid` | The `grant` in the request is not `grant://` and a name of letters, digits, `.`, `_`, `~` and `-`. | Correct the `grant` the agent sends, or the segment after `/g/`. |

The binding did not accept the credential:

| Code | What it means | What to change |
|------|---------------|----------------|
| `policy-no-binding` | No entry of `bindings` has the grant the agent named. | Add a binding for that grant, or correct the name the agent sends. |
| `policy-capabilities-unsigned` | The credential is version 1.0, whose signature does not cover what a binding matches on. | Have the issuer issue a version 1.1 credential. |
| `policy-no-capability-list` | The credential's `capabilities` is not a list. | Have the issuer issue the credential with `capabilities` as a list. |
| `policy-trust-class-missing` | The credential's `capabilities` do not include the binding's `match.trustClass`. | Have the issuer add that capability, or change `match.trustClass`. |
| `policy-trust-level-not-number` | The binding sets `match.minTrustLevel`, and the credential's `trustLevel` is not a number. | Have the issuer issue the credential with `trustLevel` as a number. |
| `policy-trust-level-below-minimum` | The credential's `trustLevel` is lower than the binding's `match.minTrustLevel`. | Present a credential with a higher `trustLevel`, or lower `match.minTrustLevel`. |
| `policy-oasb-level-absent` | The binding sets `match.oasbLevel`, and the credential has no `scanSummary.oasbLevel`. | Have the issuer issue the credential with its OASB level, or remove `match.oasbLevel`. |
| `policy-oasb-level-unrankable` | The credential's `scanSummary.oasbLevel` is not `L1`, `L2` or `L3`. | Have the issuer issue the credential with one of those levels. |
| `policy-oasb-level-below-floor` | The credential's OASB level is lower than the binding's `match.oasbLevel`. | Present a credential with a higher level, or lower `match.oasbLevel`. |
| `policy-denied` | The grant policy refused the call and gave no cause this version knows. | The broker's own policy always gives one, so look at the policy your program passes to `GrantResolver`. |
| `policy-error` | The grant policy failed with an error in place of a decision. | Look at the policy your program passes to `GrantResolver`, if it passes one of its own. |

The binding accepted the credential, and a later step failed. `provider-not-registered`, `provider-error`, the `provider-refused` codes and `answer-unreadable` are under [Grants](#grants-run-an-operation-without-handing-over-the-credential):

| Code | What it means | What to change |
|------|---------------|----------------|
| `provider-mode-unsupported` | The binding's `resolve.mode` is not one its provider has. | Set `resolve.mode` to `exchange`, the one mode a provider in the grant file has. |
| `provider-returned-no-credential` | The provider answered the broker without a credential. | A provider in the grant file never does this, so look at the provider your program registers. |
| `operation-path-refused` | The operation's path does not start with exactly one `/` or would leave the origin of `resolve.audience`, or `resolve.audience` is not a URL. Under a binding with a `guard` the same path is refused earlier, before a token is asked for, as `guard-outbound-unreadable`. | Send a path such as `/orders`, and check that `resolve.audience` is a full URL such as `https://api.orders.example.com`. |
| `operation-not-canonical` | The operation holds a value that has no JSON form, so the broker could not commit to it, and nothing was sent. | Send only valid JSON values; this check runs only when your program's own downstream caller delivers salts. |
| `downstream-error` | The broker's call to `resolve.audience` failed or got no answer in time. | Check that the broker's machine can reach `resolve.audience`, and check at the API whether the operation ran before you send it again. |

The binding names a `guard`, and the guard refused the call. `guardOutbound` and `guardInbound` of the same record hold the counts. More on each in [A guard that cannot read is a refusal](broker-proxy.md#a-guard-that-cannot-read-is-a-refusal):

| Code | What it means | What to change |
|------|---------------|----------------|
| `guard-outbound-refused` | The guard matched in the agent's request, and the binding's `guard.outbound` is `refuse` or the match is in the path. Nothing was sent. | Send the request without the value the guard matched. To send a match in the query or the body as a stand-in, set `guard.outbound` to `replace`. |
| `guard-outbound-failed` | The guard failed on the request: it threw, its command exited with an error, or its answer was not a list of findings. Nothing was sent. | Run the guard's command by hand on the input the [proxy page](broker-proxy.md#a-command-as-the-guard) shows, and correct it. |
| `guard-outbound-timed-out` | The guard took longer than its time bound on the request. Nothing was sent. | Make the command faster, or raise its `timeoutMs` under `guards`, up to 10000. |
| `guard-outbound-unreadable` | The request is not something the guard can read whole: a body nested more than 128 levels deep, a path that does not percent-decode, or a path the broker would not send (it does not start with exactly one `/`, or it would leave the origin of `resolve.audience`). Nothing was sent, and no token was asked for. The guard's own bound of 1 MiB of text is not reached by a request: the broker reads 64 KB of a request body, and closes the connection on a larger one with no answer and no `grant` event. | Send a path such as `/orders` whose every `%` is followed by two hexadecimal digits that decode to UTF-8, and a body nested less deeply. |
| `guard-inbound-failed` | The guard failed on the answer. The operation ran, and none of its answer was returned. | As for `guard-outbound-failed`. Check at the API whether the operation ran before you send it again. |
| `guard-inbound-timed-out` | The guard took longer than its time bound on the answer. The operation ran, and none of its answer was returned. | As for `guard-outbound-timed-out`. |
| `guard-inbound-unreadable` | The answer is not something the guard can read whole: the API stated a `Content-Encoding`, its bytes are not UTF-8, or it holds more than 1 MiB of text. The operation ran, and none of its answer was returned. | Have the API answer in UTF-8 with no encoding, or ask for less in one call. |

A call can also be refused with a 401 or a 503 before any of these checks, and a `/resolve` call the policy allowed can still end in a 404 or a 500. Their codes are in the table of the [audit log](#audit-log). A 404 for a route the broker does not serve has no record: see [Troubleshooting](#troubleshooting).

## Stop

```bash
npx secretless-ai broker stop
```

The daemon removes the socket, pid file, and auth token on shutdown.

## Troubleshooting

- **`broker status` shows `Resolve: off, no policy file` but I have a policy file**: the daemon found no file at `~/.secretless-ai/broker-policies.json` when it started, and none was passed with `--policy-file`. Check the path, then restart the daemon. `Resolve: on` with `(0 rules)` means the file loaded and holds no rule. The daemon reads the file at start, so restart it after edits.
- **`/resolve` answers 404**: the broker loaded no policy file, or was started with `--no-resolve`. The `Resolve:` row of `broker start` or `broker status` says which. To serve `/resolve`, put the policy file at `~/.secretless-ai/broker-policies.json` or pass `--policy-file <path>`, and start without `--no-resolve`.
- **All `/resolve` calls return 403 "default deny"**: write an `allow` rule that matches your `agentId` and `credentialSelector`. The `resolve` record carries `rule-default-deny`. It holds the `agentId` as sent when the id is a name or a DID of at most 128 bytes, and holds `unparsed:<length>` in place of a `credentialName` that no rule's `credentialSelector` names exactly. The exact input is in the agent's configuration and its request.
- **AIM shows `configured (unreachable)`**: probe the URL yourself: `curl -s -o /dev/null -w "%{http_code}\n" <aim-url>/health`. Common causes: wrong URL, network segmentation, AIM not deployed to that host.
- **`broker start` reports `Broker socket path ... is <n> bytes long`**: the socket is created at `~/.secretless-ai/broker.sock`, and `broker start` refuses a socket path longer than the limit the Node it runs under listens within: 108 bytes on Linux; on macOS, 253 bytes under a Node whose libuv (`node -p process.versions.uv`) is 1.53.0 or later, as Node 26.12.0 bundles, and 104 bytes under an earlier one. Count the bytes with `printf %s "$HOME/.secretless-ai/broker.sock" | wc -c`. Start the broker with `HOME` set to a directory whose path is at most 226 bytes on macOS under libuv 1.53.0 or later, 77 bytes under an earlier one, or 81 bytes on Linux (the limit less the 27 bytes of `/.secretless-ai/broker.sock`); it then keeps its files in that directory's `.secretless-ai`.

## Next steps

- [Bring Your Own Vault](bring-your-own-vault.md): Connect the broker to HashiCorp Vault or 1Password
- [Team Setup](team-setup.md): Shared backend + CI/CD
- [Protect My Credentials](protect-my-credentials.md): The simpler flow when you don't need the daemon
