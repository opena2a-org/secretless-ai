# Connect the broker to your identity provider: the token exchange

**Time:** 10 minutes, once your identity provider has a client for the broker
**Prerequisites:** Node 20.19+, a source build of secretless-ai (see [Which version has it](#which-version-has-it)), and an OAuth token endpoint that accepts an RFC 8693 token exchange

When an agent asks the broker for a grant, the broker does not hand the agent a credential. It signs an assertion about the agent, exchanges it at your identity provider's token endpoint for a short-lived scoped token, calls the API with that token itself, and returns only the API's answer. This page is about the middle step, the **exchange**: how the grant file names your token endpoint, how the broker proves to the token endpoint that it is the client you registered, and what you see when the token endpoint says yes or no.

## When you need this

You need this page when you move from `broker try`, which runs a grant against stand-ins on loopback ([Run the broker: See one grant work first](run-broker.md#see-one-grant-work-first)), to a token endpoint of your own. Read it if:

- your identity provider has a token endpoint and you need to know which grant file fields point the broker at it;
- your identity provider requires the broker to authenticate as an OAuth client;
- a grant is refused and the audit log says `provider-refused-client`, `provider-refused-grant`, `provider-refused-scope`, `provider-refused` or `provider-error`.

## Which version has it

The exchange with client authentication and the `adapter` field were merged on 2026-12-04 (#615). `package.json` in the repository reads `0.23.1`, and `CHANGELOG.md` mentions neither `adapter` nor `clientId` under any heading. Its newest released heading is `0.23.0` (2026-08-19). So the published package may not have them. Until a release lists them, build from source, as [Install: From source](../install.md#from-source) shows:

```bash
git clone https://github.com/opena2a-org/secretless-ai.git
cd secretless-ai
npm install
npm run build
```

Run every command on this page in the `secretless-ai` folder. If you use a published package that has these fields, write `npx secretless-ai` wherever this page says `node dist/cli.js`.

## What the output on this page is

Every output block below was produced by running the built CLI from a source build on one machine, with a temporary home folder and no account, provider or real credential. Two kinds of stand-in answered, both on loopback:

- `broker try` uses its own stand-in token endpoint and API.
- `broker check` was run against a small stand-in token endpoint and API started for this page. The token endpoint answered at the path the `okta` adapter builds, issued a random token made at run time when the form carried the expected `client_id` and a client assertion, and answered `401 {"error":"invalid_client"}` in the refusal run. It is not a recording of any vendor's answer.

The home folder and the folder the grant file was in are shown as `/Users/you`. Nothing else in the output was changed. The ports differ from run to run.

## What must be in place first

1. **A grant file** with `trust`, `assertion`, `providers` and `bindings`. [Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential) describes each section. The default path is `~/.secretless-ai/broker-grants.json`; `--grant-file <path>` names another.
2. **The broker's assertion key.** The first `broker start` with a grant file creates it at `~/.secretless-ai/broker-assertion.key` (Ed25519, mode `0600`), or at `assertion.keyFile` when the grant file sets it, and writes its public half beside it as `broker-assertion.key.pub.json`. The broker refuses to start on a key file that other users can read. `broker check` creates no file, so start the broker once before you check.
3. **Your identity provider trusts the broker.** Register the public key from `broker-assertion.key.pub.json` (its `kid` is the grant file's `assertion.keyId`, its `alg` is `EdDSA`) with the provider, or publish it with `broker issuer export` ([Publish the broker's discovery document and key set](broker-issuer-export.md)). Configure the provider to accept the grant file's `assertion.issuer` as the issuer and each binding's `audience`.
4. **A client for the broker, if your provider authenticates clients.** Register a client for the broker, register the same public key for that client, and put its client id in the grant file as `clientId` (see [How the broker authenticates as a client](#how-the-broker-authenticates-as-a-client)).
5. **Network reach.** The machine the broker runs on must reach the token endpoint and the API. Each token request times out after 5 seconds.

## The grant file fields that choose the token endpoint

Each entry under `providers` takes these fields and no others. A field not in this list, a repeated field, or a missing `mode` or token endpoint stops the load with a line that names it.

| Field | What it holds |
|-------|---------------|
| `mode` | Required. Must be `"exchange"`. `"assume"` and `"retrieve"` are refused: this build has no provider for them. |
| `tokenEndpoint` | The URL of the token endpoint, as written. |
| `adapter` | In place of `tokenEndpoint`: the name of an adapter that builds the token endpoint URL. |
| `adapterOptions` | The options the adapter builds the URL from. Read only together with `adapter`. |
| `clientId` | Optional. The client id your identity provider registered for the broker. |

`adapter` is the field that chooses the adapter. A provider takes either `tokenEndpoint` or `adapter`, not both, and it must have one of them. The adapter is used only to build the token endpoint URL when the grant file is loaded. The exchange itself is the same RFC 8693 request whichever way the URL was named.

The values `adapter` accepts in this build:

| `adapter` | `adapterOptions` | Token endpoint it builds |
|-----------|------------------|--------------------------|
| `"okta"` | `orgUrl`, required: the base URL of the organisation. `authorizationServerId`, optional: the id of a custom authorization server, 1 to 128 letters, digits, `_` and `-` | `<orgUrl>/oauth2/v1/token` without `authorizationServerId`, `<orgUrl>/oauth2/<authorizationServerId>/v1/token` with it. Trailing slashes on `orgUrl` are dropped |

That is the only adapter. For any other identity provider, write its token endpoint as `tokenEndpoint`. Whether written or built, the URL must be `https`, or `http` to a loopback address (`localhost`, `127.0.0.1`, `[::1]`), and must not carry a user name or password.

A minimal grant file that names its token endpoint through the adapter and authenticates the broker as a client. The angle-bracketed values are placeholders to replace:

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
    "orders-idp": {
      "mode": "exchange",
      "adapter": "okta",
      "adapterOptions": { "orgUrl": "https://example.okta.com" },
      "clientId": "<the client id registered for the broker>"
    }
  },
  "bindings": [
    {
      "grant": "grant://orders-db",
      "match": { "trustClass": "orders:read", "minTrustLevel": 3 },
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

To name the endpoint directly instead, replace the provider's `adapter` and `adapterOptions` with `"tokenEndpoint": "https://idp.example.com/oauth2/v1/token"`.

The grant file is read once, at start. Restart the broker after any change to it.

## What the broker sends to the token endpoint

For each grant that passes the credential and policy checks, the broker makes one `POST` to the token endpoint, `application/x-www-form-urlencoded`, with:

| Form field | Value |
|------------|-------|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | The broker assertion: a JWT signed with the assertion key, whose claims are `iss` (`assertion.issuer`), `sub` (the agent's verified DID), `aud` (the binding's `audience`), `scope`, `trust_class` (the binding's `match.trustClass`), `issuer_chain`, `trust_level`, `iat`, `exp` (`iat` plus the binding's `ttlSeconds`) and `jti` |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:jwt` |
| `scope` | The binding's `scope` |
| `audience` | The binding's `audience` |
| `requested_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `client_id`, `client_assertion_type`, `client_assertion` | Only when the provider has a `clientId`. See the next section |

The grant file cannot change the token types. The token comes back from the `access_token` member of the answer. Its life is the answer's `expires_in`, capped at the binding's `ttlSeconds`. The token stays in the broker and is never written to the audit log or returned to the agent.

## How the broker authenticates as a client

With `clientId` set, the broker authenticates as that client with a client assertion (RFC 7523). The form carries three more fields:

- `client_id`: the `clientId` from the grant file.
- `client_assertion_type`: `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`.
- `client_assertion`: a JWT signed with the broker's assertion key (`EdDSA`, header `kid` is `assertion.keyId`), whose `iss` and `sub` are the client id, whose `aud` is the token endpoint URL, and whose `exp` is 60 seconds after its `iat`. A new one, with a new `jti`, is signed for each exchange.

The stand-in token endpoint for this page recorded what the broker sent in the `broker check` run below. It received the six RFC 8693 fields above, then `client_id`, `client_assertion_type` and `client_assertion`; the client assertion's `iss` and `sub` were the client id, and its `aud` was `http://127.0.0.1:52927/oauth2/v1/token`, the URL the `okta` adapter built from a loopback `orgUrl`.

**Where the client credential comes from.** The broker's client credential is its assertion key, the file `broker-assertion.key` under `~/.secretless-ai` (or `assertion.keyFile`). It is the same key that signs the broker assertion. Your provider verifies the client assertion with the public half you registered, so the only thing you give the provider is `broker-assertion.key.pub.json`. Refer to the key by that file name; never copy the key file's contents anywhere.

What this build does not support:

- **No client secret.** The grant file has no field for one, and the broker cannot read one from the secretless-ai store or from an environment variable. A provider that only accepts a client secret cannot be used with this build. A `clientSecret` field is refused, as the captured line in [Refusals of the grant file](#refusals-of-the-grant-file) shows.
- **No second key.** The client assertion is always signed with the assertion key. There is no separate client key, and no other signing algorithm than `EdDSA` (Ed25519). Your provider must accept an `EdDSA` client assertion.
- **No other client authentication.** Without `clientId`, the exchange carries no client authentication at all. There is no option for HTTP Basic client authentication or mutual TLS.

## Test the exchange before an agent depends on it

`broker check` runs one exchange against the provider's real token endpoint, with the claims of the least trusted agent the binding admits, then one `GET` on the API with the token. It needs no running broker and writes no file. [Check an exchange provider before you rely on it](broker-check.md) describes it in full.

## What a successful exchange prints

`broker check`, run against the loopback stand-in with the grant file above (adapter `okta`, `orgUrl` on loopback, `clientId` set):

```
$ node dist/cli.js broker check orders-idp --path /orders --grant-file /Users/you/grants.json
  ok: orders-idp exchanged the broker assertion for a token (expires in 300 s), and http://127.0.0.1:52928 answered 200. The provider's log shows this check as did:opena2a:agent:example/broker-check.
```

It exits 0. It prints no token, no assertion and no API response body.

Through the broker's grant path, a successful exchange shows up in two places. The agent receives the API's status and body, `{"result":{"status":...,"body":...}}`, and nothing about the token or the provider. The audit log, `~/.secretless-ai/broker-audit.log`, records the request's `grant` event as `allowed` with the reason `resolved-exchange`. `broker try` runs this path end to end against its stand-ins. A real run:

```
$ node dist/cli.js broker try

  Secretless Broker: try

  The stand-in answers are documented examples of the token exchange standard (RFC 8693), not recordings from a live identity provider.

  Started on loopback, each on a free port:
    broker                   127.0.0.1:51999
    stand-in token endpoint  127.0.0.1:51997
    stand-in API             127.0.0.1:51998

  The agent asked for:
    grant       grant://orders-db
    operation   GET /orders?customer=c-123
    agent       did:opena2a:agent:example/orders-reader
    credential  signed by did:opena2a:authority:stand-in-issuer, trust level 4, capabilities orders:read

  The broker signed an assertion and sent it to the stand-in token endpoint. Its claims:
    iss           https://broker.example
    sub           did:opena2a:agent:example/orders-reader
    aud           http://127.0.0.1:51998
    scope         orders.read
    trust_class   orders:read
    issuer_chain  did:opena2a:authority:stand-in-issuer
    trust_level   4
    iat           1796805878 (2026-12-09T08:44:38Z)
    exp           1796806178 (2026-12-09T08:49:38Z)
    jti           f62a31949e8cefa134952aae37d7ec4f

  The stand-in API answered (status 200):
    {"orders":[{"id":1,"customer":"c-123","total":42}]}

  The agent's side received the API's answer and nothing else. It did not receive the token.

```

`broker try` writes its grant file with `tokenEndpoint` and no `clientId`, so it shows the exchange without an adapter and without client authentication.

## What a refusal prints

When the token endpoint answers with a status outside 2xx, the broker keeps two things of its answer: the status, and the answer's `error` code when it is lower-case letters and `_`, at most 64 characters. It keeps nothing else: `error_description`, `error_uri` and the rest of the body are not stored, logged or shown by the broker.

Through the grant path, the agent receives `403 {"error":"denied"}`, the same answer as for every other denial, so it learns nothing about the provider. The broker records the refusal in the request's `grant` event in the audit log, by the `error` code:

| `error` code from the token endpoint | Audit reason the broker records | What to do next |
|--------------------------------------|---------------------------------|-----------------|
| `invalid_client` | `provider-refused-client` | The provider did not accept the broker as a client. Check the provider's `clientId` in the grant file, and that `broker-assertion.key.pub.json` is registered with the provider for that client. If the provider has no `clientId` and requires client authentication, add it |
| `invalid_grant` | `provider-refused-grant` | The provider did not accept the broker assertion. Check that it trusts the broker's public key and `assertion.issuer`, that it accepts the binding's `audience`, and that this machine's clock is right |
| `invalid_scope`, `invalid_target` | `provider-refused-scope` | The provider does not grant the binding's `scope` or `audience` to this client. Change the binding, or grant them to the client at the provider |
| any other code, or none | `provider-refused` | Find the request in the provider's own log |

A token endpoint that cannot be reached, times out, answers with more than 256 KiB, answers 2xx with a body that is not JSON, or answers with no `access_token` is recorded as `provider-error`. A binding whose `providerId` is not under `providers` is recorded as `provider-not-registered`.

The mapping in this table is taken from `src/broker/grant-resolver.ts` and its tests (`src/broker/grant-resolver.reason-codes.test.ts`). An audit record for `invalid_client` through a running broker was not captured for this page: the sandbox it was written in could not open the broker's socket. The two refusals below were captured.

`broker try --replay-refusal`, whose stand-in token endpoint answers `400` with the code `invalid_request`, which the broker records as `provider-refused`:

```
$ node dist/cli.js broker try --replay-refusal

  Secretless Broker: try

  The stand-in answers are documented examples of the token exchange standard (RFC 8693), not recordings from a live identity provider.

  Started on loopback, each on a free port:
    broker                   127.0.0.1:52045
    stand-in token endpoint  127.0.0.1:52043
    stand-in API             127.0.0.1:52044

  The agent asked for:
    grant       grant://orders-db
    operation   GET /orders?customer=c-123
    agent       did:opena2a:agent:example/orders-reader
    credential  signed by did:opena2a:authority:stand-in-issuer, trust level 4, capabilities orders:read

  The broker signed an assertion and sent it to the stand-in token endpoint. Its claims:
    iss           https://broker.example
    sub           did:opena2a:agent:example/orders-reader
    aud           http://127.0.0.1:52044
    scope         orders.read
    trust_class   orders:read
    issuer_chain  did:opena2a:authority:stand-in-issuer
    trust_level   4
    iat           1796805879 (2026-12-09T08:44:39Z)
    exp           1796806179 (2026-12-09T08:49:39Z)
    jti           c711da6c1d1e868cf64e9b6aa6e942db

  The stand-in token endpoint refused the exchange (status 400):
    error              invalid_request
    error_description  The subject_token is not acceptable under this server's policy.
  The broker recorded the refusal in its audit log as: provider-refused
  The broker answered the agent: 403 {"error":"denied"}

  The grant was refused. The agent's side received only that answer: no token was issued, and the API was not called.

```

It exits 1. The `error_description` line is printed by `broker try` from what its own stand-in sent. The broker did not keep it: the audit log has only `provider-refused`.

`broker check` against the loopback stand-in, answering `401 {"error":"invalid_client"}` to the same grant file:

```
$ node dist/cli.js broker check orders-idp --path /orders --grant-file /Users/you/grants.json
  failed: orders-idp refused the client (invalid_client). Check the provider's clientId in the grant file and the key registered with the provider for that client.
```

It exits 1. For each other refusal `broker check` prints, see [Check an exchange provider: Failures and the step that fixes each](broker-check.md#failures-and-the-step-that-fixes-each).

## Refusals of the grant file

A provider entry the broker cannot apply stops the load, so the broker does not start and `broker check` makes no request. `broker check` prints the same reason `broker start` gives, on one line, and exits 1. Each line below was captured with `node dist/cli.js broker check orders-idp --grant-file /Users/you/grants.json` and a grant file changed in one field.

`adapter` names an adapter this build does not have:

```
  Failed to load grants from /Users/you/grants.json: providers["orders-idp"]: adapter "acme" is not an adapter this build has. The adapters and their options are listed in docs/use-cases/run-broker.md.
```

Both `tokenEndpoint` and `adapter`:

```
  Failed to load grants from /Users/you/grants.json: providers["orders-idp"]: takes either tokenEndpoint or adapter, not both. Each names the token endpoint, and with both the file would say two things about one provider.
```

An option the adapter does not read:

```
  Failed to load grants from /Users/you/grants.json: providers["orders-idp"]: adapterOptions: unknown option "region". This adapter reads: orgUrl, authorizationServerId.
```

No `orgUrl`:

```
  Failed to load grants from /Users/you/grants.json: providers["orders-idp"]: adapterOptions: orgUrl must be the base URL of the organisation, as a non-empty string.
```

An `orgUrl` on plain `http` to a host that is not loopback:

```
  Failed to load grants from /Users/you/grants.json: providers["orders-idp"]: the token endpoint the adapter builds from adapterOptions must be an https URL. The broker sends its signed assertion there and receives the scoped token back, and over plain http both cross the network readable. http is accepted for a loopback address only (localhost, 127.0.0.1, [::1]).
```

An empty `clientId`:

```
  Failed to load grants from /Users/you/grants.json: providers["orders-idp"]: clientId must be a non-empty string, the client id the identity provider registered for the broker, not "". Omit it to send the exchange without client authentication.
```

A `clientSecret` field:

```
  Failed to load grants from /Users/you/grants.json: providers["orders-idp"]: unknown field "clientSecret". It may carry: mode, tokenEndpoint, adapter, adapterOptions, clientId. A field this build does not read is refused rather than ignored, because ignoring "clientSecret" would drop whatever it was meant to configure and load the file as though it had never been written.
```

A provider in a mode this build has no provider for:

```
  Failed to load grants from /Users/you/grants.json: providers["orders-idp"]: mode "assume" has no provider in this build. Only "exchange" does. A grant bound to this provider would be denied on every request, so it is refused here.
```

The assertion key does not exist yet (the broker was never started with this grant file):

```
  Failed to load grants from /Users/you/grants.json: the assertion key /Users/you/.secretless-ai/broker-assertion.key does not exist, and this command creates no file. No provider can know a key that does not exist yet: start the broker once to create it, and register its public key with each provider.
```

## What it does not do

- It speaks only RFC 8693 token exchange. A cloud role (`assume`) or a vault (`retrieve`) cannot be a provider in this build.
- It has one adapter, `okta`, and the adapter only builds the token endpoint URL. It adds no other provider-specific behaviour.
- It does not retry a refused or failed exchange. Each grant request makes one exchange.
- It does not cache tokens. Each allowed grant request makes a new exchange.
- It has no client secret and no client authentication other than the client assertion.

## Next steps

- [Check an exchange provider before you rely on it](broker-check.md): test your provider's token endpoint and API with `broker check` before an agent depends on it.
- [Point an agent's API base URL at the broker](broker-proxy.md): once the exchange works, let an agent keep calling its API through the broker's proxy route.
- [Publish the broker's discovery document and key set](broker-issuer-export.md): for a provider that reads the broker's keys from its issuer URL.
- [Run the broker](run-broker.md): the grant file's other sections, starting the broker, and every audit reason code.
