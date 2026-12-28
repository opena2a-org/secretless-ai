# Check an exchange provider before you rely on it

**Time:** 5 minutes, once the provider is set up
**Prerequisites:** a grant file with the provider and a binding for it ([Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential)), and a token endpoint and API this machine can reach

`broker try` shows a grant work against stand-ins on loopback ([Run the broker](run-broker.md#see-one-grant-work-first)). It never talks to your identity provider. `broker check` does: it tests one exchange provider of your grant file against its real token endpoint and the real API. It reports `ok:` only when the provider gave a token and the API accepted that token.

## Which version has it

`package.json` in this repository is at version 0.24.0, and this build has `broker check`. `CHANGELOG.md` does not list `broker check` under any heading yet. The newest published version is 0.23.0, and its `v0.23.0` tag was cut before the command was added. So the published package may not have `broker check`. Until 0.24.0 is published, build from source, as [Install: From source](../install.md#from-source) shows:

```bash
git clone https://github.com/opena2a-org/secretless-ai.git
cd secretless-ai
npm install
npm run build
node dist/cli.js broker check --help
```

If you use the source build, write `node dist/cli.js` wherever this page says `npx secretless-ai`.

## What it can test

It can test only an **exchange** provider: an OAuth token endpoint that accepts an RFC 8693 token exchange with the broker's signed assertion as the subject token. That is the only provider mode in this version. The grant file refuses a provider with mode `assume` (one that returns role-scoped credentials, as a cloud role does) or `retrieve` (one that holds a secret and returns its value, as a vault does) before any check runs, with a line saying the mode has no provider in this build and that only `exchange` does. So in this version `broker check` cannot test a cloud role or a vault.

## Before you run it

1. **A grant file.** The default is `~/.secretless-ai/broker-grants.json`. Pass `--grant-file <path>` to use another file. The file is loaded the way `broker start` loads it, so a file that `broker start` refuses, `broker check` refuses too.
2. **The provider under `providers`**, with `mode: "exchange"` and either a `tokenEndpoint` or an `adapter` with `adapterOptions`. The endpoint must be `https`, or `http` to a loopback address. Add `clientId` if your provider authenticates the broker as a client.
3. **At least one binding whose `resolve.providerId` is that provider.** The check gets its scope, its audience, its TTL and its trust class from the binding. If more than one binding names the provider, choose one with `--grant`.
4. **The broker's assertion key must already exist.** The check writes no file, so it will not create the key. Start the broker once (`npx secretless-ai broker start --grant-file <path>`) to create the key and the public JWK beside it, then stop it.
5. **The provider must trust the broker.** Register the broker's public key (the `.pub.json` file next to the assertion key, or the files from `broker issuer export`) with the provider. If you set `clientId`, register the key for that client too. Configure the provider to accept the grant file's `assertion.issuer` as the issuer and the binding's `audience`.
6. **Network reach.** This machine must reach the token endpoint and the binding's `audience`. Each request times out after 5 seconds.

The check does not need a running broker, an agent credential, AIM or a policy file.

## The command

```bash
npx secretless-ai broker check <id> [--grant <grant://name>] [--path <path>] [--grant-file <path>]
```

| Argument | What it does |
|----------|--------------|
| `<id>` | Required. The provider to check, by its id under `providers`. Give exactly one. |
| `--grant <grant://name>` | The binding to check. You need it when more than one binding names the provider. |
| `--path <path>` | The path on the binding's `audience` that the `GET` is sent to. It must start with exactly one `/`. Default `/`. A path that would leave the audience's origin, such as `//other.example/x`, is refused before any request. |
| `--grant-file <path>` | The grant file. Default `~/.secretless-ai/broker-grants.json`. |

For example, to check the provider `orders-idp` with a `GET` on `/orders`:

```bash
npx secretless-ai broker check orders-idp --path /orders
```

With no grant file at the path, `broker check` exits 2 before any request and names the file it looked for. The other codes are under [Exit codes](#exit-codes).

This is the help text, captured by running the built CLI on this machine (`node dist/cli.js broker --help`, exit 0). These are the lines about `check`:

```
  Usage:
    npx secretless-ai broker start [options]
    npx secretless-ai broker stop
    npx secretless-ai broker status
    npx secretless-ai broker try [--replay-refusal]
    npx secretless-ai broker check <id> [--grant <grant://name>] [--path <path>] [--grant-file <path>]
    npx secretless-ai broker issuer export --out <dir> [--grant-file <path>] [--no-previous]
```

```
    --grant <grant>        check only: the grant to check, when the provider has
                           several
    --path <path>          check only: the path of the audience the GET is made
                           on (default: /)
```

```
    Test one provider of the grant file against its real token endpoint and API.
    It prints ok only after a token and a 2xx answer from the API:
      npx secretless-ai broker check <id> --path /orders
```

## What it sends, and what it does not

The check follows the same steps a grant follows once it is allowed:

1. **One token exchange** to the provider's token endpoint: an RFC 8693 form with the broker's signed assertion as `subject_token`, plus the binding's `scope` and `audience`. If the provider has a `clientId`, the form also carries `client_id` and a client assertion signed with the same key. The assertion's claims are:
   - `iss`: the grant file's `assertion.issuer`
   - `sub`: always `did:opena2a:agent:example/broker-check`, an identifier that marks the request as a check and belongs to no agent
   - `aud`: the binding's `audience`
   - `scope`: the binding's `scope`
   - `trust_class`: the binding's `match.trustClass`
   - `trust_level`: the binding's `match.minTrustLevel`, or 0 if the binding sets none
   - `issuer_chain`: empty
   - `iat`, `exp` and `jti`

   These are the claims a request from the least trusted agent the binding admits would carry.
2. **One `GET`** on `--path` of the binding's `audience`, sent only if the exchange returned a token. The token goes in the `Authorization` header. The request is pinned to the audience's origin.

What it does not do:

- It does not verify any agent credential or evaluate any policy.
- It makes no request other than these two. The API call is always a `GET`.
- It writes no file. The grant file is loaded read-only, a missing assertion key is refused rather than created, and the public JWK is not rewritten.
- It writes nothing to the broker's audit log. A check shows up only in the provider's own log, under the `sub` above.
- It prints no token, no assertion and no API response body. From the API's answer it prints only the status.

## What a pass prints

The output of a pass was **not captured** for this page: a pass needs a real provider and API, and this page was written on a machine with no provider, account or credential. The following description comes from `src/broker/check.ts` and `src/broker/check.test.ts`.

On a pass, the command prints one line to standard output that starts with `ok:` and exits 0. The line names the provider, says that it exchanged the broker assertion for a token, gives the token's life in seconds, gives the audience and the 2xx status it answered, and says that the provider's log shows this check as `did:opena2a:agent:example/broker-check`. The life shown is what the provider stated, capped at the binding's `ttlSeconds`.

`ok:` requires both answers to be good. If the provider issues a token and the API answers anything other than 2xx, that is a failure, not a pass.

## Failures and the step that fixes each

Each failure is one line on standard error that starts with `failed:`, and the command exits 1. These lines were **not captured** for this page, since each needs a token endpoint or an API to answer. They are described here from the code and its tests. `<id>` is the provider id and `<audience>` is the binding's audience.

| What the line says | What it means | Fix |
|--------------------|---------------|-----|
| `<id>` could not be reached at its token endpoint, with a reason: `connection refused`, `connection reset`, `timeout`, `host not found`, `no route to host`, or a TLS error code such as `CERT_HAS_EXPIRED` | No answer came back from the token endpoint | Correct the provider's `tokenEndpoint` (or `adapterOptions`) in the grant file, and make sure this machine can reach it |
| `<id>` refused the client (`invalid_client`) | The provider did not accept the broker as a client | Correct the provider's `clientId`, and register the broker's public key with the provider for that client |
| `<id>` refused the broker assertion (`invalid_grant`) | The provider did not accept the assertion | Make sure the provider trusts the issuer named in the line (`assertion.issuer`) and the broker's public key, and accepts the audience named in the line. Also check that this machine's clock is right |
| `<id>` refused the scope (`invalid_scope`) | The provider does not grant the binding's scope to this client | Change the binding's `scope`, or grant that scope to the client at the provider |
| `<id>` refused the exchange, with the HTTP status and the `error` code if there was one | Any other refusal | Find the request from `did:opena2a:agent:example/broker-check` in the provider's log |
| `<id>` answered the exchange with no token, or gave no token at its endpoint with a short reason | The endpoint answered, but not with a usable token | Find the request from `did:opena2a:agent:example/broker-check` in the provider's log |
| `<id>` does not support the binding's mode | The binding's `resolve.mode` is not a mode the provider has | Set the binding's `resolve.mode` to `exchange` |
| The binding's audience is not a URL | The check cannot send a request to the audience | Write `audience` as the API's origin, such as `https://api.example.com` |
| `<id>` issued a token, and `<audience>` could not be reached, with a reason as above | The exchange worked, but the API did not answer | Make sure the audience is the API's origin and that this machine can reach it |
| `<audience>` answered a non-2xx status to the issued token | The exchange worked, but the API did not accept the token for that path | Make sure the binding's `audience` and `scope` are ones this API accepts. A 404 may only mean that `--path` names nothing, so give a path the API serves |

A grant file that cannot be loaded is also reported on one line, with exit 1, before any request. The reason is the same one `broker start` would give. If the assertion key does not exist yet, the line says the key "does not exist, and this command creates no file". The fix is step 4 above: start the broker once to create the key, then register its public key with the provider.

## Refusals of the arguments

These refusals happen before any request is made, and the command exits 2. The output below was captured by running the built CLI on this machine, with `HOME` set to a new empty folder and no grant file, account or credential.

No provider id:

```
$ node dist/cli.js broker check

  broker check needs the id of a provider in the grant file. Usage: secretless-ai broker check <id> [--grant <grant://name>] [--path <path>] [--grant-file <path>]

```

Two provider ids:

```
$ node dist/cli.js broker check orders-idp billing-idp

  broker check takes one provider id, and billing-idp is a second. Usage: secretless-ai broker check <id> [--grant <grant://name>] [--path <path>] [--grant-file <path>]

```

An option of another broker command:

```
$ node dist/cli.js broker check orders-idp --port 19421

  broker check does not take --port. Usage: secretless-ai broker check <id> [--grant <grant://name>] [--path <path>] [--grant-file <path>]

```

An option the CLI does not have at all:

```
$ node dist/cli.js broker check orders-idp --verbose
  Unknown option: --verbose
  `broker` was not run. Nothing was changed.
  Supported: --agent-atx <value>, --aim-token <value>, --aim-url <value>, --grant <value>, --grant-file <value>, --help, --no-previous, --no-resolve, --out <value>, --path <value>, --policy-file <value>, --port <value>, --replay-refusal
  Run `secretless-ai broker --help` for usage.
```

An option with no value:

```
$ node dist/cli.js broker check orders-idp --path
  --path needs a value, but none was given.
  `broker` was not run. Nothing was changed.
  Supported: --agent-atx <value>, --aim-token <value>, --aim-url <value>, --grant <value>, --grant-file <value>, --help, --no-previous, --no-resolve, --out <value>, --path <value>, --policy-file <value>, --port <value>, --replay-refusal
  Run `secretless-ai broker --help` for usage.
```

A grant file that does not exist:

```
$ node dist/cli.js broker check orders-idp --grant-file /tmp/no-such-grants.json
  Grant file /tmp/no-such-grants.json does not exist. Name the grant file that holds the provider: --grant-file <path>
```

With no `--grant-file`, the same line names `~/.secretless-ai/broker-grants.json` under your home folder.

Some refusals need a grant file that loads, so they were not captured here. Each of them also exits 2 before any request, and each line says what to give instead:

- The grant file has no provider with that id under `providers`. Give the id of a provider in the file.
- No binding resolves through the provider. Add a binding with this `providerId` to the grant file.
- The provider resolves several grants and no `--grant` was given. The line lists them; pass one with `--grant`.
- `--grant` names a grant that is not one of the provider's bindings. The line lists the ones that are.
- `--path` is not a path on the audience, for example `//other.example/x`, `https://other.example/x` or `@other.example/x`. Give a path that starts with exactly one `/`, such as `--path /orders`.

## Exit codes

| Code | When |
|------|------|
| 0 | `ok:`: the provider issued a token and the API answered 2xx |
| 1 | A `failed:` line, or a grant file that could not be loaded |
| 2 | An argument it cannot act on: no id or two ids, an unknown option, an option with no value, a missing grant file, a provider or grant not in the file, several grants and no `--grant`, or a `--path` off the audience. No request is made |

## What a pass does not prove

A pass shows that this provider, with this binding, issues a token to the broker for an assertion carrying the binding's lowest trust level, and that the API accepts that token for one `GET` on one path. It does not show that an agent's own credential verifies, that the policy admits a given agent, or that operations other than that `GET` are allowed. To see the whole grant path, start the broker and send a grant as [Run the broker](run-broker.md#grants-run-an-operation-without-handing-over-the-credential) shows. Its audit log records each grant and the reason for any refusal.
