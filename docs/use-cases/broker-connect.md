# Add a provider and its binding to the grant file

**Time:** 5 minutes, once the grant file has its `trust` and `assertion` sections
**Prerequisites:** a grant file that loads ([Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential)), and the broker's assertion key

A provider and its binding can be written into the grant file by hand, and a slip in either is found the next time the broker starts. `broker connect` writes the two entries for you: one exchange provider under `providers`, and one binding under `bindings` that resolves through it. Before it replaces the grant file, it loads the result the way `broker start` does. If the result would not load, the grant file is left exactly as it was.

It sends nothing to your identity provider. [`broker check`](broker-check.md) does that, and it is the next step.

## Which version has it

`package.json` in this repository is at version 0.24.0, and this build has `broker connect`. `CHANGELOG.md` does not list `broker connect` under any heading yet. The newest published version is 0.23.0, and its `v0.23.0` tag was cut before the command was added. So the published package may not have `broker connect`. Until 0.24.0 is published, build from source, as [Install: From source](../install.md#from-source) shows:

```bash
git clone https://github.com/opena2a-org/secretless-ai.git
cd secretless-ai
npm install
npm run build
node dist/cli.js broker --help
```

If you use the source build, write `node dist/cli.js` wherever this page says `npx secretless-ai`.

## What the grant file must hold first

`broker connect` adds to a grant file. It does not create one, because two of the file's sections say things no option of this command states: which issuers the broker trusts, and who the broker is. Write those two by hand, and leave the other two empty:

```json
{
  "version": 1,
  "trust": {
    "trustedIssuers": ["did:opena2a:authority:example"],
    "publicKeys": [
      { "algorithm": "Ed25519", "publicKeyHex": "<the issuer's public key, 64 hex characters>" }
    ]
  },
  "assertion": {
    "issuer": "https://broker.example.com",
    "keyId": "broker-2026",
    "keyFile": "assertion.key"
  },
  "providers": {},
  "bindings": []
}
```

| Section | What it must hold |
|---------|-------------------|
| `trust` | `trustedIssuers`, the issuers whose agent credentials the broker accepts, and `publicKeys`, the keys those credentials verify against. Both must name at least one. |
| `assertion` | `issuer` and `keyId`, the identity the broker signs under. `keyFile` is optional. A relative `keyFile` is read from the grant file's folder. Without it the key is `~/.secretless-ai/broker-assertion.key`. |
| `providers` | An object. `{}` is accepted. |
| `bindings` | An array. `[]` is accepted. |

No member of a grant file is a secret. The private key is in a file of its own, the keys under `trust` are public, and a provider has no client secret.

## Before you run it

1. **The grant file exists and loads.** The default is `~/.secretless-ai/broker-grants.json`. Pass `--grant-file <path>` to use another file. A file that `broker start` refuses, `broker connect` refuses too, with the same line.
2. **The broker's assertion key exists.** `broker connect` creates no key. Start the broker once (`npx secretless-ai broker start --grant-file <path>`) to create the key and the public JWK beside it, then stop it. Without the key, the command stops with a line that says the key "does not exist, and this command creates no file".
3. **You know the provider's token endpoint and the API's origin.** The command does not look either one up.

The command does not need a running broker, an agent credential, AIM, a policy file or network reach.

## The command

```bash
npx secretless-ai broker connect <id> --token-endpoint <url> [--client-id <id>] --grant <grant://name> --trust-class <class> [--min-trust-level <n>] [--oasb-level <floor>] --scope <scope> --audience <url> --ttl <seconds> [--grant-file <path>]
```

| Argument | Where it is written | What it is |
|----------|---------------------|------------|
| `<id>` | The name of the new member of `providers`, and the binding's `resolve.providerId` | Required. The id of the new provider. Give exactly one. It must not be in the file already. |
| `--token-endpoint <url>` | The provider's `tokenEndpoint` | Required. The URL of the provider's OAuth token endpoint. The loader accepts `https`, or `http` to a loopback address, and refuses a URL with a user name or password. |
| `--client-id <id>` | The provider's `clientId` | Optional. The client id your provider registered for the broker. |
| `--grant <grant://name>` | The binding's `grant` | Required. The grant an agent asks for. One grant has one binding. |
| `--trust-class <class>` | The binding's `match.trustClass` | Required. The capability an agent's credential must hold, such as `orders:read`. |
| `--min-trust-level <n>` | The binding's `match.minTrustLevel` | Optional. The lowest trust level the grant admits. Digits only. |
| `--oasb-level <floor>` | The binding's `match.oasbLevel` | Optional. The lowest OASB level the grant admits, such as `'>=L2'`. Quote it, or the shell reads `>` as a redirection. |
| `--scope <scope>` | The binding's `resolve.scope` | Required. The scope the broker asks the provider for. |
| `--audience <url>` | The binding's `resolve.audience` | Required. The origin of the API the token is for, such as `https://api.example.com`. |
| `--ttl <seconds>` | The binding's `resolve.ttlSeconds` | Required. The longest life of a credential under the grant, in seconds. Digits only. The loader accepts 1 to 43200 (12 hours). |
| `--grant-file <path>` | Not written | The grant file. Default `~/.secretless-ai/broker-grants.json`. |

The provider's `mode` and the binding's `resolve.mode` are always written as `exchange`, the only mode this version has a provider for. A member whose option you did not give is not written at all.

The command judges two things itself: an id that is already under `providers`, and a `--ttl` or `--min-trust-level` that is not digits only. Every other rule is the loader's. So a rule a later version of the loader adds holds for `broker connect` at once, and the lines you read on a refusal are the lines `broker start` prints.

No option takes a secret. A value on a command line is kept in shell history, and none of these values needs hiding.

## One run

The grant file is the one shown above, at `/srv/broker/grants.json`, with its key beside it. The output below was captured by running the built CLI on this machine, on a grant file and a key made for the capture in an empty folder. The folder's path is shown as `/srv/broker`.

```
$ node dist/cli.js broker connect orders-idp --token-endpoint https://idp.example.com/token --client-id broker-client --grant grant://orders-db --trust-class orders:read --min-trust-level 3 --oasb-level '>=L2' --scope orders.read --audience https://api.example.com --ttl 300 --grant-file /srv/broker/grants.json
  ok: added the provider orders-idp and the binding of grant://orders-db to /srv/broker/grants.json.
  The broker reads the grant file once, at start: restart a running broker to serve the grant.
  Next, register the broker's public key with the provider, then test it: secretless-ai broker check orders-idp --grant-file /srv/broker/grants.json
```

It exits 0. The two sections of the file now read:

```json
  "providers": {
    "orders-idp": {
      "mode": "exchange",
      "tokenEndpoint": "https://idp.example.com/token",
      "clientId": "broker-client"
    }
  },
  "bindings": [
    {
      "grant": "grant://orders-db",
      "match": {
        "trustClass": "orders:read",
        "minTrustLevel": 3,
        "oasbLevel": ">=L2"
      },
      "resolve": {
        "mode": "exchange",
        "providerId": "orders-idp",
        "scope": "orders.read",
        "audience": "https://api.example.com",
        "ttlSeconds": 300
      }
    }
  ]
```

The folder held `assertion.key` and `grants.json` before the run and holds the same two names after it. The file kept its mode, `0600`.

## How the file is replaced

1. The grant file is loaded as it stands, without writing anything. A file that does not load is not added to.
2. The two entries are added to what the file holds. Every other member keeps its value and its place.
3. The result is written to a new file in the grant file's folder, with the grant file's mode. The new file is opened so that it cannot replace a file that is there.
4. The new file is loaded, again without writing anything. This is the same check `broker start` makes.
5. If it loads, it is renamed over the grant file. If it does not, it is removed and the grant file is not touched.

So the grant file is replaced whole or not at all. Because the file is rewritten whole, its indentation becomes two spaces, whatever it was before. A grant file that is a symbolic link is replaced by a regular file at the link's path.

## Then: register the public key, and check

The order is connect, register the public key, check.

1. **Connect**, as above.
2. **Register the broker's public key with the provider.** It is the `.pub.json` file next to the assertion key, or the files from `broker issuer export` ([Publish the broker's discovery document and key set](broker-issuer-export.md)). If you gave `--client-id`, register the key for that client too. Configure the provider to accept the grant file's `assertion.issuer` as the issuer and the binding's `audience`. [Connect the broker to your identity provider: the token exchange](broker-exchange.md) describes this step.
3. **Check.** `broker check` tests the provider against its real token endpoint and the real API:

   ```bash
   npx secretless-ai broker check orders-idp
   ```

   [Check an exchange provider before you rely on it](broker-check.md) describes what it sends and each line it can print.

   Until the grant file exists and holds that provider, `broker check` exits 2 before any request.

A running broker does not see the change. The broker reads the grant file once, at start, so restart it to serve the new grant.

## When the result would not load

The loader's line is printed, then a line that says what was tried and that the grant file was not changed. The command exits 1. The output below was captured the same way, before the run above.

A token endpoint over plain `http` to a host that is not loopback:

```
$ node dist/cli.js broker connect orders-idp --token-endpoint http://idp.example.com/token --grant grant://orders-db --trust-class orders:read --scope orders.read --audience https://api.example.com --ttl 300 --grant-file /srv/broker/grants.json
  Failed to load grants from /srv/broker/grants.json: providers["orders-idp"]: tokenEndpoint must be an https URL. The broker sends its signed assertion there and receives the scoped token back, and over plain http both cross the network readable. http is accepted for a loopback address only (localhost, 127.0.0.1, [::1]).
  That is the grant file with the provider "orders-idp" and its binding added. /srv/broker/grants.json was not changed.
```

A TTL of 0:

```
$ node dist/cli.js broker connect orders-idp --token-endpoint https://idp.example.com/token --grant grant://orders-db --trust-class orders:read --scope orders.read --audience https://api.example.com --ttl 0 --grant-file /srv/broker/grants.json
  Failed to load grants from /srv/broker/grants.json: Grant binding "grant://orders-db": resolve.ttlSeconds must be a whole number of seconds greater than zero, not a number. A TTL this build cannot add to a timestamp mints a credential whose expiry serialises to null, and `exp` is a whole number of seconds (RFC 7519 §2).
  That is the grant file with the provider "orders-idp" and its binding added. /srv/broker/grants.json was not changed.
```

The line names the grant file, although the file that was loaded is the new one beside it: the new one is removed, and the grant file is the one you have.

Other results the loader refuses, each with its own line and exit 1:

| What you gave | What the line says |
|---------------|--------------------|
| A token endpoint with a user name or password | `tokenEndpoint` must not carry a user name or password |
| A grant that already has a binding | The binding is a duplicate. Keep one binding per grant |
| A `--grant` that is not written as `grant://name` | The binding is not a grant reference |
| An `--oasb-level` the loader cannot rank | The levels this build ranks |
| A `--ttl` above 43200 | `resolve.ttlSeconds` must be at most 43200 (12 hours) |
| An empty `--client-id`, `--scope` or `--audience` | The member must be a non-empty string |

## Other refusals that leave the file as it was

An id the file already has. An entry is never overwritten, so change that provider by hand, or give another id. Exit 1:

```
$ node dist/cli.js broker connect orders-idp --token-endpoint https://idp.example.com/token --grant grant://billing-db --trust-class orders:read --scope orders.read --audience https://api.example.com --ttl 300 --grant-file /srv/broker/grants.json
  /srv/broker/grants.json already has a provider "orders-idp" under providers, and broker connect never overwrites an entry. Give an id the file does not hold, or change that provider in the file by hand.
  /srv/broker/grants.json was not changed.
```

Because of this, the command cannot add a second binding to a provider that is in the file. Write that binding by hand.

A grant file whose key does not exist yet. Exit 1. The fix is step 2 of [Before you run it](#before-you-run-it):

```
$ node dist/cli.js broker connect billing-idp --token-endpoint https://idp.example.com/token --grant grant://billing-db --trust-class orders:read --scope orders.read --audience https://api.example.com --ttl 300 --grant-file /srv/broker/grants.json
  Failed to load grants from /srv/broker/grants.json: the assertion key /srv/broker/assertion.key does not exist, and this command creates no file. No provider can know a key that does not exist yet: start the broker once to create it, and register its public key with each provider.
  /srv/broker/grants.json was not changed.
```

A grant file that does not load as it stands, for example one with a member written twice, is refused the same way, with the line `broker start` would print.

## Refusals of the arguments

These happen before the grant file is read or, for a number, before anything is written. The command exits 2. The output was captured the same way.

A grant file that does not exist:

```
$ node dist/cli.js broker connect billing-idp --token-endpoint https://idp.example.com/token --grant grant://billing-db --trust-class orders:read --scope orders.read --audience https://api.example.com --ttl 300 --grant-file /srv/broker/none.json
  Grant file /srv/broker/none.json does not exist. broker connect adds to a grant file and creates none: write one with trust, assertion, an empty providers and an empty bindings, or name the one to add to: --grant-file <path>
```

A number that is not digits only:

```
$ node dist/cli.js broker connect billing-idp --token-endpoint https://idp.example.com/token --grant grant://billing-db --trust-class orders:read --scope orders.read --audience https://api.example.com --ttl 5m --grant-file /srv/broker/grants.json
  --ttl 5m is not a whole number of seconds, written in digits only. Usage: secretless-ai broker connect <id> --token-endpoint <url> [--client-id <id>] --grant <grant://name> --trust-class <class> [--min-trust-level <n>] [--oasb-level <floor>] --scope <scope> --audience <url> --ttl <seconds> [--grant-file <path>]
```

Required options left out:

```
$ node dist/cli.js broker connect billing-idp --token-endpoint https://idp.example.com/token --grant grant://billing-db --trust-class orders:read --audience https://api.example.com --grant-file /srv/broker/grants.json

  broker connect needs --scope, --ttl. Usage: secretless-ai broker connect <id> --token-endpoint <url> [--client-id <id>] --grant <grant://name> --trust-class <class> [--min-trust-level <n>] [--oasb-level <floor>] --scope <scope> --audience <url> --ttl <seconds> [--grant-file <path>]

```

No provider id:

```
$ node dist/cli.js broker connect --grant-file /srv/broker/grants.json

  broker connect needs an id for the new provider. Usage: secretless-ai broker connect <id> --token-endpoint <url> [--client-id <id>] --grant <grant://name> --trust-class <class> [--min-trust-level <n>] [--oasb-level <floor>] --scope <scope> --audience <url> --ttl <seconds> [--grant-file <path>]

```

An option the CLI does not have at all:

```
$ node dist/cli.js broker connect billing-idp --verbose
  Unknown option: --verbose
  `broker` was not run. Nothing was changed.
  Supported: --agent-atx <value>, --aim-token <value>, --aim-url <value>, --audience <value>, --client-id <value>, --grant <value>, --grant-file <value>, --help, --min-trust-level <value>, --no-previous, --no-resolve, --oasb-level <value>, --out <value>, --path <value>, --policy-file <value>, --port <value>, --replay-refusal, --scope <value>, --token-endpoint <value>, --trust-class <value>, --ttl <value>
  Run `secretless-ai broker --help` for usage.
```

Three more were not captured here. Each exits 2 with one line that ends in the usage: a second provider id, an option of another broker command such as `--port`, and an option with no value after it.

## Exit codes

| Code | When |
|------|------|
| 0 | `ok:`: the grant file was replaced by one that loads, with the provider and the binding added |
| 1 | The grant file does not load as it stands, the id is already under `providers`, or the file with the two entries added would not load. The grant file was not changed |
| 2 | An argument it cannot act on: no id or two ids, an unknown option, an option with no value, a required option left out, a number that is not digits only, or a grant file that does not exist. Nothing was written |

## What it does not do

- It creates no grant file, and it does not write `trust` or `assertion`.
- It creates no key and writes no public key file. Both loads are read-only.
- It makes no request. A token endpoint that does not answer is still written, and `broker check` is what finds it.
- It does not tell a running broker. Restart the broker to serve the new grant.
- It does not overwrite or remove an entry, and it adds one provider and one binding in each run.
- It does not write a provider that names its endpoint through an `adapter`. Write that provider by hand, as [Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential) shows.
