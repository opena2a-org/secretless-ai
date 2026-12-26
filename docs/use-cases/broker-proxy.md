# Point an agent's API base URL at the broker

**Time:** 5 minutes, once you have a grant file and an agent credential
**Prerequisites:** Node 20.19+, a source build of secretless-ai (see [Which version has it](#which-version-has-it)), a grant file ([Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential)), and the agent's signed ATX credential

The broker's proxy route lets an agent keep calling its API the way it always has. You change one setting, the agent's API base URL, to `http://127.0.0.1:19421/g/<grant>`. The broker turns each call into an operation under that grant, checks the agent's credential against the grant file, gets a short-lived scoped token from the identity provider, adds it to the request, and sends the request to the API. The agent gets the API's status and body back. It never holds the API's token.

The proxy route serves one agent per broker: the agent whose credential file you name with `--agent-atx` when you start the broker.

## Which version has it

The proxy route was merged on 2026-12-04 (#616). `package.json` in the repository reads `0.23.1`. `CHANGELOG.md` has no entry for the proxy route, neither under a released version nor under `[Unreleased]`, and its newest released heading is `0.23.0` (2026-08-19). So the published package may not hold the proxy route. Until a release lists it, build secretless-ai from source and run it as `node dist/cli.js` from the clone, as every step below does. Step 2 shows how to tell whether the build you have holds it.

## What the output on this page is

Every output block below was produced by running the built CLI from a source build on one machine, with a temporary home folder, no AIM, and no real credential or account. The home folder is shown as `/Users/you`; nothing else in the output was changed.

The agent credential file in that run held `{"agentId":"orders-reader"}`, which is not a signed credential. So the broker refused every proxied call, and the success case (step 6) was not captured. It is described in words, from the code.

One section is from a second run, [Let the agent read only some fields](#let-the-agent-read-only-some-fields). That run had a signed test credential and local stand-ins for the identity provider and the API, so its calls were served. The section says how it was made.

## Steps

### 1. Build from source

```bash
git clone https://github.com/opena2a-org/secretless-ai.git
cd secretless-ai
npm install
npm run build
```

Run the remaining steps in the `secretless-ai` folder.

### 2. Check that your build has the proxy route

```bash
node dist/cli.js broker start --help | grep -e --agent-atx
```

```
    --agent-atx <path>     Agent credential file (turns on /g/<grant>/)
      npx secretless-ai broker start --grant-file <path> --agent-atx <path>
```

No output means the build does not have the route.

### 3. Write the grant file

The proxy route runs every call under a grant, so it needs the same grant file `/grant` does. Write `~/.secretless-ai/broker-grants.json` as [Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential) describes. The run on this page used this file, with a public key made at run time in place of the placeholder:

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

The grant the agent uses is the binding's `grant` without `grant://`: here `orders-db`. The binding's `match` is what the agent's credential must carry, and its `audience` is where the broker sends the request. The proxy route needs no policy file: it uses the grant file only.

### 4. Save the agent's credential where only you can read it

Save the agent's signed ATX credential (version 1.1, signed by an issuer the grant file's `trust` names) as `~/.secretless-ai/agent.atx.json`, then:

```bash
chmod 600 ~/.secretless-ai/agent.atx.json
```

The broker does not start when the file is missing or when other users can read or write it. This is the answer with the file at mode `644`:

```
  Secretless Broker

  Starting credential broker daemon...

  Error: agent credential /Users/you/.secretless-ai/agent.atx.json can be read or written by other users (mode 644). Whoever reads it can present it as this agent, and whoever writes it chooses the agent the proxy route speaks for. The broker was not started.
  Verify: ls -l /Users/you/.secretless-ai/agent.atx.json
  Fix:    chmod 600 /Users/you/.secretless-ai/agent.atx.json
```

The exit code is 1.

### 5. Start the broker with the grant file and the agent's credential

```bash
node dist/cli.js broker start --grant-file ~/.secretless-ai/broker-grants.json --no-resolve --agent-atx ~/.secretless-ai/agent.atx.json
```

```
  Secretless Broker

  Starting credential broker daemon...
  Broker is running.

  PID:          39075
  HTTP port:    19421
  Socket:       /Users/you/.secretless-ai/broker.sock
  Token file:   /Users/you/.secretless-ai/broker.token
  AIM:          not configured
  Grants:       on, grant file /Users/you/.secretless-ai/broker-grants.json (1 binding, 1 provider)
  Public key:   /Users/you/.secretless-ai/broker-assertion.key.pub.json
                Register this new key with each provider in the grant file.
  Resolve:      off, --no-resolve
  Proxy:        on, http://127.0.0.1:19421/g/<grant>/

  Press Ctrl+C to stop.
```

The `Proxy:` row is the one place that says the route is on. `broker status` does not report it. `--no-resolve` keeps `/resolve` off, so this broker hands no credential value to anyone; drop it only if you also serve `/resolve`.

Without a grant file the row reads `Proxy:        off, no grant file`, and every call to `/g/` answers `404 {"error":"Not found"}`. That was captured too.

The broker runs in the foreground. Run the next steps in a second terminal, in the same folder.

### 6. Set the agent's API base URL to the broker

The base URL is `http://127.0.0.1:19421/g/` followed by the grant name:

```bash
export ORDERS_API_BASE_URL=http://127.0.0.1:19421/g/orders-db
export ORDERS_API_TOKEN="$(cat ~/.secretless-ai/broker.token)"
```

`ORDERS_API_BASE_URL` and `ORDERS_API_TOKEN` stand for whatever variables your agent's API client reads its base URL and its API key or bearer token from. The bearer token the agent sends is the broker token, not the API's: every route of the broker answers 401 without it, and the broker never sends it on to the API. Each start of the broker writes a new broker token, so set the variable again after a restart.

Make one call the way the agent would:

```bash
curl -s -H "Authorization: Bearer $ORDERS_API_TOKEN" "$ORDERS_API_BASE_URL/orders?customer=c-123"
```

With a credential the grant file accepts, the broker sends `GET https://api.orders.example.com/orders?customer=c-123` to the API with the scoped token, and the agent receives the API's status and body. This case was not captured: it needs an identity provider and an API that accept the broker, and the run had neither.

With the placeholder credential of the captured run, the call was refused:

```
{"error":"denied"}
```

The HTTP status was 403. Without the `Authorization` header the answer was `{"error":"Unauthorized"}` with status 401.

### 7. Read why a call was refused

A refusal tells the agent nothing about the policy. The reason is in the broker's audit log:

```bash
grep -o '"eventType":"[a-z]*"\|"reason":"[a-z-]*"' ~/.secretless-ai/broker-audit.log | paste - - | tail -n 2
```

```
"eventType":"auth"	"reason":"auth-refused-http"
"eventType":"grant"	"reason":"atx-unsupported-version"
```

The first line is the call without the broker token. The second is the denied call: a proxied call is recorded as a `grant` event, with the same reason codes as `/grant` ([Run the broker: Audit log](run-broker.md#audit-log)). Here the credential was not a signed version 1.1 credential.

### 8. Stop the broker

Press Ctrl+C in the broker's terminal, or:

```bash
node dist/cli.js broker stop
```

```

  Broker daemon stopped.

```

## Let the agent read only some fields

A grant reaches a whole API answer. A binding can also say which fields of that answer the agent may read. Add `fields` to the binding, beside `match` and `resolve`: a list of paths into the API's JSON answer.

```json
{
  "grant": "grant://orders-status",
  "match": { "trustClass": "orders:read", "minTrustLevel": 3, "oasbLevel": ">=L2" },
  "resolve": {
    "mode": "exchange",
    "providerId": "stand-in",
    "scope": "orders.read",
    "audience": "http://127.0.0.1:<the stand-in API's port>",
    "ttlSeconds": 300
  },
  "fields": ["items[].id", "items[].status"]
}
```

Under this binding the agent receives the answer's structure, with a real value only where a path names one. Every other value comes back as a stand-in. The broker replaces the values before it answers, so a value the binding does not name never reaches the agent.

### The run this section shows

The output below is from the built CLI on one machine, with a temporary home folder and no real credential or account:

- The token endpoint was the stand-in that `broker try` uses. It answered from `src/broker/stand-in/answers/exchange.json`, a documented example of a token exchange answer, with a random value made for the run where a token would be.
- The API was a local server on loopback. It accepted that value and no other, answered `GET /orders` with the JSON shown below, and answered `GET /orders.csv` with CSV text.
- The agent credential was signed with a test issuer key made for the run.
- The grant file held two bindings to that API: `grant://orders-db` with no `fields`, and `grant://orders-status` as above.

A short script started the two stand-ins and wrote the files, with the helpers that `dist/broker/try.js` exports. The broker was `node dist/cli.js broker start`, as in step 5. It listened on a free port chosen at run time, which the commands below write as `19421`. In the audit lines, the timestamp, the token id and the signature fields were replaced with `...` by the command shown.

### A call under a grant with no field list

```bash
curl -s -H "Authorization: Bearer $ORDERS_API_TOKEN" "http://127.0.0.1:19421/g/orders-db/orders?customer=c-123"
```

```
{"items":[{"id":1,"status":"shipped","customer":"c-123","email":"ada@example.com","total":42},{"id":2,"status":"open","customer":"c-123","email":"ada@example.com","total":17}],"next":null}
```

This is the API's whole answer, as the route has always returned it.

### The same call under the grant that lists fields

```bash
curl -s -H "Authorization: Bearer $ORDERS_API_TOKEN" "http://127.0.0.1:19421/g/orders-status/orders?customer=c-123"
```

```
{"items":[{"id":1,"status":"shipped","customer":"stand-in:string:c5519af1a3285774760c51b4acb71267","email":"stand-in:string:27abb02993f6b8fe16a88121a1b5be27","total":"stand-in:number:b55b9a3792a522a197744ed775cd4255"},{"id":2,"status":"open","customer":"stand-in:string:c5519af1a3285774760c51b4acb71267","email":"stand-in:string:27abb02993f6b8fe16a88121a1b5be27","total":"stand-in:number:eb47ae9463f1156d975a9fcec18e3e22"}],"next":"stand-in:null:bc79a8b5e6b128bcfc6313326dc5d112"}
```

`id` and `status` hold their real values. The two orders belong to one customer, and the two `customer` stand-ins are the same, so the agent can still tell that. The two totals differ and so do their stand-ins.

The same call again, a moment later:

```
{"items":[{"id":1,"status":"shipped","customer":"stand-in:string:10b2916b4670363e0d0f3bcaf1d7bdef","email":"stand-in:string:fed3559e00774b68940dcd8eb42f042c","total":"stand-in:number:ed4f4deae69f063732fd40044975f3c4"},{"id":2,"status":"open","customer":"stand-in:string:10b2916b4670363e0d0f3bcaf1d7bdef","email":"stand-in:string:fed3559e00774b68940dcd8eb42f042c","total":"stand-in:number:ada477db9d5000b963a4c380a5eb6c2f"}],"next":"stand-in:null:1a5b5247c251ef7bc94d882586c91c8c"}
```

Every stand-in is different from the first answer's. A stand-in cannot be carried from one answer to the next to follow a customer.

### An answer that is not JSON

```bash
curl -s -H "Authorization: Bearer $ORDERS_API_TOKEN" "http://127.0.0.1:19421/g/orders-status/orders.csv"
```

```
{"error":"denied"}
```

The HTTP status was 403. The broker cannot read CSV field by field, so under a grant that lists fields it returns none of it. Under `orders-db`, the grant with no list, the same call returned the CSV text with status 200.

### What the audit log holds

```bash
grep '"eventType":"grant"' ~/.secretless-ai/broker-audit.log | sed -E 's/"timestamp":"[^"]*"/"timestamp":"..."/; s/"prevHash":"[^"]*"/"prevHash":"..."/; s/"sig":"[^"]*"/"sig":"..."/; s/"cgtJti":"[^"]*"/"cgtJti":"..."/'
```

```
{"timestamp":"...","eventType":"grant","agentId":"did:opena2a:agent:example/orders-reader","credentialName":"grant://orders-status","policyId":"grant://orders-status","result":"allowed","reason":"resolved-exchange","latencyMs":8,"cgtJti":"...","replacedValues":7,"prevHash":"...","sig":"..."}
{"timestamp":"...","eventType":"grant","agentId":"did:opena2a:agent:example/orders-reader","credentialName":"grant://orders-status","policyId":"grant://orders-status","result":"allowed","reason":"resolved-exchange","latencyMs":2,"cgtJti":"...","replacedValues":7,"prevHash":"...","sig":"..."}
{"timestamp":"...","eventType":"grant","agentId":"did:opena2a:agent:example/orders-reader","credentialName":"grant://orders-db","policyId":"grant://orders-db","result":"allowed","reason":"resolved-exchange","latencyMs":2,"cgtJti":"...","prevHash":"...","sig":"..."}
{"timestamp":"...","eventType":"grant","agentId":"did:opena2a:agent:example/orders-reader","credentialName":"grant://orders-status","policyId":"grant://orders-status","result":"denied","reason":"answer-unreadable","latencyMs":2,"cgtJti":"...","prevHash":"...","sig":"..."}
{"timestamp":"...","eventType":"grant","agentId":"did:opena2a:agent:example/orders-reader","credentialName":"grant://orders-db","policyId":"grant://orders-db","result":"allowed","reason":"resolved-exchange","latencyMs":2,"cgtJti":"...","prevHash":"...","sig":"..."}
```

The lines are in the order the run made its calls: the two calls under `orders-status`, the call under `orders-db`, then `/orders.csv` under each grant. `replacedValues` is how many values the broker replaced in that answer: here 7, two customers, two addresses, two totals and `next`. The record holds the count and nothing else of the answer: no replaced value, no stand-in and no member name. A record under a grant with no list has no `replacedValues`. The refused answer is recorded as `answer-unreadable`, a code no other refusal uses.

### How a path and a stand-in are read

| You write | It names |
|-----------|----------|
| `total` | The value of the member `total` of the answer |
| `customer.name` | The value of `name` inside the object `customer` |
| `items[].id` | The value of `id` in each element of the array `items` |
| `tags[]` | Each element of the array `tags` |
| `[].id` | The value of `id` in each element, when the answer itself is an array |

- A path names values, not whole objects. It keeps a string, a number, `true`, `false` or `null` found exactly there. An object or an array at a listed path is not released whole: list a path for each value inside it. So a member the API adds later is a stand-in until you list it.
- There is no wildcard. A path with `*`, or any text that is not a path, stops the start with a message that names the binding and the path. So does an empty list, a path listed twice, and a misspelling of `fields`.
- A stand-in is `stand-in:<type>:<32 hex characters>`. The type is `string`, `number`, `boolean` or `null`, and it is all the stand-in says about the value. Its length is the same for every value.
- Member names are part of the structure and are not replaced. An API that keeps data in member names, such as a map keyed by email address, shows those names to the agent.
- The list holds for every status. An error body the API answers with is read under the same paths, and the status comes back as it is. An answer with no body, such as a 204, comes back with no body.
- Refused as `answer-unreadable`, with `403 {"error":"denied"}`: text, HTML, CSV, JSON that is cut short, an answer that is one bare JSON string, an answer of more than 1 MiB, and one nested more than 128 levels deep. The API has already run the call by then. The refusal is of its answer.
- `/grant` reads the same list. An agent that asks for `grant://orders-status` there gets the same stand-ins.
- A binding with no `fields` is served as before: the whole answer, and no `replacedValues` in its record.

## What the broker does with a call

How a call to `http://127.0.0.1:19421/g/<grant>/<path>` becomes the request the API receives:

| Part of the agent's call | What the broker does with it |
|--------------------------|------------------------------|
| `Authorization: Bearer <broker token>` | Checked, as on every route. Never sent to the API |
| `<grant>`, the first segment after `/g/` | Read as `grant://<grant>`. A grant the grant file does not name is denied |
| Method | `GET`, `POST`, `PUT`, `PATCH` or `DELETE` are forwarded |
| The path after the grant | The path on the API, `/` when there is none. It is joined to the origin of the binding's `audience`: a path inside `audience` is not kept, so the full path goes in the base URL or the call |
| Query | Sent on |
| Body | Sent on as JSON, up to 64 KB, and only with `Content-Type: application/json` |
| Every other request header | Dropped. `Cookie`, `X-Api-Key` and the agent's own `Authorization` do not reach the API |

What the broker adds: the request's headers are built by the broker. They are `Authorization` with the scoped token from the identity provider (`<token type> <token>`, as the provider issued it), `Accept: application/json`, and `Content-Type: application/json` with `Content-Length` when there is a body.

What comes back: the API's status and body, with none of the API's headers. A body the broker could read as JSON comes back as `application/json`, any other as `text/plain`. Streamed and binary responses are not supported. A 403 the API itself answers comes back with the API's body. Under a binding with `fields`, the body is the API's JSON with stand-ins for every value the list does not name ([Let the agent read only some fields](#let-the-agent-read-only-some-fields)).

The credential file is read again on every call, so a renewed credential written to the same path is used without a restart.

## What a refused call returns

| Status and body | When | Captured |
|-----------------|------|----------|
| `401 {"error":"Unauthorized"}` | No broker token, or a wrong one | Yes, with no token |
| `403 {"error":"denied"}` | The grant file does not name the grant, the credential does not verify, the binding's `match` fails, the path would leave the `audience`, the identity provider refuses the exchange, or the binding lists `fields` and the API's answer is not JSON the broker can read. The reason is in the audit log | Yes, for a grant the file names and for one it does not, both with an unsigned credential, and for a CSV answer under a binding with `fields` |
| `404 {"error":"Not found"}` | The broker was started without `--agent-atx` or without a grant file | Yes, without a grant file |
| `405 {"error":"Method not allowed"}`, with an `Allow` header | Any method but the five above | Yes, for `OPTIONS` |
| `400` with the reason | A query parameter given twice, a body that is not JSON, or a body that repeats a member | Yes, for a repeated parameter and a repeated member |
| `415 {"error":"Unsupported media type: a request body must be application/json"}` | A body without `Content-Type: application/json`, such as a form | Yes |
| `503 {"error":"The proxy route is unavailable on this broker (see the broker audit log)"}` | The credential file is missing, open to other users, too large or not a credential when the call comes. The audit log records `proxy-agent-credential-unreadable` | Yes, with a file that held text that is not JSON |
| `502 {"error":"Bad gateway"}` | The API answered with no usable status | No |

## Next steps

- [Run the broker](run-broker.md): the grant file, the signing key to register with your identity provider, and every audit reason code.
- `node dist/cli.js broker check <provider id> --path <path>` tests a provider in the grant file against its real token endpoint and API before an agent depends on it ([Run the broker: Check a provider](run-broker.md#check-a-provider-against-the-real-system)).
