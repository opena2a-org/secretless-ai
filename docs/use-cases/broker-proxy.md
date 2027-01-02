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

## Let the agent read by label

A field list names each field by hand. Labels say the same thing by kind of data. A label map gives each field of an API's answer a label, such as `public`, `contact` or `free-text`, and a binding names the labels the agent may read. No label has a meaning built in: a label is a word you write in the map and in the binding.

The label map is a file beside the grant file. Each entry is a path pattern for a field, and its label:

```json
{
  "version": 1,
  "patterns": [
    { "path": "items[].id", "label": "public" },
    { "path": "items[].status", "label": "public" },
    { "path": "items[].customer.*", "label": "contact" },
    { "path": "items[].note", "label": "free-text" },
    { "path": "items[].total", "label": "amount" },
    { "path": "next", "label": "public" }
  ]
}
```

The grant file names the map under `labelMaps`, by a name you choose for the upstream, and the binding names that map and the labels the agent may read:

```json
{
  "labelMaps": { "orders-api": "orders-api.labels.json" },
  "bindings": [
    {
      "grant": "grant://orders-by-label",
      "match": { "trustClass": "orders:read", "minTrustLevel": 3, "oasbLevel": ">=L2" },
      "resolve": {
        "mode": "exchange",
        "providerId": "orders-idp",
        "scope": "orders.read",
        "audience": "https://api.orders.example",
        "ttlSeconds": 300
      },
      "labels": ["public", "amount"],
      "labelMap": "orders-api"
    }
  ]
}
```

The other sections of the grant file are as in step 3. Under this binding the agent receives the answer's structure, with a real value where the map gives a label the binding names. Every other value comes back as a stand-in.

### A field with no label is withheld

A value that no pattern labels is withheld under every binding, at every depth of the answer and in every element of a list. Its stand-in is `stand-in:unlabelled`, and the record counts it as unlabelled. So a field the API adds tomorrow is withheld until you give it a label, with no change to the map or the grant.

### What the agent receives

The output in this section is from the built package on one machine: the function the broker reads an answer with (`filterByLabels` in `dist/broker/answer-labels.js`), called in `node` with the map above, the labels `public` and `amount`, and the answer below. No broker was started for it and no API was called. The same function behind a running broker is covered by the tests in `src/broker/proxy.test.ts`.

The API's answer, with a `deliveryPhone` the map does not know:

```
{"items":[{"id":1,"status":"shipped","customer":{"name":"Ada Example","email":"ada@example.com"},"note":"leave at the door","total":42,"deliveryPhone":"+1 555 0100"},{"id":2,"status":"open","customer":{"name":"Ada Example","email":"ada@example.com"},"note":null,"total":17}],"next":null}
```

What the agent receives:

```
{"items":[{"id":1,"status":"shipped","customer":{"name":"stand-in:contact","email":"stand-in:contact"},"note":"stand-in:free-text","total":42,"deliveryPhone":"stand-in:unlabelled"},{"id":2,"status":"open","customer":{"name":"stand-in:contact","email":"stand-in:contact"},"note":"stand-in:free-text","total":17}],"next":null}
```

`id`, `status`, `total` and `next` hold their real values. The answer keeps its shape: the same member names in the same order, and each list its length, so code that walks the answer still runs.

With `"standIn": "token"` in the binding, the same call gave:

```
{"items":[{"id":1,"status":"shipped","customer":{"name":"stand-in:contact:01f7b6b117206001c4242b90904db321","email":"stand-in:contact:2dfcacf84984a666d9e6531457d01241"},"note":"stand-in:free-text:e9c45f412aa17f99dac0a6356301b002","total":42,"deliveryPhone":"stand-in:unlabelled"},{"id":2,"status":"open","customer":{"name":"stand-in:contact:01f7b6b117206001c4242b90904db321","email":"stand-in:contact:2dfcacf84984a666d9e6531457d01241"},"note":"stand-in:free-text:eab5f77ba55aeeb0f80b6d718f546c73","total":17}],"next":null}
```

The two orders belong to one customer, and the two `name` stand-ins are the same, so the agent can still tell that. `deliveryPhone` has no label and gets no token.

### What the audit log holds for a read

The broker writes one `grant` record for each read, as for every grant. Under a binding that names labels, the record also holds three members. For the answer above they were:

```
"upstream":"orders-api","labelCounts":{"amount":{"served":2,"withheld":0},"contact":{"served":0,"withheld":4},"free-text":{"served":0,"withheld":2},"public":{"served":5,"withheld":0}},"unlabelled":1
```

| Member | It holds |
|--------|----------|
| `credentialName`, `policyId` | The grant, as in every `grant` record |
| `upstream` | The name of the label map the answer was read with, from `labelMaps` |
| `labelCounts` | For each label met in the answer, how many values were served and how many were withheld |
| `unlabelled` | How many values no pattern labels. Each was withheld |

The record is written by the broker, not by the agent, and is signed and chained like every other. It holds counts and the operator's own words. It holds no value of the answer, no stand-in, no member name and no path. A record under a binding with no labels has none of the three members, and a refused answer has none of them either.

### How a pattern, a label and a stand-in are read

- A pattern is a path as a field list writes it ([How a path and a stand-in are read](#how-a-path-and-a-stand-in-are-read)), and a step may also be `*`, which stands for any one member name: `items[].customer.*` labels every value directly inside `customer`. `*` is a whole step. It does not match part of a name, and it does not reach deeper than one member.
- A pattern labels values, not whole objects: a string, a number, `true`, `false` or `null` found exactly there. An object or an array at a labelled path is not served whole.
- Where two patterns fit one value, the one that names the member is followed before the one that wrote `*`, decided at the first step where the two differ. `customer.tier` wins over `customer.*` for `tier`.
- A label is a lowercase letter followed by lowercase letters, digits and hyphens, 32 characters at most. `unlabelled`, `string`, `number`, `boolean` and `null` cannot be labels, because stand-ins use those words.
- A stand-in is `stand-in:<label>` for a value whose label the binding does not name, and `stand-in:unlabelled` for a value with no label. Neither holds anything derived from the value: not its type and not its length.
- With `"standIn": "token"`, a withheld value that has a label gets `stand-in:<label>:<32 hex characters>`. The token is the same for equal values with one label within one answer, and different in the next answer. It is made with a key drawn for that one answer and dropped when the answer is built. Omit `standIn`, or write `"label"`, for the label alone.
- The map and the grant file are read once, when the broker starts. The loader checks the whole map before the broker uses it. A pattern it cannot read, a path written twice, a word that is not a label, an unknown key, or a file that is absent stops the start with a message that names the map and the entry. A broker that is running keeps the map it started with until it is restarted.
- A binding names labels or lists `fields`, not both. A binding with both stops the start with `carries both fields and labels`. So does a label that no pattern of the map gives, a `labelMap` that `labelMaps` does not name, and an empty `labels` list.
- A map file is named beside the grant file. A name with a directory in it is refused.
- An answer that is not JSON is refused as `answer-unreadable`, as under a field list, with the same bounds.
- `/grant` reads the same labels. A binding with a field list, and a binding with neither, are served as before.

### What labels withhold, and what they cannot

The broker withholds every value whose field has no label, and every value whose label the binding does not name.

A label is given to a field, not to what a value says. A value the upstream puts inside free text of an allowed field is not seen by labels: it is served with that field. If an API writes a customer's address into a `status` text that the map labels `public`, the agent reads it. Member names are part of the structure and are served too, so an API that keeps data in member names shows those names to the agent. A label map says what an API's fields are for. It does not inspect what is in them.

## Put a guard on what enters and what leaves

A field list and a label map decide by where a value sits in an answer. Neither reads what a value says, so a sensitive value inside free text of an allowed field is served with that field. A binding can name a guard beside them. A guard reads the text itself, in both directions:

- **Outbound**, the agent's request: its path, its query and its body, before a token is asked for and before anything is sent to the API.
- **Inbound**, the API's answer, after the field list or the labels have been applied and before the answer is returned to the agent.

A binding with no `guard` is served as before, and nothing is read by a guard.

```json
{
  "guards": {
    "compliance": { "command": ["/usr/local/bin/scan-texts", "--json"], "timeoutMs": 2000 }
  },
  "bindings": [
    {
      "grant": "grant://orders-guarded",
      "match": { "trustClass": "orders:read", "minTrustLevel": 3, "oasbLevel": ">=L2" },
      "resolve": {
        "mode": "exchange",
        "providerId": "orders-idp",
        "scope": "orders.read",
        "audience": "https://api.orders.example",
        "ttlSeconds": 300
      },
      "guard": { "name": "credential-patterns", "outbound": "refuse" }
    }
  ]
}
```

The other sections of the grant file are as in step 3. `guard.name` is the guard, and `guard.outbound` is what a match in the agent's request comes to. Both are required.

No output block in this section was captured from a run of the CLI. What it describes is held by the tests in `src/broker/proxy-guard.test.ts`, which start a broker from a grant file and plant a value in each direction.

### The two guards

| Guard | What it is | What it matches |
|-------|------------|-----------------|
| `credential-patterns` | Built in. It is not written under `guards` | The credential patterns `secretless-ai scan` reads, `CREDENTIAL_PATTERNS` of `src/patterns.ts`: the shared catalog of `@opena2a/credential-patterns`, and the four patterns this tool adds to it in `src/added-patterns.ts` (`azure-open`, `slack-open`, `github-user-to-server`, `square-access-token`). With them, the two patterns `clean` rewrites a transcript with: the bundle `export` writes, and a value assigned to a variable whose name says it is a secret (`secret-assignment`). A class is a pattern's id |
| A name under `guards` | A local command you name: the program by its absolute path, then its arguments | Whatever the command's own rules describe. A class is a word the command gives |

A guard sees what one of its rules describes and nothing else. A value no rule describes passes it. `credential-patterns` has no rule for a name, an address or a date of birth.

### What a match comes to

- **Inbound**, a match is replaced in place by `stand-in:guard:<class>`, and the rest of the text around it is kept. A number that matches is replaced whole. The answer is then returned.
- **Outbound**, the binding chooses. With `"outbound": "replace"` the request is sent with `stand-in:guard:<class>` in place of the match. With `"outbound": "refuse"` the request is not sent, no token is asked for, and the agent receives `403 {"error":"denied"}`, the answer every denial gets. The audit record holds `guard-outbound-refused`.
- A match in the path is refused under either choice, because a path with a stand-in in it names another resource.
- **How far a match of `credential-patterns` reaches.** A pattern describes a length, and a value can be longer than its pattern describes. A match runs from the first character its pattern matched to the next white space, double quote, single quote or backtick, or to the end of the text it is in. All of that is one match: replaced by one stand-in, or refused, and counted once. So a value longer than its pattern describes is replaced to that point. So is anything written against it with none of those characters between: two values joined by a comma are one stand-in, counted once, and the rest of a URL after a value in it is replaced with the value. A value that itself holds white space, a quote or a backtick is replaced up to that character. What follows that character is left as written, unless a pattern matches there too.
- **A private key block is one match, from its first line through its last.** The `pem-private-key` pattern matches the first line of a block and no more: the `BEGIN PRIVATE KEY` line between its hyphens, with or without `RSA`, `EC`, `DSA` or `OPENSSH`. Its match runs from that line through the first `END PRIVATE KEY` line after it, with or without one of those words, whatever is between the two. From there it runs to the next white space, quote or backtick, as every match does. The lines may be joined by line breaks, by the two characters `\n`, or by spaces. The block is replaced by one stand-in, or refused, and counted once. Another first line before that last line is part of the same match. Where no `END PRIVATE KEY` line follows in the same text, the match runs to the end of that text, so what follows a block that is cut short is replaced with it. Each text is read alone: a last line in another field of the answer ends nothing, and this pattern matches nothing in a text that holds lines of a key and no first line.
- A match of a command guard is the span the command gives, and nothing after it.
- The path is read as written, and in each other form the API reads it in:
  - **As it is sent.** The broker resolves the path as a URL against the binding's `audience` before it sends it, with or without a guard. That removes every tab and line break, and a space or control character at the end. It turns a backslash into a slash, folds `.` and `..` segments, drops a `#` and what follows it, and percent-encodes a character a URL does not carry as written. So `SERVICE_TOK`, a line break, then `EN=<value>` in the path of a `POST /grant` operation is read as `SERVICE_TOKEN=<value>`, the way it is sent. A path can name a host that way: `/\api.orders.example/orders` resolves as `//api.orders.example/orders`. The broker sends such a path only when the host is the audience's own, and sends it without the host, as `/orders`. The guard reads that same form, made with the same `audience`.
  - **Percent-decoded once**, the way the API decodes it, both as written and as sent. So `SERVICE_TOKEN%3D<value>` in a path segment is read as `SERVICE_TOKEN=<value>`.
  - A query written inside an operation's path is also read with `+` as a space.

  A match in any of these readings is a match in the path. A path the broker would not send has no form as sent: one that does not start with exactly one `/`, or that would leave the origin of the `audience`. Under a binding with a guard it is refused as `guard-outbound-unreadable`, before a token is asked for.
- The query of a proxied call is decoded before the guard reads it. Each parameter is read by its name and by its value, and a parameter with no match in either is then read by the two together as `name=value`, the way it is sent. So `?SERVICE_TOKEN=<value>` is read as `SERVICE_TOKEN=<value>`. A match in the name or in the value alone is replaced in place or refused, as the binding says. A parameter with no such match is read together, and a match there is refused under `"outbound": "refuse"`; under `"outbound": "replace"` the parameter is sent with its name kept and `stand-in:guard:<class>` as its whole value, counted once. In the `query` of a `POST /grant` operation, a value that is a number or a list is read together with its name as the text the broker sends for it.
- Member names are read as well as values. In a JSON body a name and its value are read as two texts, not together.
- The method is not read by a guard. It is one of `GET`, `POST`, `PUT`, `PATCH` and `DELETE`, written in capitals, on both routes: the proxy route answers another method with a 405, and `POST /grant` answers an operation with another `method` with a 400, each before any grant is read.

### A guard that cannot read is a refusal

A guard that fails, that takes longer than its time bound, or that is handed something it cannot read whole has not read the text. The call is refused and nothing crosses. The agent receives `403 {"error":"denied"}`, the answer every denial gets, with no reason beside it. The direction and the fault are in the audit log: the `grant` record of the call holds one of these codes as its reason:

| Code | When |
|------|------|
| `guard-outbound-refused` | The guard matched in the request, and the binding refuses on a match or the match is in the path |
| `guard-outbound-failed`, `guard-inbound-failed` | The guard threw, the command exited with an error, or its answer was not a list of findings inside the text it was handed |
| `guard-outbound-timed-out`, `guard-inbound-timed-out` | The guard took longer than its time bound. A command is ended then |
| `guard-outbound-unreadable` | The request is not something the guard can read whole: its body is nested more than 128 levels deep, its path does not percent-decode (a `%` with no two hexadecimal digits after it, or encoded bytes that are not UTF-8), its path is one the broker would not send (it does not start with exactly one `/`, or it would leave the origin of the `audience`), or two member names would be the same once a match in each is replaced |
| `guard-inbound-unreadable` | The answer is not something the guard can read whole: it holds more than 1 MiB of text or is nested more than 128 levels deep, the API said it encoded its answer (`Content-Encoding`), its bytes are not UTF-8, or two member names would be the same once a match in each is replaced |

A refusal on the inbound side comes after the API ran the operation. None of its answer is returned.

### How each kind of body is read

- **Chunked and split bodies.** The broker reads the whole request body, and the whole answer of the API, before it does anything with either. The guard is handed the complete text, so a value split across two chunks is read as one value.
- **Streamed answers.** The proxy route does not stream. An answer reaches the agent only after it has ended and has been read.
- **Large request bodies.** A guard reads up to 1 MiB of text, and a request does not reach that bound. The broker reads 64 KB of a request body under any binding. It closes the connection on a larger one with no answer, before any grant is read: nothing is sent, no token is asked for, and no `grant` record is written.
- **Compressed request bodies.** A request body that is compressed is not JSON as sent, and is refused with a 400 before any grant is read, with or without a guard.
- **Compressed answers.** The broker asks the API for no encoding. An answer that states a `Content-Encoding` is not decoded, and under a binding with a guard it is refused as `guard-inbound-unreadable`.
- **Answers that are not UTF-8.** Under a binding with a guard the bytes of an answer are decoded as strict UTF-8. Bytes that are not UTF-8 are refused as `guard-inbound-unreadable`: compressed bytes with no `Content-Encoding` beside them (a gzip answer never is UTF-8), or binary. A binding with no guard is served such an answer as before, with a replacement character where a byte could not be decoded.
- **Text answers.** An answer that is not JSON is read as one text.

### A command as the guard

A command guard is started with no shell, once for each reading. The request is one reading: its path, query and body together. Each other form of the path is one more reading, and the query's parameters read as `name=value` are one more when a parameter is left to read that way. The answer is one reading. An empty string or an empty member name is no text and is not among the texts the command is handed, and an answer that holds no other text starts nothing: an empty body, `[]`, `null` or `true`. The command is given the `PATH` of the broker and no other environment variable. `timeoutMs` is its time bound, from 50 to 10000 milliseconds, and 2000 when omitted.

The broker writes one JSON object to the command's standard input:

```json
{ "version": 1, "direction": "inbound", "texts": ["first text", "second text"] }
```

The command writes one JSON object to its standard output and exits with status 0:

```json
{ "findings": [{ "text": 1, "start": 0, "end": 6, "class": "date-of-birth" }] }
```

`text` is the index of a text, and `start` and `end` are offsets into it in UTF-16 code units, as a JavaScript string counts them. A class is a lowercase letter followed by lowercase letters, digits and hyphens, 48 characters at most. A scanner with another output format needs a small wrapper that speaks this one.

The broker opens no connection for a guard. `credential-patterns` runs in the broker's process, and a command is handed the texts and nothing else. What a command you name does with them is that command's own.

### What the audit log holds for a guard

Under a binding with a guard, the `grant` record holds one member for each direction the guard read:

```
"guardOutbound":{"replaced":{},"refused":{},"faults":0},"guardInbound":{"replaced":{"secret-assignment":1},"refused":{},"faults":0}
```

| Member | It holds |
|--------|----------|
| `replaced` | For each class, how many matches were replaced by a stand-in |
| `refused` | For each class, how many matches the request was refused for |
| `faults` | `1` when the guard failed, ran out of time or could not read the text, and `0` otherwise. A fault is not counted as a match |

The record holds counts and class names. It holds no matched value, no stand-in and no member name. A record under a binding with no guard has neither member.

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

What comes back: the API's status and body, with none of the API's headers. A body the broker could read as JSON comes back as `application/json`, any other as `text/plain`. Streamed and binary responses are not supported. A 403 the API itself answers comes back with the API's body. Under a binding with `fields`, the body is the API's JSON with stand-ins for every value the list does not name ([Let the agent read only some fields](#let-the-agent-read-only-some-fields)). Under a binding with a `guard`, the request and the answer are read by the guard first ([Put a guard on what enters and what leaves](#put-a-guard-on-what-enters-and-what-leaves)).

The credential file is read again on every call, so a renewed credential written to the same path is used without a restart.

## What a refused call returns

| Status and body | When | Captured |
|-----------------|------|----------|
| `401 {"error":"Unauthorized"}` | No broker token, or a wrong one | Yes, with no token |
| `403 {"error":"denied"}` | The grant file does not name the grant, the credential does not verify, the binding's `match` fails, the path would leave the `audience`, the identity provider refuses the exchange, the binding lists `fields` and the API's answer is not JSON the broker can read, or the binding names a guard and the guard refused the request or could not read the request or the answer ([A guard that cannot read is a refusal](#a-guard-that-cannot-read-is-a-refusal)). The reason is in the audit log | Yes, for a grant the file names and for one it does not, both with an unsigned credential, and for a CSV answer under a binding with `fields` |
| `404 {"error":"Not found"}` | The broker was started without `--agent-atx` or without a grant file | Yes, without a grant file |
| `405 {"error":"Method not allowed"}`, with an `Allow` header | Any method but the five above | Yes, for `OPTIONS` |
| `400` with the reason | A query parameter given twice, a body that is not JSON, or a body that repeats a member | Yes, for a repeated parameter and a repeated member |
| `415 {"error":"Unsupported media type: a request body must be application/json"}` | A body without `Content-Type: application/json`, such as a form | Yes |
| `503 {"error":"The proxy route is unavailable on this broker (see the broker audit log)"}` | The credential file is missing, open to other users, too large or not a credential when the call comes. The audit log records `proxy-agent-credential-unreadable` | Yes, with a file that held text that is not JSON |
| `502 {"error":"Bad gateway"}` | The API answered with no usable status | No |

## Next steps

- [Run the broker](run-broker.md): the grant file, the signing key to register with your identity provider, and every audit reason code.
- `node dist/cli.js broker check <provider id> --path <path>` tests a provider in the grant file against its real token endpoint and API before an agent depends on it ([Run the broker: Check a provider](run-broker.md#check-a-provider-against-the-real-system)).
