# From `broker try` to your first real provider

**Time:** 2 minutes to read; each step links the page that takes it further
**Prerequisites:** Node 20.19+ and a source build of secretless-ai (see [Which version has it](#which-version-has-it))

Each broker page explains one part. This page gives their order: start from `broker try` on the local stand-in, then take one step at a time until an agent's grant runs through one real exchange provider. Read a linked page when you reach its step, not before.

## Which version has it

`CHANGELOG.md` lists `broker try` under `[0.24.0]`, and lists none of `broker connect`, `broker check` or `broker issuer export` under any heading. The newest published version is 0.23.0, so the published package may not have them. Until 0.24.0 is published, build from source, as [Install: From source](../install.md#from-source) shows, and write `node dist/cli.js` wherever this page says `npx secretless-ai`.

## The path, in order

### 1. Watch one grant work on the local stand-in

You see the whole grant path on this machine, against a stand-in token endpoint and API on loopback, without touching `~/.secretless-ai` or a running broker.

```bash
npx secretless-ai broker try
```

A run ends with this line:

```
  The agent's side received the API's answer and nothing else. It did not receive the token.
```

What each part of the output means: [Run the broker: See one grant work first](run-broker.md#see-one-grant-work-first).

### 2. Write the grant file's `trust` and `assertion` sections, and create the broker's key

The grant file says which issuers of agent credentials the broker trusts and who the broker is, and the first start creates the broker's assertion key and its public JWK. Write the two sections by hand, leave `providers` and `bindings` empty, start the broker once, then stop it.

```bash
npx secretless-ai broker start --grant-file <path> --no-resolve
```

What the two sections hold: [Add a provider and its binding: What the grant file must hold first](broker-connect.md#what-the-grant-file-must-hold-first).

### 3. Add your provider and its binding

One exchange provider and one binding that resolves through it are added to the grant file, and the file is replaced only by one that loads. Nothing is sent to your identity provider.

```bash
npx secretless-ai broker connect orders-idp --token-endpoint https://idp.example.com/token --grant grant://orders-db --trust-class orders:read --scope orders.read --audience https://api.example.com --ttl 300
```

`broker connect` adds to a grant file and creates none: without the file from step 2 it exits 2 and writes nothing. That file is `~/.secretless-ai/broker-grants.json` unless `--grant-file <path>` names another.

Every option and refusal: [Add a provider and its binding to the grant file](broker-connect.md).

### 4. Register the broker's public key with the provider

Your identity provider learns to accept assertions signed by this broker, for the grant file's `assertion.issuer`, the binding's `audience`, and the client id if you gave one. The public key to register is the JWK beside the assertion key:

```bash
cat ~/.secretless-ai/broker-assertion.key.pub.json
```

What the broker sends to the token endpoint, and how it authenticates as a client: [Connect the broker to your identity provider: the token exchange](broker-exchange.md).

### 5. Check the provider against the real token endpoint and API

The broker exchanges an assertion at your real token endpoint and makes one `GET` on the binding's `audience`, and prints `ok:` only when the provider gave a token and the API answered 2xx.

```bash
npx secretless-ai broker check orders-idp --path /orders
```

Without a grant file that holds the provider, `broker check` exits 2 before any request; on a `failed:` line it exits 1.

Each `failed:` line and the step that fixes it: [Check an exchange provider before you rely on it](broker-check.md).

### 6. Point the agent at the broker

The agent keeps calling its API the way it does now, with its API base URL set to `http://127.0.0.1:19421/g/<grant>`, and the broker adds a short-lived token to each call. Start the broker with the grant file and the agent's credential:

```bash
npx secretless-ai broker start --grant-file <path> --agent-atx <path>
```

Setting the base URL and reading a refused call: [Point an agent's API base URL at the broker](broker-proxy.md).

## Pages you need only for one goal

- [Publish the broker's discovery document and key set](broker-issuer-export.md): when your identity provider, or a cloud's identity federation, trusts the broker by its issuer URL instead of a key you paste in. It replaces the paste in step 4.
- [Grants checked against AIM](broker-aim-grants.md): when you start the broker with `--aim-url`, so each grant is also checked against AIM, and grants are denied.
- [Connect the broker to your identity provider: the grant file fields that choose the token endpoint](broker-exchange.md#the-grant-file-fields-that-choose-the-token-endpoint): when the provider's token endpoint is named by an `adapter` instead of a `tokenEndpoint`. `broker connect` writes only a `tokenEndpoint`, so you edit that provider entry by hand.
- [Run the broker](run-broker.md): when an agent should call `POST /grant` itself instead of the proxy route, or when you need the policy file, the audit log, or every audit reason code.
