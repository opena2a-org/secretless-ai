# Publish the broker's discovery document and key set

**Time:** 5 minutes, plus the time to put two files on your web host
**Prerequisites:** a source build of secretless-ai (see [Which version has it](#which-version-has-it)), a grant file whose `assertion.issuer` is an `https` URL ([Run the broker: Grants](run-broker.md#grants-run-an-operation-without-handing-over-the-credential)), and a web host that serves that URL

## When you need this

The broker signs an assertion for every grant it sends to an identity provider. The assertion's `iss` is the grant file's `assertion.issuer`, and its `kid` is `assertion.keyId`. Something outside the broker has to check that signature: the identity provider that exchanges the assertion for a token, or any other service, such as a cloud's identity federation, that you configure to trust the broker as an issuer. That is the verifier.

Some verifiers store a public key you paste in. For those, registering the `.pub.json` file next to the assertion key is enough ([Run the broker](run-broker.md#publish-the-brokers-keys-at-its-issuer-url)). Others trust an issuer by its URL. They read two files from under it:

- `<issuer>/.well-known/openid-configuration`, the discovery document, which says where the keys are.
- `<issuer>/.well-known/jwks.json`, the key set, where the verifier finds the public key by the assertion's `kid`.

`broker issuer export` writes both from the grant file and the broker's signing key, so you write neither by hand.

## Which version has it

`broker issuer export` was merged on 2026-12-04 (#614). `package.json` in the repository reads `0.24.0`, and `CHANGELOG.md` does not list the command under any heading. The newest published version is `0.23.0` (2026-08-19). So the published package may not have it. Until 0.24.0 is published, build from source, as [Install: From source](../install.md#from-source) shows:

```bash
git clone https://github.com/opena2a-org/secretless-ai.git
cd secretless-ai
npm install
npm run build
node dist/cli.js broker issuer export --help
```

If you use the source build, write `node dist/cli.js` wherever this page says `npx secretless-ai`.

## What the output on this page is

Every output block below was produced by running the built CLI on one machine, with a temporary home folder and a grant file like the one in [Point an agent's API base URL at the broker](broker-proxy.md#3-write-the-grant-file) (issuer `https://broker.example.com`, key id `broker-key-1`). No account, provider or real credential was used. Both the home folder and the folder the command ran in are shown as `/Users/you`; nothing else in the output was changed. In the files, the public key value `x` is shortened to `...`.

## Export the two files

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

The exit code is 0. That, and the `Publish each file at its URL` list, is how you know it worked: each file was written, and the URL under it is where it has to answer.

| Option | What it does |
|--------|--------------|
| `--out <dir>` | Required. The folder the two files are written under, in `.well-known/`. The folder is created if it does not exist. |
| `--grant-file <path>` | The grant file. Default `~/.secretless-ai/broker-grants.json`. |
| `--no-previous` | Leave the previous key out of the key set. See [If the old key may have been exposed](#if-the-old-key-may-have-been-exposed). |

The grant file is loaded as `broker start` loads it, so a file `broker start` refuses, the export refuses too. With no grant file at the path, or one it refuses, `broker issuer export` exits 1 and writes neither file ([Refusals](#refusals)). Loading it has the same side effects as a start. If the assertion key does not exist yet, the export creates it and its `.pub.json` beside it, and the report has one more line under `Previous key:`:

```
                 This run created the current key. No verifier has seen it before.
```

## The files it writes, and where each is served from

Both files are under `<out>/.well-known/`, each readable by all (mode `644`). Each is written beside its place and then renamed into it, so a web server that already serves the folder never hands out half a file.

`.well-known/openid-configuration`, served at `https://broker.example.com/.well-known/openid-configuration`:

```json
{
  "issuer": "https://broker.example.com",
  "jwks_uri": "https://broker.example.com/.well-known/jwks.json",
  "response_types_supported": [
    "id_token"
  ],
  "subject_types_supported": [
    "public"
  ],
  "id_token_signing_alg_values_supported": [
    "EdDSA"
  ]
}
```

`.well-known/jwks.json`, served at `https://broker.example.com/.well-known/jwks.json`:

```json
{
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "x": "...",
      "kid": "broker-key-1",
      "use": "sig",
      "alg": "EdDSA"
    }
  ]
}
```

To publish them:

1. Copy the `.well-known` folder, as it is, to the web root of the host in `assertion.issuer`. If the issuer has a path, such as `https://example.com/broker`, the folder goes under that path: the files are always at `<issuer>/.well-known/`.
2. Serve both files over `https`. Serve them unchanged: the discovery document names the key set's URL, and the key set's `kid` must match the `kid` the broker signs with.
3. Check that each one answers at its URL:

   ```bash
   curl -s https://broker.example.com/.well-known/openid-configuration
   curl -s https://broker.example.com/.well-known/jwks.json
   ```

   Each should print the file you exported.
4. Configure the verifier with the issuer `https://broker.example.com`, exactly as `assertion.issuer` writes it.

The files hold public keys only. The private key in the key file never leaves it, and the key set carries no private key member.

## When the key changes

The broker keeps one previous key so that assertions already signed with it still verify for a while. This is how it works:

1. Put a new key in the key file, or delete the key file to have one created. Give the new key a new `assertion.keyId` in the grant file.
2. Restart the broker, or run the export. Whichever loads the grant file first finds the new key. It keeps the old public key beside the key file, in `broker-assertion.key.previous.pub.json`, with the time it found the change (`retiredAt`).
3. Run `broker issuer export` again:

   ```bash
   npx secretless-ai broker issuer export --out ./issuer-site
   ```

   ```

     Secretless Broker: issuer export

     Grant file:    /Users/you/.secretless-ai/broker-grants.json
     Issuer:        https://broker.example.com
     Current key:   broker-key-2
     Previous key:  broker-key-1, in the key set until 2026-12-10T07:09:13.891Z

     Publish each file at its URL, unchanged:

       /Users/you/issuer-site/.well-known/openid-configuration
         https://broker.example.com/.well-known/openid-configuration
       /Users/you/issuer-site/.well-known/jwks.json
         https://broker.example.com/.well-known/jwks.json

   ```

   The key set now holds two keys, `broker-key-2` first and `broker-key-1` after it. The export exits 1 and writes neither file if the grant file is missing, or if the key changed and `assertion.keyId` did not.
4. Publish both files again.

The overlap is 24 hours from `retiredAt`. An assertion lives at most 12 hours (the longest `ttlSeconds` a binding may have), so every assertion the old key signed has expired before the old key leaves the key set.

The key set does not change by itself when the overlap ends. The old key stays in the published file until you export and publish again. An export made after the overlap holds the current key alone, and says so:

```
  Previous key:  broker-key-1, not in the key set (its overlap ended 2026-12-02T00:00:00.000Z)
```

That line was captured with the `retiredAt` in the previous key file moved back by hand, rather than by waiting a day. So after a key change, export and publish twice: once right after the change, and once more after 24 hours to take the old key down.

Only one previous key is kept. A second key change within the 24 hours replaces the record of the first old key, and that key leaves the next export.

### The key changed and the key id did not

The export is refused, and writes neither file:

```

  Error: Cannot export the issuer files for grant file /Users/you/.secretless-ai/broker-grants.json: the key changed and assertion.keyId did not. The key before it is on record in /Users/you/.secretless-ai/broker-assertion.key.previous.pub.json under the same key id, and a verifier finds a key by its id: one that holds the old key under this id refuses every assertion the new key signs. Give the new key a new assertion.keyId in the grant file, restart the broker, and export again.

```

The exit code is 1. Loading the grant file has still recorded the key change, so after you change `assertion.keyId` the next export holds both keys.

### If the old key may have been exposed

Do not publish it. Whoever holds it could sign as the broker for as long as it is in the key set:

```bash
npx secretless-ai broker issuer export --out ./issuer-site --no-previous
```

```

  Secretless Broker: issuer export

  Grant file:    /Users/you/.secretless-ai/broker-grants.json
  Issuer:        https://broker.example.com
  Current key:   broker-key-2
  Previous key:  broker-key-1, left out of the key set (--no-previous)
                 Kept on record in /Users/you/.secretless-ai/broker-assertion.key.previous.pub.json

  Publish each file at its URL, unchanged:

    /Users/you/issuer-site/.well-known/openid-configuration
      https://broker.example.com/.well-known/openid-configuration
    /Users/you/issuer-site/.well-known/jwks.json
      https://broker.example.com/.well-known/jwks.json

```

Like every export, it exits 1 and writes neither file when there is no grant file at the path.

The key set holds the current key alone. Once you publish it, an assertion the old key signed stops verifying. The previous key file is kept; `--no-previous` changes only what is exported.

## Refusals

A refused export prints one `Error:` line, exits 1 and writes neither file. Each line says what to change. These were captured:

| Cause | The line says |
|-------|---------------|
| No grant file at the path | `Grant file <path> does not exist, so there is no issuer to export. Name the grant file the broker runs with: --grant-file <path>` |
| `assertion.issuer` is `http://...` | `assertion.issuer uses the scheme "http", and a verifier reads the broker's keys from <issuer>/.well-known/jwks.json over https only.`, then how to change it |
| `assertion.issuer` ends with `/` | `assertion.issuer ends with a slash.`, then why and how to change it |

The export is refused in the same way when `assertion.issuer` is not a URL, or carries a user name, a password, a query or a fragment. The broker itself still starts with such an issuer; only the export refuses it. A verifier compares the `iss` of an assertion with the issuer character for character, so after you change `assertion.issuer`, restart the broker and give each verifier the new issuer.

An argument the command cannot act on exits 2 before anything is read or written:

```

  broker issuer export needs --out <dir>, the folder the two files are written under.

  Usage: secretless-ai broker issuer export --out <dir> [--grant-file <path>] [--no-previous]

```

## What it does not do

- It serves nothing and uploads nothing. It writes two files to `--out`, and putting them on the host of `assertion.issuer` is up to you.
- It does not register anything with a verifier. Telling the identity provider or the cloud to trust `assertion.issuer` is a step at the verifier.
- It does not run on a schedule or when the key changes. After a key change, and again after the 24 hours of overlap, you run it and publish again yourself.
- It does not change a key. A new key comes from the key file; the export only reads it, or creates it when there is none.
- It does not check that the published files answer at their URLs. Use `curl` as in [The files it writes](#the-files-it-writes-and-where-each-is-served-from).

## Next steps

- [Run the broker](run-broker.md): the grant file, the signing key, and the audit log.
- [Check an exchange provider before you rely on it](broker-check.md): once the verifier trusts the issuer, `broker check` tests a provider against its real token endpoint and API.
