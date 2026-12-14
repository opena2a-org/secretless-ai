# Install

Run Secretless with `npx`, install it from npm or Homebrew, or build it from source. One section says what removing the package leaves behind, and the last says how to check what a release installed and when Secretless reads a value it stores.

## npm

```bash
npx secretless-ai init          # run once, no install
npm install -g secretless-ai    # install globally
```

Requires Node.js 20.19 or later.

## Homebrew

```bash
brew install opena2a-org/tap/secretless-ai
```

## From source

```bash
git clone https://github.com/opena2a-org/secretless-ai.git
cd secretless-ai
npm install
npm run build && npm test
node dist/cli.js verify
```

Next: [Getting started](getting-started.md) takes a project from `init` to a first command that receives a stored secret, one confirmed step at a time. [Troubleshooting](troubleshooting.md) covers a first-run message that page does not show, and the command that fixes it.

## Upgrading

```bash
npm install -g secretless-ai      # or: brew upgrade opena2a-org/tap/secretless-ai
secretless-ai --version
```

If `protect-mcp` protects your MCP servers, run it once after upgrading to 0.24.0 or later:

```bash
npx secretless-ai protect-mcp
```

From 0.24.0 the `secretless-mcp` wrapper starts a server only from a config entry that `protect-mcp` has bound to the server's stored secrets. An entry runs the wrapper build its command names, so this check is made where that build is 0.24.0 or later. `protect-mcp` binds the entries it protected and lists each one it cannot bind, with what to change. In the configs it rewrites, it also moves each entry that runs through an earlier build's wrapper, or one whose version it cannot read, onto its own build's wrapper. Until it runs, the wrapper does not start a server from an unbound entry, and it prints this command. `mcp-status` names each entry that runs through a wrapper that does not check its binding, or one whose version it cannot read.

## Uninstall

Remove the package with the command for the route you installed by:

```bash
npm uninstall -g secretless-ai                 # installed from npm
brew uninstall secretless-ai                   # installed from the Homebrew tap
```

This removes only the program. Nothing else is touched, and the package has no uninstall step of its own that cleans up. These stay until you remove them by hand:

- what `init` wrote into your projects: the hook scripts in `.claude/hooks/`, the deny rules and hook entries in `.claude/settings.json`, and the Secretless block in `CLAUDE.md`;
- the stored secrets, in your OS keychain, in `~/.secretless-ai/store/`, or in the service a backend points at;
- the shell profile hook, if you accepted it when `secret set` asked, in `~/.zshenv` or `~/.bashrc`;
- the telemetry setting file, `~/.config/opena2a/telemetry.json`.

The same goes for the rest of `~/.secretless-ai/`, the login items, and any git credential helpers. Several removal steps run `secretless-ai` itself, so do them before you remove the package, in this order:

1. [Remove Secretless from a project](use-cases/remove-from-project.md): what `init` wrote in a project and how to take each part out. No command undoes `init`, so this is done by hand, and you repeat it in each project.
2. [Remove Secretless from a machine](use-cases/remove-from-machine.md): the stored secrets, the shell profile hook, the telemetry setting file and the other files outside projects. It ends with the package removal above.

## Verifying what was installed

Every release publishes via npm Trusted Publishing with SLSA v1 provenance. No long-lived `NPM_TOKEN`. GitHub Actions exchanges its OIDC token with npm at publish time.

```bash
npm view secretless-ai dist.attestations --json
# Expects non-empty result with predicateType "https://slsa.dev/provenance/v1"
```

Secretless sends no credential value to OpenA2A: [telemetry](../README.md#telemetry) carries no values. It reads a value it manages when a command you run needs it: to give it to a process (`run`, the `env` shell hook, an MCP server set up by `protect-mcp`, git through `git-credential`, a process that asks the `broker`), to compare it with one you are storing (`secret set`), to find and redact it in transcripts (`clean`, `watch`), to print it in an interactive terminal (`secret get`), to ask the service it belongs to what it can reach (`scope discover`), or to write it to a store or file you name (`migrate`, `secret sync`, `export`, and `secret push`, which sends it in an HTTPS request body to Azure Key Vault, HashiCorp Vault or GCP Secret Manager). Backends (OS keychain, 1Password, HashiCorp Vault, GCP Secret Manager, AES-256-GCM encrypted file) decrypt a value when one of these commands asks for it. `secretless-ai verify` runs an integrity check of your local install.
