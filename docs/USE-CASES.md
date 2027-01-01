# Use cases

Step-by-step guides for common secretless-ai workflows. Each guide takes 2-10 minutes and includes expected output so you know it worked.

## Guides

| Guide | Scenario | Time |
|-------|----------|------|
| [Protect My Credentials](use-cases/protect-my-credentials.md) | Keep API keys out of AI tools | 2 min |
| [init Exited 1](use-cases/init-refused-path.md) | What a refused instruction file path means, the step that clears it, and the command that confirms the setup (source build) | 3 min |
| [verify Reports a Problem](use-cases/verify-reports-a-problem.md) | What each failing line of `verify` means, the command that fixes it, and the output that confirms the fix (source build) | 5 min |
| [Claude Code Was Blocked](use-cases/claude-code-blocked.md) | What a guard-hook refusal means, and giving the command the secret by name instead (source build) | 5 min |
| [A Credential Reached a Transcript](use-cases/transcript-credential.md) | Find a credential in a saved Claude Code transcript, redact it, rotate the key and turn on the watcher (source build) | 5 min |
| [Secure MCP Configs](use-cases/secure-mcp-configs.md) | Encrypt credentials in MCP server configurations | 3 min |
| [MCP Server Not Starting](use-cases/mcp-server-not-starting.md) | Run a protected entry's command by hand, read the wrapper's message, fix it and confirm (source build) | 5 min |
| [Bring Your Own Vault](use-cases/bring-your-own-vault.md) | Point Secretless at HashiCorp Vault, GCP SM, or 1Password | 3 min |
| [Named Profiles](use-cases/named-profiles.md) | Choose which store a command uses, list every profile, read a miss that names another profile (source build) | 5 min |
| [Run the Broker](use-cases/run-broker.md) | Policy-gated credential daemon for multi-agent runtimes | 3 min |
| [From `broker try` to Your First Real Provider](use-cases/broker-first-provider.md) | The order of the broker pages, from the local stand-in to one real exchange provider (source build) | 2 min to read |
| [Broker Start Refused: Malformed Policy File](use-cases/broker-policy-refused.md) | What `Failed to load policies from` means, the form of a valid policy file, and the line that confirms the fix (source build) | 3 min |
| [Point an Agent's API Base URL at the Broker](use-cases/broker-proxy.md) | The agent keeps calling its API; the broker adds the credential (source build) | 5 min |
| [Publish the Broker's Discovery Document and Key Set](use-cases/broker-issuer-export.md) | Let an identity provider that trusts an issuer URL verify the broker's assertions (source build) | 5 min |
| [Write the Broker's Decisions as `gen_ai.tool.call.decision` Events](use-cases/broker-decision-events.md) | Each allowed or refused call as one line in a file you name, under a name from a proposal that may change (source build) | 5 min |
| [Grants Checked Against AIM](use-cases/broker-aim-grants.md) | What a deny means when AIM is unreachable or does not know the agent, and the step that fixes each | 5 min |
| [Storage Backends](use-cases/storage-backends.md) | Choose a backend, switch, and read the refusal or "not read" line for a backend this version does not support | 5 min |
| [Switch the Storage Backend](use-cases/switch-storage-backend.md) | Why `secret list` is empty after `backend set`, where the secrets still are, and the commands that copy them across | 5 min |
| [Identity File Errors](use-cases/identity-file-errors.md) | What an identity.json error means and the command that fixes it | 3 min |
| [Team Setup](use-cases/team-setup.md) | Set up secretless for a team with shared backend | 5 min |
| [Store a Secret Without a Terminal](use-cases/store-secret-without-terminal.md) | Store a secret from a CI job, a container build or a script: the piped form, each refusal with its exit code, and what to do instead (source build) | 5 min |
| [Track an Exposed Key](use-cases/track-exposed-key.md) | Record a key that leaked, list what still waits for rotation, and close the record with the new value (source build) | 5 min |
| [Move Secrets to Another Machine](use-cases/move-secrets.md) | Export a passphrase-encrypted bundle, carry it, import it on the second machine and confirm the names (source build) | 5 min |
| [Migrate from .env](use-cases/migrate-from-dotenv.md) | Move from .env files to secure storage | 3 min |
| [Import a .env File](use-cases/import-env.md) | Import a project's .env file, check the stored names and run a command with the values (source build) | 5 min |
| [Run doctor](use-cases/run-doctor.md) | When to run `doctor`, what each line means and the command that fixes it | 5 min |
| [The Shell Profile Hook](use-cases/shell-profile-hook.md) | What adds the hook, what it exports, how to check for it and how to remove it | 5 min |
| [Run with Telemetry Off](use-cases/telemetry-off.md) | Make sure secretless-ai sends nothing, and check it | 2 min |
| [Remove from a Project](use-cases/remove-from-project.md) | What `init` wrote, how to take it out, and what `status` says after | 5 min |
| [Remove from a Machine](use-cases/remove-from-machine.md) | What Secretless left outside your projects and how to remove each | 10 min |

## Which guide should I start with?

- **Solo developer, first time:** Start with [Protect My Credentials](use-cases/protect-my-credentials.md). One command, immediate protection.
- **Using MCP servers:** Go to [Secure MCP Configs](use-cases/secure-mcp-configs.md). MCP client configs often hold API keys in plaintext JSON, which any assistant that can read files on your machine can read.
- **Already have a vault (HashiCorp / GCP / 1Password):** [Bring Your Own Vault](use-cases/bring-your-own-vault.md) shows how to point Secretless at it. No AIM required.
- **Multiple agents, need policy enforcement:** [Run the Broker](use-cases/run-broker.md) sets up the credential daemon with per-agent rate limits and an audit log.
- **Setting up a team:** Follow [Team Setup](use-cases/team-setup.md) to choose a shared backend and configure CI/CD.
- **Already using .env files:** [Migrate from .env](use-cases/migrate-from-dotenv.md) moves existing secrets to encrypted storage without changing your workflow.

## Full Reference

For the commands, see [Commands](commands.md) and [Store and use secrets](managing-secrets.md); for the layers, the supported tools and the storage backends, see [How it works](how-it-works.md). For what a scan opens, which gaps fail a build, and what each exit code means, see [Scan coverage and exit codes](scanning.md).
