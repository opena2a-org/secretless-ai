import { VERSION, DESCRIPTION, CLI, IS_EMBEDDED, wrapList } from './utils';

/**
 * Subcommands whose runner handles `--help` itself, as its first statement and
 * before any side effect. Everything else falls through to top-level help,
 * because those runners would otherwise perform the action rather than
 * describe it (`init --help` once created a literal `--help/` directory).
 *
 * Lives here rather than in cli.ts because cli.ts runs `main()` on import,
 * so a test importing it would exit the process.
 */
export const OWN_HELP = new Set<string>(['setup', 'env']);


export function printHelp(): void {
  // When embedded under a host CLI (SECRETLESS_CLI_PREFIX set), suppress the
  // standalone `Secretless v<version>` brand+version line — it shows
  // secretless's own version, which is misleading under the host's umbrella.
  // The description stays. Standalone keeps the banner exactly as before.
  const banner = IS_EMBEDDED ? '' : `  Secretless v${VERSION}\n`;
  // The package description, not a line written here: it names what Secretless
  // sets up and where the read gate is enforced. A test holds it to the README.
  const description = wrapList(DESCRIPTION.trim().split(/\s+/), '  ').join('\n');
  console.log(`
${banner}${description}

  Quick start:
    ${CLI} scan       Find hardcoded credentials
    ${CLI} init       Set up AI tool protections
    ${CLI} verify     Confirm secrets are hidden from AI

  Usage:
    ${CLI} init      Set up protections for your AI tools
    ${CLI} scan      Scan source and recognized config files for hardcoded secrets (--json for CI)
    ${CLI} status    Show protection status (--json for CI)
    ${CLI} verify    Verify keys are usable but hidden from AI (--all for full list)
    ${CLI} doctor    Diagnose shell profiles and plaintext git credentials (--fix: profiles)
    ${CLI} clean     Scan and redact credentials in transcripts
    ${CLI} watch     Monitor transcripts in real-time

  Secret Management:
    ${CLI} secret set <NAME>          Store a secret (prompts with input hidden)
    ${CLI} secret set NAME --from-clipboard
                                      Store a key copied from a web page, then clear the clipboard
    ${CLI} secret set NAME --description TEXT --meta key=value
                                      Also record what it is for (app, scopes, ...)
    ${CLI} secret list                List stored secret names
    ${CLI} secret list --long         Names with descriptions and metadata (--json, --app NAME)
    ${CLI} secret show <NAME>         Description and metadata, never the value
    ${CLI} secret exposed <NAME> --where NOTE  Record that a value was exposed
    ${CLI} secret list --needs-rotation  Exposed secrets not yet rotated (exit 1 if any)
    ${CLI} secret list --all-profiles  Names held by each profile, never values
    ${CLI} secret get <NAME>          Retrieve a secret value
    ${CLI} secret get --force <NAME>
                                      Retrieve in non-interactive contexts; refused inside an AI agent runtime
    ${CLI} secret rm <NAME>           Remove a secret
    ${CLI} secret sync --from <backend>  Copy .secretless names from a shared backend
    ${CLI} secret push NAME --to azure-kv --vault <name>
                                      Write a stored secret to a cloud secret store
    ${CLI} import <file>              Import secrets from .env file
    ${CLI} import --detect            Auto-find and import .env files
    ${CLI} export --out <file>.secretless-bundle [--only K1,K2]
                                      Write secrets to an encrypted bundle
    ${CLI} import <bundle> [--force]  Store a bundle's secrets on this machine
    ${CLI} run [--only K1,K2] -- <cmd>  Run with secrets injected
    ${CLI} env [--only K1,K2]         Output export statements for shell

  Project Setup:
    ${CLI} setup              Set up secrets from .secretless manifest
    ${CLI} setup --check      Check for missing required secrets (CI)

  Custom Rules:
    ${CLI} rules              List custom deny rules
    ${CLI} rules init         Create .secretless-rules.yaml template
    ${CLI} rules test <pat>   Test a pattern (see generated deny rules)

  Git Protection:
    ${CLI} hook install       Install pre-commit secret scanner
    ${CLI} hook uninstall     Remove pre-commit hook
    ${CLI} hook status        Check hook installation status
    ${CLI} scan-staged        Scan the files staged for commit (what the hook runs)
    ${CLI} git-credential install --host <host> --name <NAME>
                              Let git read an HTTPS token from the secret store
    ${CLI} git-credential uninstall --host <host>
                              Remove only the entries install added

  MCP Protection:
    ${CLI} protect-mcp [--backend TYPE]  Encrypt MCP server secrets
    ${CLI} mcp-status     Show MCP protection status
    ${CLI} mcp-status --history  Show which server was handed which secrets, by name
    ${CLI} mcp-pin <server>  Pin a server to its program as it is now
    ${CLI} mcp-unprotect  Restore original MCP configs

  Supply Chain:
    ${CLI} inventory      List the skills and instruction files assistants load, with hashes (--json)

  Backend Management:
    ${CLI} backend             Show current backend status
    ${CLI} backend set <type>  Set backend (local, keychain, 1password, vault, or gcp-sm)
    ${CLI} backend list        List all entries in current backend
    ${CLI} backend purge       Delete all entries (--prefix mcp|secret, --yes)
    ${CLI} migrate             Migrate secrets between backends

  Scope Discovery:
    ${CLI} scope discover <name>  Discover permissions and save baseline
    ${CLI} scope check <name>     Re-check and compare to baseline
    ${CLI} scope list             Show all stored baselines
    ${CLI} scope reset <name>     Clear baseline for re-baseline

  Scan Coverage (raise a cap the scan reports it hit):
    ${CLI} scan --max-files <n>          Raise the file-count cap (default 5000)
    ${CLI} scan --max-file-size <size>   Raise the per-file size cap (e.g. 20mb)
    ${CLI} scan --show-placeholders      Show values hidden as placeholders
    ${CLI} scan dist                     Scan a dependency or build output directory by path
    ${CLI} scan notes.txt                Scan a file the scan did not open, whatever its type

  Shell History:
    ${CLI} scan --history         Scan shell history for credentials
    ${CLI} scan-history           Scan shell history for credentials
    ${CLI} clean-history          Redact credentials in shell history
    ${CLI} clean-history --dry-run  Preview without modifying

  Identity Vault (requires @opena2a/aim-core):
    ${CLI} vault init                    Initialize vault with agent identity
    ${CLI} vault register <ns> [opts]    Register a credential in a namespace
    ${CLI} vault list                    List stored credentials (metadata only)
    ${CLI} vault rotate <ns> [opts]      Rotate a credential to a new value
    ${CLI} vault revoke <ns>             Revoke a namespace and delete credential
    ${CLI} vault exec <ns> -- <cmd>      Run command with vault credential injected
    ${CLI} vault audit                   Show vault audit log
    ${CLI} vault scan [dir]              Scan for credentials to migrate
    ${CLI} vault test                    Run vault self-test
    ${CLI} vault migrate [opts]          Migrate from SecretStore or .env file

  Credential Broker:
    ${CLI} broker start        Start the credential broker daemon
    ${CLI} broker start --agent-atx <path>   Serve /g/<grant>/ as one agent's API base URL
    ${CLI} broker stop         Stop the running broker daemon
    ${CLI} broker status       Show broker daemon status
    ${CLI} broker issuer export --out <dir>  Write the discovery document and key set
    ${CLI} broker try          Watch one grant work end to end, against local stand-ins
    ${CLI} broker check <id>   Test one provider against its real token endpoint and API
    ${CLI} broker connect <id> Add one exchange provider and one binding to the grant file

  Session Management:
    ${CLI} warm                Warm biometric session (Touch ID)
    ${CLI} warm --ttl 10m      Set session TTL (300, 5m, 1h, 1d)
    ${CLI} warm --no-broker    Skip auto-starting the broker daemon
    ${CLI} install             Install broker as macOS login daemon
    ${CLI} install uninstall   Remove login daemon
    ${CLI} install status      Check daemon installation status

  Claude Code Integration:
    ${CLI} hook --check-only   Session check (for PreToolUse hooks)
    ${CLI} hook --check-prompt Refuse a prompt that holds a credential (UserPromptSubmit hook)

  Cache (reduces OS auth prompts for keychain/1password):
    ${CLI} cache               Show cache status
    ${CLI} cache ttl <dur>     Set TTL (5m, 1h, 1d, off)
    ${CLI} cache clear         Clear cached secrets

  Clean options:
    --dry-run     Report findings without redacting
    --path <p>    Scan specific file or directory
    --last        Only clean the most recent session per project

  Watch actions:
    start         Start watching (foreground)
    stop          Stop the watcher
    status        Check if watcher is running, and which directories it covers
    install       Start the watcher in the background; on macOS also at each login
    uninstall     Remove LaunchAgent and stop the watcher
    --dir <path>  start, install: a directory to watch besides the default (repeatable)

  Other:
    ${CLI} feedback        Star, file an issue, or join the discussion
    ${CLI} telemetry [on|off|status]  Show or change usage telemetry
    ${CLI} ignore <path>   Append a path or glob to .secretlessignore
    ${CLI} ignore --pattern '*.golden.txt'
    ${CLI} trust           Follow this repository's .secretless profile: line
    ${CLI} diff [<ref>]    Show how secretless-managed files have changed
                                       vs a git ref (default HEAD)
    .secretlessignore                  gitignore-style file at repo root; default-ignore
                                       covers test/, __tests__/, examples/, e2e/, etc.

  Scan options:
    --include-tests          Include test files in source code scan
    --include-config         Also scan config-format files (.json, .yaml, .toml, .npmrc, ...) not on the built-in list
    --explain                Detailed per-finding view with remediation
    --no-ignore              Disable .secretlessignore + default-ignore. Dependency
                             and build output (node_modules/, dist/, build/, ...)
                             is still not entered; scan one by its path.
    --min-confidence <n>     Drop findings with composite confidence below n (0-1)
    --format <json|sarif>    JSON, or SARIF 2.1.0 for GitHub code scanning
    --check-validity         Ask the provider that issued each credential whether it
                             still accepts it. Opt-in; \`${CLI} scan --help\` lists the hosts.

  Options:
    -v, -V, --version    Show version
    -h, --help           Show this help

  Supports: Claude Code, Cursor, GitHub Copilot, Windsurf, Cline, Aider

  https://opena2a.org/secretless
`);
}
