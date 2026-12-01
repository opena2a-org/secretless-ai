import * as path from 'path';
import { isKeychainAvailable, isKeychainLikely, isOnePasswordAvailable, isOnePasswordLikely, createBackend, effectiveBackendName } from '../backends/factory';
import { isGCPAvailable } from '../backends/gcp-sm';
import { readConfiguredBackend, writeBackendConfig, resolveBackendType, readCacheTtl, writeCacheTtl, parseDuration, formatTtl, unsupportedBackend, describeUnsupportedBackend, notReadLine, UnsupportedBackendError } from '../backends/config';
import { clearCacheFile } from '../backends/cache';
import { readActiveProfile } from '../backends/profile';
import { migrateSecrets } from '../backends/migrate';
import type { MigrateResult } from '../backends/migrate';
import type { SelectableBackendType } from '../backends/config';
import { nearestMatch } from '../near-miss';
import { escapeForDisplay } from '../display-safe';
import { EXIT_USAGE } from '../argv';
import { CLI_BARE, formatCommandError } from './utils';

/**
 * The subcommands each dispatcher answers to, named once so the refusal below
 * and the usage line cannot drift apart.
 */
const BACKEND_SUBCOMMANDS = ['list', 'set', 'purge'];
const CACHE_SUBCOMMANDS = ['clear', 'ttl'];

/**
 * Refuse a subcommand token we do not recognise, instead of falling through to
 * the status page.
 *
 * `cache` and `backend` were the only two subcommand dispatchers in this tree
 * that answered an unrecognised token with a normal-looking report at exit 0 —
 * eight siblings (`secret`, `broker`, `vault`, `scope`, `hook`, `install`,
 * `rules`, `watch`) already refused it. Measured on 0.22.1: `cache clea`,
 * `cache ttls`, `backend lst` and `backend sett` all printed the status page
 * and exited 0. The sharp one is `backend purg`, a near-miss of the
 * DESTRUCTIVE `purge`: exit 0 and a status page, with nothing in the output or
 * the exit code separating "purged" from "never ran".
 *
 * ABSENT is not the same as UNRECOGNISED, and that distinction is the whole
 * guard: a bare `cache` or `backend` is an exploration and still prints the
 * status page at exit 0, exactly as it does today. Six of the eight siblings
 * behave the same way, so this matches the tree rather than inventing a third
 * convention.
 *
 * The unrecognised token is printed escaped, as those eight siblings print the
 * token they refuse: a line feed in it started a line of its own under this
 * message. That covers this refusal only; it says nothing about the other
 * values this file refuses, each of which is escaped (or not) where it prints.
 *
 * Exit 2, the refused-command-line code, not 1: 1 is "credentials found".
 */
function refuseUnknownSubcommand(verb: string, token: string, known: string[]): number {
  const near = nearestMatch(token, known);
  console.error(`\n  Unknown ${verb} command: ${escapeForDisplay(token)}${near ? ` (did you mean \`${near}\`?)` : ''}`);
  console.log(`  Usage: ${CLI_BARE} ${verb} <${known.join('|')}>`);
  console.log(`  Run \`${CLI_BARE} ${verb}\` with no arguments to see current status.\n`);
  return EXIT_USAGE;
}

export async function runBackend(args: string[]): Promise<number> {
  const subcommand = args[0];

  if (subcommand === 'list') {
    const backendType = resolveBackendType();
    const backend = createBackend(backendType);

    try {
      const [mcpEntries, secretEntries] = await Promise.all([
        backend.resolve('mcp'),
        backend.resolve('secret'),
      ]);
      const mcpKeys = Object.keys(mcpEntries).sort();
      const secretKeys = Object.keys(secretEntries).sort();
      const total = mcpKeys.length + secretKeys.length;

      console.log('\n  Secretless Backend Entries\n');

      if (total === 0) {
        console.log('  No entries found.\n');
        return 0;
      }

      if (mcpKeys.length > 0) {
        console.log(`  mcp/ (${mcpKeys.length} ${mcpKeys.length === 1 ? 'entry' : 'entries'}):`);
        for (const key of mcpKeys) {
          console.log(`    ${key}`);
        }
        console.log();
      }

      if (secretKeys.length > 0) {
        console.log(`  secret/ (${secretKeys.length} ${secretKeys.length === 1 ? 'entry' : 'entries'}):`);
        for (const key of secretKeys) {
          console.log(`    ${key}`);
        }
        console.log();
      }

      console.log(`  Total: ${total} ${total === 1 ? 'entry' : 'entries'}\n`);
      return 0;
    } catch (err) {
      console.error(`\n  Error: ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
  }

  if (subcommand === 'purge') {
    const hasYes = args.includes('--yes');
    let prefixFilter: string | undefined;
    const prefixIdx = args.indexOf('--prefix');
    // A --prefix given is bound, empty or not. An empty one was read as no
    // --prefix, so `--prefix '' --yes` deleted both kinds of entry (#490).
    if (prefixIdx !== -1) {
      const val = args[prefixIdx + 1];
      if (val !== 'mcp' && val !== 'secret') {
        // Nothing is deleted: EXIT_USAGE, as for a backend type `backend set`
        // does not take. It exited 1, the code for credentials found (#490).
        console.error(`\n  Unknown prefix: ${val ? escapeForDisplay(val) : '(none)'}. Use 'mcp' or 'secret'.\n`);
        return EXIT_USAGE;
      }
      prefixFilter = val;
    }

    const backendType = resolveBackendType();
    const backend = createBackend(backendType);
    const prefixes = prefixFilter ? [prefixFilter] : ['mcp', 'secret'];

    try {
      const results = await Promise.all(prefixes.map(p => backend.resolve(p)));
      const keysByPrefix: Record<string, string[]> = {};
      for (let i = 0; i < prefixes.length; i++) {
        const keys = Object.keys(results[i]);
        if (keys.length > 0) {
          keysByPrefix[prefixes[i]] = keys;
        }
      }

      const allKeys = Object.values(keysByPrefix).flat();
      if (allKeys.length === 0) {
        console.log('\n  No entries to purge.\n');
        return 0;
      }

      if (!hasYes) {
        console.log(`\n  This will delete ${allKeys.length} ${allKeys.length === 1 ? 'entry' : 'entries'} from the ${backendType} backend.\n`);
        for (const [prefix, keys] of Object.entries(keysByPrefix)) {
          console.log(`  ${prefix}/:  ${keys.length}`);
        }
        console.log(`\n  To confirm, run: secretless-ai backend purge${prefixFilter ? ` --prefix ${prefixFilter}` : ''} --yes\n`);
        return 0;
      }

      let deleted = 0;
      let failed = 0;
      for (const key of allKeys) {
        const ok = await backend.delete(key);
        if (ok) {
          deleted++;
        } else {
          failed++;
        }
      }

      if (prefixFilter) {
        console.log(`\n  Deleted ${deleted} ${prefixFilter}/ ${deleted === 1 ? 'entry' : 'entries'} from ${backendType}.`);
      } else {
        console.log(`\n  Deleted ${deleted} ${deleted === 1 ? 'entry' : 'entries'} from ${backendType}.`);
      }
      if (failed > 0) {
        console.log(`  Failed: ${failed}`);
      }
      console.log('  Re-import secrets: npx secretless-ai import .env');
      console.log();
      return 0;
    } catch (err) {
      console.error(`\n  Error: ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
  }

  if (subcommand === 'set') {
    const type = args[1];
    if (type !== 'local' && type !== 'keychain' && type !== '1password' && type !== 'vault' && type !== 'gcp-sm') {
      // An empty type counts as none, as an empty pattern does for `rules
      // test`: it printed `Unknown backend type: .` (#486).
      console.error(`\n  Unknown backend type: ${type ? escapeForDisplay(type) : '(none)'}. Use 'local', 'keychain', '1password', 'vault', or 'gcp-sm'.\n`);
      // No type, or one that is not a backend, names the types and sets
      // nothing, so it exits EXIT_USAGE, as `migrate` without --from or --to
      // does (#127). A type that is not a backend exited 1, the code for
      // credentials found (#486).
      return EXIT_USAGE;
    }

    if (type === 'keychain') {
      const kc = isKeychainAvailable();
      if (!kc.available) {
        console.error(`\n  Cannot use keychain backend: ${kc.message}\n`);
        return 1;
      }
    }

    if (type === '1password') {
      const op = isOnePasswordAvailable();
      if (!op.available) {
        console.error(`\n  Cannot use 1Password backend: ${op.message}\n`);
        return 1;
      }
    }

    if (type === 'vault') {
      if (!process.env.VAULT_ADDR || !process.env.VAULT_TOKEN) {
        console.error('\n  Cannot use Vault backend: VAULT_ADDR and VAULT_TOKEN must be set.\n');
        console.error('  Set them in your shell profile:');
        console.error('    export VAULT_ADDR=http://127.0.0.1:8200');
        console.error('    export VAULT_TOKEN=<your-token>\n');
        return 1;
      }
    }

    if (type === 'gcp-sm') {
      const gcp = isGCPAvailable();
      if (!gcp.available) {
        console.error(`\n  Cannot use GCP Secret Manager backend: ${gcp.message}\n`);
        return 1;
      }
    }

    // The store secrets were kept in until now, as `migrate --from` names it:
    // the configured backend or, with none configured, the platform keychain
    // the default upgrades to (#34) or the local file. Read before the write.
    //
    // `backend set` is the way out of a config naming a backend this version
    // does not implement, so it does not refuse it: it replaces it. That store
    // is not one `migrate` can name, so no migrate line is offered, and the
    // line says what is left behind.
    const configured = readConfiguredBackend();
    const left = unsupportedBackend();
    const previous: SelectableBackendType | undefined = configured.kind === 'supported'
      ? configured.type
      : left ? undefined : (effectiveBackendName('local') === 'local' ? 'local' : 'keychain');
    writeBackendConfig(type);
    // The value cache is one file keyed by entry name alone, holding what was
    // read from the backend configured until now. Left in place, a read
    // through the new backend's cache layer was answered with the previous
    // backend's entries until the TTL ran out, as `migrate` was before it
    // removed the file (#370, #372).
    clearCacheFile();
    console.log(`\n  Backend set to: ${type}\n`);
    // The top-level backend is the one written. A selected profile names its
    // own, and that one applies while it is selected (#181).
    const active = readActiveProfile();
    if ('profile' in active && active.profile) {
      console.log(`  Profile ${active.profile.name} is selected here (${active.profile.source}: ${escapeForDisplay(active.profile.from)}): its own backend applies while it is, not the one written above.\n`);
    }
    console.log('  Run `npx secretless-ai protect-mcp` to re-protect MCP servers with the new backend.');
    // Both names given: bare `migrate` prints only its usage line. Not offered
    // when the store is the one used until now, which `migrate` refuses.
    if (left) {
      console.log(`  The config named ${describeUnsupportedBackend(left)}: its secrets were not read and are not migrated.\n`);
    } else if (previous !== type) {
      console.log(`  Or use \`npx secretless-ai migrate --from ${previous} --to ${type}\` to migrate existing secrets.\n`);
    } else {
      console.log();
    }
    return 0;
  }

  if (subcommand !== undefined) {
    return refuseUnknownSubcommand('backend', subcommand, BACKEND_SUBCOMMANDS);
  }

  // Default: show current backend status.
  // Use the prompt-free *Likely() probes so listing the available backends
  // never triggers Touch ID or a "1Password Access Requested" dialog. Run
  // `npx secretless-ai backend set <type>` to invoke the active probe when
  // the user actually wants to switch.
  //
  // A config naming a backend this version does not implement is shown as
  // that, with every other line still read; the exit code is 1, as no
  // current backend could be named (#182).
  const unsupported = unsupportedBackend();
  const current = unsupported ? undefined : resolveBackendType();
  const configured = readConfiguredBackend();
  const configFile = configured.kind === 'supported' ? configured.type : undefined;
  const kc = isKeychainLikely();
  const op = isOnePasswordLikely();

  // Report the backend that will actually be CONSTRUCTED, not just the
  // configured value. `local` upgrades to the platform keychain where one
  // exists, and those two stores differ in ways a user acts on: the keychain is
  // shared across every project on the machine and can prompt for
  // authorization, the local encrypted file does neither (#111). Only the
  // unconfigured default is upgraded; `backend set local` is honoured (#327),
  // so this line names the command that selects the file.
  const effective = current === undefined ? undefined : effectiveBackendName(current);

  console.log('\n  Secretless Backend\n');
  if (unsupported) {
    console.log(`  Current:      ${describeUnsupportedBackend(unsupported)}`);
  } else if (effective !== current) {
    console.log(`  Current:      ${effective}  (default, because a platform keychain is available; \`${CLI_BARE} backend set local\` selects the encrypted file)`);
  } else {
    console.log(`  Current:      ${effective}${configFile ? '' : ' (default)'}`);
  }
  console.log(`  Config file:  ${unsupported ? unsupported.name === '' ? '(empty)' : escapeForDisplay(unsupported.name) : configFile ?? '(not set)'}`);
  if (unsupported) console.log(`  Not read:     ${notReadLine(unsupported, 'secret store not read')}; every secret command refuses it`);
  console.log(`  Keychain:     ${kc.available ? 'likely available' : 'unavailable'} (${kc.message})`);
  console.log(`  1Password:    ${op.available ? 'likely available' : 'unavailable'} (${op.message})`);
  const vaultAddr = process.env.VAULT_ADDR;
  const vaultConfigured = !!(vaultAddr && process.env.VAULT_TOKEN);
  console.log(`  Vault:        ${vaultConfigured ? 'configured' : 'not configured'} (${vaultConfigured ? vaultAddr : 'set VAULT_ADDR + VAULT_TOKEN'})`);
  const gcp = isGCPAvailable();
  console.log(`  GCP SM:       ${gcp.available ? 'available' : 'unavailable'} (${gcp.message})`);
  console.log(`  Platform:     ${kc.platform}`);
  console.log();
  console.log('  Commands:');
  console.log('    npx secretless-ai backend set local       Use local encrypted file');
  console.log('    npx secretless-ai backend set keychain     Use OS keychain');
  console.log('    npx secretless-ai backend set 1password    Use 1Password vault');
  console.log('    npx secretless-ai backend set vault        Use HashiCorp Vault');
  console.log('    npx secretless-ai backend set gcp-sm       Use GCP Secret Manager');
  console.log('    npx secretless-ai backend list             List all stored entries');
  console.log('    npx secretless-ai backend purge            Delete all entries (--yes to confirm)');
  console.log();
  return unsupported ? 1 : 0;
}

/**
 * The `migrate` usage line, with a backend already given filled in: given
 * `--from local`, it reads `migrate --from local --to <keychain|...>`, so the
 * line pasted back needs only the missing name.
 */
export function migrateUsage(backends: readonly string[], from?: string, to?: string): string {
  const slot = (given: string | undefined, other: string | undefined): string =>
    given ?? `<${backends.filter((b) => b !== other).join('|')}>`;
  return `npx secretless-ai migrate --from ${slot(from, to)} --to ${slot(to, from)}`;
}

export async function runMigrate(args: string[]): Promise<number> {
  let fromType: SelectableBackendType | undefined;
  let toType: SelectableBackendType | undefined;

  const validBackends = ['local', 'keychain', '1password', 'vault', 'gcp-sm'];
  // A --from or --to that is not a backend moves nothing: EXIT_USAGE, as a
  // flag value `scan` cannot use is refused. It exited 1, the code for
  // credentials found (#486).
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--from' && args[i + 1]) {
      const val = args[++i];
      if (validBackends.includes(val)) {
        fromType = val as SelectableBackendType;
      } else {
        console.error(`\n  Unknown backend type: ${escapeForDisplay(val)}. Valid: ${validBackends.join(', ')}\n`);
        return EXIT_USAGE;
      }
    }
    if (args[i] === '--to' && args[i + 1]) {
      const val = args[++i];
      if (validBackends.includes(val)) {
        toType = val as SelectableBackendType;
      } else {
        console.error(`\n  Unknown backend type: ${escapeForDisplay(val)}. Valid: ${validBackends.join(', ')}\n`);
        return EXIT_USAGE;
      }
    }
  }

  // --from or --to left out prints the usage and moves nothing: EXIT_USAGE,
  // as for an unknown subcommand (#127). The usage line names the backend
  // already given in its place, and offers the other flag only the backends
  // it would take, since one backend named as both is refused below (#471).
  if (!fromType || !toType) {
    console.error(`\n  Usage: ${migrateUsage(validBackends, fromType, toType)}\n`);
    return EXIT_USAGE;
  }

  // One backend named as both copies nothing: EXIT_USAGE, as for a --from or
  // --to that is not a backend. It exited 1, the code for credentials found
  // (#490).
  if (fromType === toType) {
    console.error(`\n  Source and destination backends are the same: ${fromType}\n`);
    return EXIT_USAGE;
  }

  // `migrate` copies secrets and then rewrites the configured backend. With a
  // config naming a backend this version does not implement, the store the
  // user chose is not one it can read from or name as `--from`, and the
  // rewrite would replace that choice with `--to` without a word: refused,
  // nothing copied, nothing written (#182).
  const unsupported = unsupportedBackend();
  if (unsupported) {
    console.error(formatCommandError(new UnsupportedBackendError(unsupported)));
    return 1;
  }

  // Validate vault env vars before attempting migration
  const vaultBackends = [fromType, toType].filter(t => t === 'vault');
  if (vaultBackends.length > 0 && (!process.env.VAULT_ADDR || !process.env.VAULT_TOKEN)) {
    console.error('\n  Vault backend requires VAULT_ADDR and VAULT_TOKEN environment variables.\n');
    console.error('  Set them in your shell:');
    console.error('    export VAULT_ADDR=http://127.0.0.1:8200');
    console.error('    export VAULT_TOKEN=<your-token>\n');
    return 1;
  }

  // Validate GCP credentials before attempting migration
  const gcpBackends = [fromType, toType].filter(t => t === 'gcp-sm');
  if (gcpBackends.length > 0) {
    const gcp = isGCPAvailable();
    if (!gcp.available) {
      console.error(`\n  GCP Secret Manager backend requires credentials: ${gcp.message}\n`);
      return 1;
    }
  }

  // `--from` is read in the source role, without the cache layer. The value
  // cache is one file keyed by entry name alone, and it answers whichever
  // backend asks. Through it this command copied what was cached under a name
  // instead of what `--from` holds: the configured backend's value for the same
  // name, or the source's own value from before a rotation. A cached empty
  // listing made it report that there was nothing to migrate (#370).
  const source = createBackend(fromType, undefined, true, { role: 'source' });
  // `--to` is the destination: the store this command configures, so an
  // unreachable one is reported as the destination, not as the configured
  // backend, and `--to local` is the encrypted file that `local` names once
  // configured, not the keychain the unconfigured default upgrades to (#372).
  const destination = createBackend(toType, undefined, true, { role: 'destination' });

  // Two names can be one store. With no backend configured, `--from local` is
  // the platform keychain, so `--from local --to keychain` copied the keychain
  // onto itself and reported each entry as migrated (#372). Neither side is
  // behind the cache layer, so each name is the store itself.
  if (source.name === destination.name) {
    console.error(`\n  Source and destination are the same store: --from ${fromType} and --to ${toType} are both ${source.name} on this machine.`);
    console.error('  Nothing was copied, and the configured backend is unchanged.');
    console.error(`  To configure ${toType} without copying anything: ${CLI_BARE} backend set ${toType}\n`);
    return 1;
  }

  console.log('\n  Secretless Migration\n');
  console.log(`  From: ${fromType}`);
  console.log(`  To:   ${toType}\n`);

  // Migrate all known prefixes. Some backends (keychain, 1password) return nothing
  // for empty prefix -- we need to resolve each prefix explicitly.
  const PREFIXES = ['secret', 'mcp'];

  try {
    // One prefix after the other, so that when a read fails nothing is still
    // being copied after this command has returned.
    const perPrefix: MigrateResult[] = [];
    for (const prefix of PREFIXES) {
      perPrefix.push(await migrateSecrets(source, destination, { deleteFromSource: false, prefix }));
    }
    const result = perPrefix.reduce(
      (acc, r) => ({
        migrated: acc.migrated + r.migrated,
        failed: acc.failed + r.failed,
        errors: [...acc.errors, ...r.errors],
      }),
      { migrated: 0, failed: 0, errors: [] as Array<{ key: string; message: string }> },
    );

    if (result.migrated === 0 && result.failed === 0) {
      console.log('  No secrets found to migrate.\n');
      return 0;
    }

    console.log(`  Migrated: ${result.migrated} secret(s)`);
    if (result.failed > 0) {
      console.log(`  Failed:   ${result.failed} secret(s)`);
      for (const err of result.errors) {
        console.log(`    - ${err.key}: ${err.message}`);
      }
    }
    console.log();

    // Update config to use the new backend
    writeBackendConfig(toType!);
    console.log(`  Backend config updated to: ${toType}`);
    console.log('  Run `npx secretless-ai protect-mcp` to update MCP wrapper configs.\n');
    return result.failed > 0 ? 1 : 0;
  } catch (err) {
    console.error(`\n  Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  } finally {
    // The cache holds what was read from the backend configured before this
    // command. Once the configured backend has
    // changed, or a migration has stopped part-way, an entry there is no longer
    // known to be the configured backend's value: after a migration whose
    // writes all failed, the new backend was answered for from the old one's
    // entries. The file is removed on every way out of the migration: nothing
    // found, migrated, partly failed, or stopped on an error (#370).
    clearCacheFile();
  }
}

export function runCache(args: string[]): number {
  const subcommand = args[0];

  if (subcommand === 'clear') {
    const removed = clearCacheFile();
    if (removed) {
      console.log('\n  Cache cleared.\n');
    } else {
      console.log('\n  No cache file found.\n');
    }
    return 0;
  }

  if (subcommand === 'ttl') {
    const value = args[1];

    if (!value) {
      // Show current TTL
      const current = readCacheTtl();
      console.log(`\n  Cache TTL: ${formatTtl(current)}${current <= 0 ? ' (disabled)' : ''}\n`);
      return 0;
    }

    const seconds = parseDuration(value);
    if (seconds < 0) {
      // Nothing is set: EXIT_USAGE, the refused-command-line code. It exited
      // 1, the code for credentials found (#486).
      console.error(`\n  Invalid duration: "${escapeForDisplay(value)}". Use: 5m, 1h, 1d, 300, or off\n`);
      return EXIT_USAGE;
    }

    writeCacheTtl(seconds);
    if (seconds <= 0) {
      // Also clear existing cache when disabling
      clearCacheFile();
      console.log('\n  Cache disabled. Existing cache cleared.\n');
    } else {
      console.log(`\n  Cache TTL set to ${formatTtl(seconds)}.\n`);
    }
    return 0;
  }

  if (subcommand !== undefined) {
    return refuseUnknownSubcommand('cache', subcommand, CACHE_SUBCOMMANDS);
  }

  // Default: show cache status
  const ttl = readCacheTtl();
  // The EFFECTIVE backend, not the configured one: `local` upgrades to the
  // platform keychain, which DOES prompt. Keying this off the configured value
  // printed "Not needed (local backend has no auth prompts)" on a machine whose
  // secrets were going to the keychain — advice that was exactly backwards.
  const unsupported = unsupportedBackend();
  if (unsupported) {
    // The TTL is read from the config file and is shown; whether the cache
    // applies depends on the backend, which is not read. Exit 1: not a pass.
    console.log('\n  Secret Cache\n');
    console.log(`  Backend:  ${describeUnsupportedBackend(unsupported)}`);
    console.log(`  TTL:      ${formatTtl(ttl)}${ttl <= 0 ? ' (disabled)' : ''}`);
    console.log(`  Status:   ${notReadLine(unsupported, 'not known, whether the cache applies was not read')}`);
    console.log('\n  Commands:');
    console.log('    secretless-ai cache ttl <duration>  Set cache TTL (5m, 1h, 1d, off)');
    console.log('    secretless-ai cache clear           Clear cached secrets');
    console.log();
    return 1;
  }
  const backendType = effectiveBackendName(resolveBackendType());
  const needsCache = backendType.startsWith('keychain') || backendType === '1password';

  console.log('\n  Secret Cache\n');
  console.log(`  Backend:  ${backendType}`);
  console.log(`  TTL:      ${formatTtl(ttl)}${ttl <= 0 ? ' (disabled)' : ''}`);

  if (!needsCache) {
    console.log(`  Status:   Not needed (${backendType} backend has no auth prompts)`);
  } else if (ttl <= 0) {
    console.log('  Status:   Disabled');
  } else {
    console.log('  Status:   Active');
  }

  console.log('\n  Commands:');
  console.log('    secretless-ai cache ttl <duration>  Set cache TTL (5m, 1h, 1d, off)');
  console.log('    secretless-ai cache clear           Clear cached secrets');
  console.log();
  return 0;
}
