/**
 * 1Password backend — stores secrets in a 1Password vault using the `op` CLI.
 *
 * Each secret is stored as a Password item with:
 *   vault  = "Secretless" (configurable, auto-created on first write)
 *   title  = key (e.g. "mcp/claude-desktop/my-server/API_KEY")
 *   tag    = "secretless" (for filtering managed items)
 *   field  = password (the secret value)
 *
 * Prerequisites:
 *   - 1Password CLI v2+ installed (https://developer.1password.com/docs/cli)
 *   - Signed in via `op signin`, biometric unlock, or OP_SERVICE_ACCOUNT_TOKEN
 *
 * Security properties:
 *   - Secrets never touch the local filesystem (unlike local backend)
 *   - Cross-device sync via 1Password (unlike OS keychain, which is device-local)
 *   - Full audit trail in 1Password for enterprise visibility
 *   - Biometric unlock (Touch ID / Windows Hello) when available
 *   - Service account tokens for CI/CD automation
 *
 * Uses execFileSync (no shell) to prevent injection via secret values.
 */

import { execFileSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { WritableSecretBackend, BackendHealth, KeyListing, ResolveOptions, StoreScopeLine } from './types';
import { BACKEND_CHILD_TIMEOUT_MS, BACKEND_CHILD_KILL_SIGNAL } from './bounded-child';

const DEFAULT_VAULT = 'Secretless';
const ITEM_TAG = 'secretless';
/** The one named source every backend child bound comes from. */
const DEFAULT_OP_TIMEOUT_MS = BACKEND_CHILD_TIMEOUT_MS;

/**
 * What `op` actually reported, without our own `Command failed: ...` argv echo.
 * Returns an indented block ending in a newline, or empty when there is nothing
 * useful to show.
 */
function opStderr(e: { stderr?: unknown; message?: string }): string {
  const raw = typeof e?.stderr === 'string' && e.stderr.trim()
    ? e.stderr
    : (e?.message ?? '');
  const kept = String(raw)
    .split('\n')
    .filter(line => line.trim() && !/^\s*Command failed:/.test(line))
    .map(line => `  ${line.trim()}`);
  return kept.length ? `${kept.join('\n')}\n` : '';
}

/** Per-invocation ceiling for `op`, overridable for slow approval flows. */
function opTimeoutMs(): number {
  const raw = Number(process.env.SECRETLESS_OP_TIMEOUT_MS);
  return Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_OP_TIMEOUT_MS;
}

/**
 * The JSON array an `op ... list --format json` printed. Empty output is an
 * empty list; output that is not a JSON array throws, since reading it as
 * empty would report that nothing is stored.
 */
function parseOpJsonArray<T>(out: string, command: string): T[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(out || '[]');
  } catch {
    throw new Error(`1Password returned output that is not JSON (${command}).\n  Verify: ${command} --format json`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`1Password returned JSON that is not a list (${command}).\n  Verify: ${command} --format json`);
  }
  return parsed as T[];
}

/** Minimal shape returned by `op item list --format json`. */
interface OpItem {
  id: string;
  title: string;
}

/** Shape returned by `op item get --fields password --format json`. */
interface OpFieldResult {
  value: string;
}

/** Shape returned by `op vault create/get --format json`. */
interface OpVault {
  id: string;
}

export class OnePasswordBackend implements WritableSecretBackend {
  readonly name = '1password';
  private readonly vaultName: string;
  private cachedVaultId: string | null = null;

  constructor(config?: Record<string, unknown>) {
    const vault = (config?.vault as string) ?? DEFAULT_VAULT;
    if (!/^[a-zA-Z0-9][a-zA-Z0-9 _-]{0,63}$/.test(vault)) {
      throw new Error(`Invalid vault name: "${vault}". Must start with alphanumeric, may contain spaces/hyphens/underscores (max 64 chars).`);
    }
    this.vaultName = vault;
  }

  /**
   * The vault this backend reads, and the account `op` reads it as where the
   * environment names one (OP_ACCOUNT, or a service account token as its
   * SHA-256), for the value cache's scope (cacheScope). Starts no `op`: an
   * app-integrated sign-in is read by the app, and asking it could prompt.
   */
  describeStore(): StoreScopeLine[] {
    const serviceAccountToken = process.env.OP_SERVICE_ACCOUNT_TOKEN ?? '';
    return [
      ['vault', this.vaultName],
      ['account', process.env.OP_ACCOUNT ?? ''],
      [
        'service-account-token-sha256',
        serviceAccountToken ? crypto.createHash('sha256').update(serviceAccountToken, 'utf-8').digest('hex') : '',
      ],
    ];
  }

  /**
   * Write a secret, replacing any previous value for the same key.
   *
   * ORDER MATTERS: create the replacement FIRST, and only delete the previous
   * item once the new one exists. The reverse order — which this used to do —
   * destroys the stored credential and then, if `op item create` fails for any
   * reason (app disconnected mid-command, vault permissions, network), leaves
   * the user with nothing. An overwrite that can lose the old value on failure
   * is not an overwrite, it is a delete with extra steps.
   *
   * Previous items are removed by ID rather than title, because between create
   * and delete two items legitimately share a title and `op item delete TITLE`
   * cannot tell them apart.
   */
  async store(key: string, value: string): Promise<void> {
    const vaultId = this.ensureVault();

    // Snapshot what is already there, BEFORE writing anything.
    const priorIds = this.findItemIdsByTitle(key, vaultId);

    // Create the new item via a JSON template file. Using a temp file (mode
    // 0600) keeps the secret value out of process argv, where it would be
    // visible in /proc/<pid>/cmdline on Linux. Always cleaned up in `finally`.
    const template = JSON.stringify({
      title: key,
      category: 'PASSWORD',
      tags: [ITEM_TAG],
      fields: [{
        id: 'password',
        type: 'CONCEALED',
        purpose: 'PASSWORD',
        value: value,
      }],
    });

    const tmpFile = path.join(os.tmpdir(), `secretless-op-${process.pid}-${Date.now()}.json`);
    try {
      fs.writeFileSync(tmpFile, template, { mode: 0o600 });
      // `--title` and `--tags` are passed as FLAGS as well as sitting in the
      // template. The template alone is not a contract we can verify offline,
      // and the tag is load-bearing: `listItems()` filters on it, so an item
      // that silently lands untagged is invisible to every later read. Flags
      // take precedence in `op item create`, so this is deterministic.
      this.op([
        'item', 'create',
        '--vault', vaultId,
        '--template', tmpFile,
        '--title', key,
        '--tags', ITEM_TAG,
      ]);
    } finally {
      try { fs.unlinkSync(tmpFile); } catch { /* already cleaned up */ }
    }

    // New value is committed. Now retire the superseded items.
    for (const id of priorIds) {
      try {
        this.op(['item', 'delete', id, '--vault', vaultId]);
      } catch {
        // The new value IS stored, so this is not a write failure. It does
        // leave a stale duplicate that would make reads ambiguous, so say so
        // rather than letting the next `get` return an old value silently.
        console.error(
          `secretless: stored "${key}" in 1Password, but could not remove the previous item (${id}).\n` +
          `  Two items now share this title and reads may return either one.\n` +
          `  Fix: op item delete ${id} --vault ${vaultId}`,
        );
      }
    }
  }

  /**
   * IDs of every item in the vault carrying this exact title.
   *
   * Deliberately does NOT filter by tag: an item written before tagging was
   * enforced, or by an older version, still shadows reads and must be cleaned
   * up. Returns empty on any failure — a snapshot we could not take must not
   * block a write.
   */
  private findItemIdsByTitle(title: string, vaultId: string): string[] {
    try {
      const out = this.op(['item', 'list', '--vault', vaultId, '--format', 'json']);
      const parsed = JSON.parse(out || '[]');
      if (!Array.isArray(parsed)) return [];
      return (parsed as OpItem[]).filter(i => i.title === title).map(i => i.id);
    } catch {
      return [];
    }
  }

  /**
   * Read every item titled `secretPath` (or under it, unless exact).
   *
   * Returns {} only when op answered and no listed item carries the title. A
   * vault lookup, item list or item get that fails rejects with op's message:
   * an empty result there would read as "not stored" to every caller, and a
   * skipped item would hand back part of what is stored as if it were all.
   */
  async resolve(secretPath: string, options?: ResolveOptions): Promise<Record<string, string>> {
    // null here means op listed the vaults and none has this name, so nothing
    // is stored; a lookup op could not answer throws instead.
    const vaultId = this.findVaultId();
    if (!vaultId) return {};

    // An item is read by its id, and only the list of item names maps a title
    // to an id, so an exact read lists names too, then reads the one item
    // titled `secretPath`.
    const items = this.listItems(vaultId);
    const matching = items.filter(
      i => options?.exact ? i.title === secretPath : (i.title === secretPath || i.title.startsWith(secretPath + '/')),
    );

    const results: Record<string, string> = {};
    for (const item of matching) {
      const value = this.getItemPassword(item.id, vaultId);
      if (value) {
        results[item.title] = value;
      }
    }
    return results;
  }

  /**
   * The title of every item at `prefix` and under `prefix/`, from the list of
   * item names `resolve` reads first (`op item list`): it carries titles and
   * ids and no field, so no value is asked for. A title two items share is
   * named twice. Fails as that list fails in `resolve`.
   */
  async listKeyNames(prefix: string): Promise<string[]> {
    const vaultId = this.findVaultId();
    if (!vaultId) return [];
    return this.listItems(vaultId)
      .map(i => i.title)
      .filter(title => title === prefix || title.startsWith(prefix + '/'));
  }

  /**
   * The keys under `prefix`, from the titles `op item list` gives. No
   * `op item get` runs, so no value reaches this process. A vault lookup or a
   * list that op could not answer throws, as in `resolve`.
   */
  async listEntryKeys(prefix: string): Promise<KeyListing> {
    const vaultId = this.findVaultId();
    if (!vaultId) return { keys: [], unread: [] };
    const titles = this.listItems(vaultId)
      .map(i => i.title)
      .filter(title => title === prefix || title.startsWith(prefix + '/'));
    // Two items can carry one title; it is one key.
    return { keys: [...new Set(titles)], unread: [], noteValuesNotChecked: true };
  }

  async delete(key: string): Promise<boolean> {
    const vaultId = this.getVaultId();
    if (!vaultId) return false;

    try {
      this.deleteByTitle(key, vaultId);
      return true;
    } catch {
      return false;
    }
  }

  async healthCheck(): Promise<BackendHealth> {
    const start = Date.now();
    try {
      this.op(['account', 'get', '--format', 'json']);
      return {
        healthy: true,
        latencyMs: Date.now() - start,
        message: '1Password CLI authenticated',
      };
    } catch {
      return {
        healthy: false,
        latencyMs: Date.now() - start,
        message: '1Password CLI not authenticated. Run `op signin` or set OP_SERVICE_ACCOUNT_TOKEN.',
      };
    }
  }

  // ---------------------------------------------------------------------------
  // Private helpers
  // ---------------------------------------------------------------------------

  /**
   * Run `op`, bounded in time.
   *
   * Without a timeout this blocks forever: `op` waits on the desktop app, and
   * the desktop app waits on a human who may not be at the machine — or on an
   * approval dialog that never rendered. A secrets lookup inside `run` then
   * hangs the user's whole command with no output at all. The window is wide
   * enough for a real Touch ID approval and short enough to fail visibly.
   */
  private op(args: string[]): string {
    try {
      return execFileSync('op', args, {
        stdio: ['pipe', 'pipe', 'pipe'],
        encoding: 'utf-8',
        timeout: opTimeoutMs(),
        killSignal: BACKEND_CHILD_KILL_SIGNAL,
      }) as unknown as string;
    } catch (err) {
      const e = err as NodeJS.ErrnoException & { signal?: string };
      // execFileSync surfaces a timeout as the kill signal, but not on every
      // path — `ETIMEDOUT` appears instead depending on where it trips. Match
      // both, or a timed-out call falls through to the generic branch and
      // reports something that reads nothing like "it timed out".
      if (e?.signal === BACKEND_CHILD_KILL_SIGNAL || e?.signal === 'SIGTERM' || e?.code === 'ETIMEDOUT') {
        throw new Error(
          `1Password did not respond within ${opTimeoutMs() / 1000}s (op ${args[0]} ${args[1] ?? ''}).\n` +
          `  This usually means an approval prompt is waiting, or the desktop app is not running.\n` +
          `  Verify: op account get\n` +
          `  Fix:    open the 1Password app, unlock it, and retry\n` +
          `  Adjust: SECRETLESS_OP_TIMEOUT_MS=60000`,
        );
      }
      // Everything else: keep what `op` actually said, drop our own argv echo.
      // No secret value is ever in this argv — that is why store() writes the
      // value to a mode-0600 template file — but the echo is noise that buries
      // op's real message, and vault ids and key names do not need reprinting.
      throw new Error(
        `1Password command failed (op ${args[0]} ${args[1] ?? ''}).\n` +
        `${opStderr(e)}` +
        `  Verify: op account get`,
      );
    }
  }

  /**
   * Get or create the Secretless vault. Returns the vault ID.
   * Caches the vault ID for the lifetime of this backend instance.
   */
  private ensureVault(): string {
    const existing = this.getVaultId();
    if (existing) return existing;

    const out = this.op([
      'vault', 'create', this.vaultName,
      '--format', 'json',
    ]);

    const vault: OpVault = JSON.parse(out);
    this.cachedVaultId = vault.id;
    return vault.id;
  }

  /**
   * Look up the vault ID by name. Returns null if the vault doesn't exist
   * or the CLI is not authenticated.
   *
   * Falls back to `op vault list` when `op vault get` fails due to
   * ambiguous name (multiple vaults with the same name). This prevents
   * ensureVault() from creating duplicate vaults.
   */
  private getVaultId(): string | null {
    try {
      return this.findVaultId();
    } catch {
      // CLI not available or not authenticated
      return null;
    }
  }

  /**
   * As getVaultId(), but a lookup op could not answer throws with op's
   * message. Returns null only when `op vault list` answered and no vault
   * carries this name.
   */
  private findVaultId(): string | null {
    if (this.cachedVaultId) return this.cachedVaultId;

    // Fast path: unambiguous vault lookup
    try {
      const out = this.op([
        'vault', 'get', this.vaultName,
        '--format', 'json',
      ]);

      const vault: OpVault = JSON.parse(out);
      this.cachedVaultId = vault.id;
      return vault.id;
    } catch {
      // May fail due to: not found, ambiguous name, or auth error
    }

    // Fallback: list all vaults and find by name (handles duplicate names).
    // A failure here is op's answer to "which vaults are there", so it throws.
    const out = this.op([
      'vault', 'list', '--format', 'json',
    ]);

    const vaults = parseOpJsonArray<{ id: string; name: string }>(out, 'op vault list');
    const match = vaults.find(v => v.name === this.vaultName);
    if (match) {
      this.cachedVaultId = match.id;
      return match.id;
    }
    return null;
  }

  /**
   * List all secretless-tagged items in the vault. Returns an empty array
   * only when op lists none; a failed list throws with op's message.
   */
  private listItems(vaultId: string): OpItem[] {
    const out = this.op([
      'item', 'list',
      '--vault', vaultId,
      '--tags', ITEM_TAG,
      '--format', 'json',
    ]);
    return parseOpJsonArray<OpItem>(out, 'op item list');
  }

  /**
   * Retrieve the password field value for a single item by ID.
   */
  private getItemPassword(itemId: string, vaultId: string): string {
    const out = this.op([
      'item', 'get', itemId,
      '--vault', vaultId,
      '--fields', 'password',
      '--format', 'json',
    ]);

    const field: OpFieldResult = JSON.parse(out);
    return field.value;
  }

  /**
   * Delete a single item by its title within the vault.
   * Throws if the item doesn't exist or can't be deleted.
   *
   * Uses `op item delete TITLE` — the CLI resolves titles within the
   * specified vault. Since secretless enforces unique titles (via
   * delete-before-create in store()), this is always unambiguous.
   */
  private deleteByTitle(title: string, vaultId: string): void {
    this.op([
      'item', 'delete', title,
      '--vault', vaultId,
    ]);
  }
}
