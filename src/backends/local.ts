import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';
import * as os from 'os';
import type { WritableSecretBackend, BackendHealth, ResolveOptions, StoreScopeLine } from './types';

const STORE_FILE = 'secrets.enc';
const META_FILE = 'secrets.meta.json';

/**
 * Store format this build can read. Written into the metadata on every write
 * and checked on every read.
 *
 * The check has always been the point of recording a version, and it was never
 * made: `version: '1'` was stamped and never compared, so a store written in a
 * format this build does not understand would be decrypted, parsed as whatever
 * it happened to parse as, and served with exit 0 (#104). A version that is
 * never read is not a version, it is a comment.
 */
const SUPPORTED_STORE_VERSION = '1';

interface StoreMeta {
  version: string;
  entries: Record<string, { createdAt: string }>;
}

/**
 * The store exists and this build cannot read it.
 *
 * Returning "no secrets" here is the failure #104 describes: every consumer
 * downstream — `run`, `status`, `verify`, a manifest check — reads an empty
 * store as a store with nothing in it, and reports success over a credential
 * set it never saw. There is no safe guess, so there is no guess.
 */
function unreadableStoreError(storePath: string, detail: string): Error {
  return new Error(
    [
      'The local secret store could not be decrypted.',
      '',
      '  Nothing was read. Refusing to report an empty store, because an empty',
      '  store and an unreadable one are not the same thing.',
      '',
      `  Store:   ${storePath}`,
      `  Reason:  ${detail}`,
      '',
      '  The encryption key is derived from your home directory and username, so',
      '  this is usually a store written under a different account, or copied',
      '  from another machine.',
      '',
      // Not `doctor`: it reports on shell profiles and env vars and would say
      // nothing at all about this. The two inputs to the key are what a user
      // can actually check, and a changed HOME is the common cause (sudo, a
      // container, a renamed account). Each remark is a line of its own under
      // its command: pasted, a remark in parentheses after the command is part
      // of it, and bash refuses the `(`.
      '  Verify:  printf \'%s %s\\n\' "$HOME" "$USER"',
      '           the key derives from these',
      '  Fix:     run under the account that wrote the store — or start a new one:',
      '           secretless-ai backend set keychain',
      '           then re-add your secrets',
    ].join('\n'),
  );
}

/** The store is readable but written in a format this build does not know. */
function unsupportedStoreVersionError(found: string): Error {
  return new Error(
    [
      `The local secret store is version ${found}; this build reads version ${SUPPORTED_STORE_VERSION}.`,
      '',
      '  Nothing was read. A newer store format decoded by an older build returns',
      '  bytes that are not the stored value, and every consumer downstream',
      '  believes them.',
      '',
      '  Verify:  secretless-ai --version',
      '  Fix:     npm install -g secretless-ai@latest',
    ].join('\n'),
  );
}

const SALT_FILE = '.salt';
const LOCK_FILE = 'secrets.lock';

/**
 * A lock this old is taken over whoever holds it. A writer holds the lock for
 * the time it takes to read, change and replace two small files, so a lock of
 * this age belongs to a process that is gone: one whose id another process now
 * has, or one on another host, whose id cannot be asked after from here.
 */
const LOCK_STALE_MS = 30_000;

/** How long a writer waits for the lock before it refuses to write. */
const LOCK_WAIT_MS = 90_000;

/** A file a writer was about to rename over the store or its metadata. */
const WRITE_LEFTOVER = /^secrets\.(enc|meta\.json)\.\d+\.[0-9a-f]{12}\.tmp$/;
/** A file a process was about to link into place as the lock or the salt. */
const CLAIM_LEFTOVER = /^(secrets\.lock|\.salt)\.\d+\.[0-9a-f]{12}\.tmp$/;

interface LockOwner {
  pid: number;
  host: string;
  token: string;
  at: string;
}

function errorCode(err: unknown): string | undefined {
  return (err as NodeJS.ErrnoException | null)?.code;
}

function removeQuietly(file: string): void {
  try {
    fs.unlinkSync(file);
  } catch {
    // Already gone, or not removable: neither stops the caller.
  }
}

/** A name beside `target` that no other process, and no other call, uses. */
function temporaryBeside(target: string): string {
  return `${target}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
}

/**
 * Replace `target` in one step: the whole of `data` goes to a file of its own
 * in the same folder, which is then renamed over `target`. A reader finds the
 * old contents or the new, never part of either, and two writers never share
 * the file they write to. `secrets.enc.tmp` was that shared file: one writer
 * renamed it away and the next failed with ENOENT, or renamed a file the other
 * was still writing. The mode of the file replaced is kept; a new file is
 * readable and writable by its owner only.
 */
function replaceFile(target: string, data: Buffer | string): void {
  let mode = 0o600;
  try {
    mode = fs.statSync(target).mode & 0o777;
  } catch {
    // No file to replace yet.
  }
  const tmp = temporaryBeside(target);
  try {
    const fd = fs.openSync(tmp, 'wx', 0o600);
    try {
      fs.writeFileSync(fd, data);
      fs.fchmodSync(fd, mode);
      try {
        fs.fsyncSync(fd);
      } catch {
        // A file system that cannot flush still holds the whole file.
      }
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, target);
  } catch (err) {
    removeQuietly(tmp);
    throw err;
  }
}

/**
 * Put `data` at `target` only if nothing is there, in one step, and say
 * whether this call did. The data is written to a file of its own first and
 * linked into place, so `target` never exists without its whole contents.
 * Where the file system has no hard links, an exclusive create stands in.
 */
function claimFile(target: string, data: Buffer | string): boolean {
  const tmp = temporaryBeside(target);
  fs.writeFileSync(tmp, data, { mode: 0o600, flag: 'wx' });
  try {
    fs.linkSync(tmp, target);
    return true;
  } catch (err) {
    if (errorCode(err) === 'EEXIST') return false;
    try {
      fs.writeFileSync(target, data, { mode: 0o600, flag: 'wx' });
      return true;
    } catch (second) {
      if (errorCode(second) === 'EEXIST') return false;
      throw second;
    }
  } finally {
    removeQuietly(tmp);
  }
}

function readSalt(saltPath: string): Buffer | null {
  try {
    const existing = fs.readFileSync(saltPath);
    return existing.length === 16 ? existing : null;
  } catch {
    return null;
  }
}

/**
 * Load or create a 16-byte random salt for key derivation.
 * The salt is stored at `<dir>/.salt` with 0o600 permissions.
 *
 * Two processes that start on a machine with no store yet both find no salt.
 * Each used to write its own, and the store was then encrypted under one salt
 * and read under the other: "could not be decrypted", on a store seconds old.
 * So a salt is put in place only where none is, and the process that came
 * second reads the first one's.
 */
function loadOrCreateSalt(dir: string): Buffer {
  const saltPath = path.join(dir, SALT_FILE);
  const existing = readSalt(saltPath);
  if (existing) return existing;

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const salt = crypto.randomBytes(16);
  if (claimFile(saltPath, salt)) return salt;
  const winner = readSalt(saltPath);
  if (winner) return winner;
  // A file is there and it is not a salt: nothing can have been encrypted
  // under it, so it is replaced, as it always was.
  replaceFile(saltPath, salt);
  return salt;
}

function readLockOwner(lockPath: string): LockOwner | null {
  try {
    const owner = JSON.parse(fs.readFileSync(lockPath, 'utf-8')) as Partial<LockOwner> | null;
    if (owner && typeof owner.pid === 'number' && typeof owner.host === 'string' && typeof owner.token === 'string') {
      return owner as LockOwner;
    }
  } catch {
    // Absent, or not a lock this build wrote.
  }
  return null;
}

/** Whether a process with this id exists on this host. */
function processExists(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    // EPERM: it exists and belongs to another user.
    return errorCode(err) === 'EPERM';
  }
}

/**
 * Whether the lock was left behind: its process on this host no longer
 * exists, or it is older than any writer holds one.
 */
function lockIsLeftBehind(lockPath: string): boolean {
  let ageMs: number;
  try {
    ageMs = Date.now() - fs.statSync(lockPath).mtimeMs;
  } catch {
    return false; // Released since it was found: the next attempt takes it.
  }
  if (ageMs > LOCK_STALE_MS) return true;
  const owner = readLockOwner(lockPath);
  if (!owner || owner.host !== os.hostname()) return false;
  return !processExists(owner.pid);
}

/**
 * Remove a lock that was left behind. Two waiting writers reach this
 * together, and the second must not remove the lock the first has taken since:
 * so the removal is itself done by one process at a time, which looks at the
 * lock again once it is that process.
 */
function removeLockLeftBehind(lockPath: string): void {
  const breaker = `${lockPath}.break`;
  let fd: number;
  try {
    fd = fs.openSync(breaker, 'wx', 0o600);
  } catch (err) {
    if (errorCode(err) !== 'EEXIST') throw err;
    // Another writer is removing it, or ended while it was.
    try {
      if (Date.now() - fs.statSync(breaker).mtimeMs > LOCK_STALE_MS) fs.unlinkSync(breaker);
    } catch {
      // Gone already.
    }
    return;
  }
  try {
    if (lockIsLeftBehind(lockPath)) removeQuietly(lockPath);
  } finally {
    fs.closeSync(fd);
    removeQuietly(breaker);
  }
}

/** The lock is held by a process that exists, for longer than a writer waits. */
function lockedStoreError(lockPath: string): Error {
  const owner = readLockOwner(lockPath);
  const lines = [
    'The local secret store is locked by another process.',
    '',
    '  Nothing was written. A second writer waits for the first, since two that',
    '  write at once keep the entries of one of them only.',
    '',
    `  Lock:    ${lockPath}`,
    `  Holder:  ${owner ? `process ${owner.pid} on ${owner.host}` : 'not recorded'}`,
    '',
  ];
  if (owner && owner.host === os.hostname()) lines.push(`  Verify:  ps -p ${owner.pid}`);
  lines.push('  Fix:     run the command again when that process has ended');
  return new Error(lines.join('\n'));
}

/** The lock was taken over while this process held it. */
function lostLockError(lockPath: string): Error {
  return new Error(
    [
      'The lock on the local secret store was taken over by another process.',
      '',
      '  Nothing was written. This process held the lock for longer than a writer',
      '  does, so another one took it to be left behind.',
      '',
      `  Lock:    ${lockPath}`,
      '',
      '  Fix:     run the command again',
    ].join('\n'),
  );
}

/**
 * Derive an encryption key using scrypt with a persistent random salt.
 * Falls back to SHA-256 (legacy) when no salt file exists and data was
 * encrypted with the old scheme.
 */
function deriveKey(keyMaterial: string, salt: Buffer): Buffer {
  return crypto.scryptSync(keyMaterial, salt, 32, { N: 16384, r: 8, p: 1 });
}

/**
 * Derive the legacy (pre-salt) encryption key via single SHA-256.
 * Used only during migration from the old key derivation scheme.
 */
function deriveLegacyKey(keyMaterial: string): Buffer {
  return crypto.createHash('sha256').update(keyMaterial).digest();
}

/**
 * Local encrypted store backend — resolves secrets from a local AES-256-GCM encrypted file.
 * Used for development/local setups. Zero network dependencies.
 */
export class LocalBackend implements WritableSecretBackend {
  readonly name = 'local';
  private readonly storeDir: string;
  private readonly encryptionKey: Buffer;
  private readonly keyMaterial: string;

  constructor(config?: Record<string, unknown>) {
    const home = process.env.HOME ?? process.env.USERPROFILE ?? '/tmp';
    this.storeDir = (config?.storeDir as string) ?? path.join(home, '.secretless-ai', 'store');

    // Key material is either caller-supplied or derived from machine-specific data.
    // The actual encryption key is derived via scrypt with a persistent random salt.
    this.keyMaterial = (config?.key as string) ?? `${home}-secretless-${process.env.USER ?? 'default'}`;
    const salt = loadOrCreateSalt(this.storeDir);
    this.encryptionKey = deriveKey(this.keyMaterial, salt);

    // Migration: if secrets.enc exists but was encrypted with the legacy SHA-256 key,
    // re-encrypt with the new scrypt-derived key.
    this.migrateIfNeeded();
  }

  /** The store directory this backend reads, for the value cache's scope (cacheScope). */
  describeStore(): StoreScopeLine[] {
    return [['store', path.resolve(this.storeDir)]];
  }

  /** Zero the encryption key buffer. Call when the backend is no longer needed. */
  destroy(): void {
    this.encryptionKey.fill(0);
  }

  /**
   * Detect and migrate data encrypted with the legacy SHA-256 key.
   * If the current (scrypt) key cannot decrypt the store but the legacy key can,
   * re-encrypt with the new key and persist.
   */
  private migrateIfNeeded(): void {
    const storePath = path.join(this.storeDir, STORE_FILE);
    if (!fs.existsSync(storePath)) return;

    try {
      // Try decrypting with the new key — if it works, no migration needed
      const data = fs.readFileSync(storePath);
      this.decrypt(data);
    } catch {
      // New key failed — try legacy key
      try {
        const data = fs.readFileSync(storePath);
        const legacyKey = deriveLegacyKey(this.keyMaterial);
        const iv = data.subarray(0, 16);
        const tag = data.subarray(16, 32);
        const ciphertext = data.subarray(32);
        const decipher = crypto.createDecipheriv('aes-256-gcm', legacyKey, iv);
        decipher.setAuthTag(tag);
        const plaintext = decipher.update(ciphertext) + decipher.final('utf-8');
        legacyKey.fill(0);

        // Legacy key worked — re-encrypt with new key. Under the lock, and
        // only if the file is still the one read: another process may have
        // done this already and stored a new entry since.
        this.withLockSync(() => {
          if (!fs.readFileSync(storePath).equals(data)) return;
          replaceFile(storePath, this.encrypt(plaintext));
        });
      } catch {
        // Neither key works — store is corrupted, nothing to migrate
      }
    }
  }

  /**
   * Read and decrypt the store.
   *
   * The single read path, so no caller can reach the contents by a route that
   * treats a failure differently. Absent is `{}` — a machine with no secrets yet
   * is a real, healthy state. Present-but-unreadable throws.
   */
  private readStore(): Record<string, string> {
    const storePath = path.join(this.storeDir, STORE_FILE);
    if (!fs.existsSync(storePath)) return {};

    // Version first: a store this build cannot interpret must not be decoded on
    // the chance that it parses.
    const version = this.readStoreVersion();
    if (version !== null && version !== SUPPORTED_STORE_VERSION) {
      throw unsupportedStoreVersionError(version);
    }

    // Decrypt and parse are separated so the `Reason` line can quote one and
    // never the other. A cipher error describes the ciphertext and is safe to
    // show; `JSON.parse` quotes the input it choked on, and here that input is
    // the decrypted store — so a malformed store would print secret material
    // into an error message, which is the #117 class arriving by another door.
    let plaintext: string;
    try {
      plaintext = this.decrypt(fs.readFileSync(storePath));
    } catch (err) {
      throw unreadableStoreError(storePath, err instanceof Error ? err.message : String(err));
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(plaintext);
    } catch {
      throw unreadableStoreError(storePath, 'decrypted contents are not valid JSON');
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw unreadableStoreError(storePath, 'decrypted contents are not a secret map');
    }
    return parsed as Record<string, string>;
  }

  /**
   * Store format version, or null when there is no metadata to read.
   *
   * Null is not a mismatch: metadata is only written on `store()`, so a store
   * carried over from a build that never wrote it has none. Treating that as a
   * mismatch would fail closed on a store that is fine.
   */
  private readStoreVersion(): string | null {
    const metaPath = path.join(this.storeDir, META_FILE);
    if (!fs.existsSync(metaPath)) return null;
    try {
      const meta = JSON.parse(fs.readFileSync(metaPath, 'utf-8')) as Partial<StoreMeta>;
      return typeof meta.version === 'string' ? meta.version : null;
    } catch {
      // Unparseable metadata says nothing about the store's format. The store
      // itself is the thing that has to decrypt, and it is checked next.
      return null;
    }
  }

  async resolve(secretPath: string, options?: ResolveOptions): Promise<Record<string, string>> {
    const store = this.readStore();

    // An exact read matches its own key alone. Otherwise an empty prefix
    // returns all secrets, and a prefix matches its key and every key under it.
    const results: Record<string, string> = {};
    for (const [key, value] of Object.entries(store)) {
      if (options?.exact ? key === secretPath : (!secretPath || key === secretPath || key.startsWith(secretPath + '/'))) {
        results[key] = value as string;
      }
    }
    return results;
  }

  /**
   * The keys stored under `prefix`. The store is one encrypted file, read
   * whole for any read, so this is the same read as `resolve` with the values
   * left where they are.
   */
  async listKeyNames(prefix: string): Promise<string[]> {
    return Object.keys(this.readStore()).filter(
      (key) => !prefix || key === prefix || key.startsWith(prefix + '/'),
    );
  }

  async healthCheck(): Promise<BackendHealth> {
    const start = Date.now();
    const storePath = path.join(this.storeDir, STORE_FILE);
    if (!fs.existsSync(storePath)) {
      return { healthy: false, latencyMs: Date.now() - start, message: 'No local store found' };
    }
    // Presence was the whole check, so `doctor` and `verify` called a store
    // healthy on the strength of a file existing — including the store they
    // could not decrypt, which is the one case the check exists to catch.
    try {
      this.readStore();
    } catch (err) {
      return {
        healthy: false,
        latencyMs: Date.now() - start,
        message: err instanceof Error ? err.message.split('\n')[0] : 'Local store unreadable',
      };
    }
    return { healthy: true, latencyMs: Date.now() - start, message: 'Local store available' };
  }

  /**
   * Take the store's lock, without waiting, and return the token that proves
   * it, or null when another process holds it.
   */
  private tryLock(): string | null {
    const token = crypto.randomBytes(12).toString('hex');
    const owner: LockOwner = { pid: process.pid, host: os.hostname(), token, at: new Date().toISOString() };
    return claimFile(this.lockPath(), JSON.stringify(owner)) ? token : null;
  }

  private lockPath(): string {
    return path.join(this.storeDir, LOCK_FILE);
  }

  /**
   * One attempt at the lock. When it is held, a lock left behind by a process
   * that no longer exists is removed for the next attempt, and a wait past
   * `deadline` is refused.
   */
  private attemptLock(deadline: number): string | null {
    const token = this.tryLock();
    if (token !== null) return token;
    const lockPath = this.lockPath();
    if (lockIsLeftBehind(lockPath)) {
      removeLockLeftBehind(lockPath);
    } else if (Date.now() > deadline) {
      throw lockedStoreError(lockPath);
    }
    return null;
  }

  /** How long to wait before the next attempt; uneven, so waiters spread out. */
  private static lockPauseMs(): number {
    return 5 + Math.floor(Math.random() * 20);
  }

  /**
   * Run `change` as the store's only writer. `change` is given a check to
   * call before it replaces a file: it throws when the lock is no longer this
   * process's, so a writer that was stopped for long enough to lose the lock
   * does not write over what the next writer stored.
   */
  private runLocked<T>(token: string, change: (stillHeld: () => void) => T): T {
    const lockPath = this.lockPath();
    const stillHeld = (): void => {
      if (readLockOwner(lockPath)?.token !== token) throw lostLockError(lockPath);
    };
    try {
      this.removeLeftovers();
      return change(stillHeld);
    } finally {
      if (readLockOwner(lockPath)?.token === token) removeQuietly(lockPath);
    }
  }

  /**
   * The lock is held across read, change and write. Without it, two writers
   * each read the store, each added an entry, and the second to write put
   * back a store without the first one's entry; both printed "Stored" and
   * exited 0. Readers take no lock: `replaceFile` gives them a whole file.
   */
  private async withLock<T>(change: (stillHeld: () => void) => T): Promise<T> {
    fs.mkdirSync(this.storeDir, { recursive: true, mode: 0o700 });
    const deadline = Date.now() + LOCK_WAIT_MS;
    let token: string | null;
    while ((token = this.attemptLock(deadline)) === null) {
      await new Promise((resolve) => setTimeout(resolve, LocalBackend.lockPauseMs()));
    }
    return this.runLocked(token, change);
  }

  /** `withLock` for the constructor, which cannot wait on a promise. */
  private withLockSync<T>(change: (stillHeld: () => void) => T): T {
    fs.mkdirSync(this.storeDir, { recursive: true, mode: 0o700 });
    const deadline = Date.now() + LOCK_WAIT_MS;
    const pause = new Int32Array(new SharedArrayBuffer(4));
    let token: string | null;
    while ((token = this.attemptLock(deadline)) === null) {
      Atomics.wait(pause, 0, 0, LocalBackend.lockPauseMs());
    }
    return this.runLocked(token, change);
  }

  /**
   * Remove the files a writer that was ended part-way left in the store's
   * folder. Called with the lock held: a file a writer was about to rename is
   * made under the lock, so any found now has no writer. A file made on the
   * way to the lock or the salt is made outside it, and is removed once it is
   * older than the instant it is needed for.
   */
  private removeLeftovers(): void {
    let names: string[];
    try {
      names = fs.readdirSync(this.storeDir);
    } catch {
      return;
    }
    for (const name of names) {
      const file = path.join(this.storeDir, name);
      if (WRITE_LEFTOVER.test(name)) {
        removeQuietly(file);
      } else if (CLAIM_LEFTOVER.test(name)) {
        try {
          if (Date.now() - fs.statSync(file).mtimeMs > LOCK_STALE_MS) fs.unlinkSync(file);
        } catch {
          // Gone already.
        }
      }
    }
  }

  /** Store a secret locally */
  async store(key: string, value: string): Promise<void> {
    await this.withLock((stillHeld) => {
      const storePath = path.join(this.storeDir, STORE_FILE);
      // "Corrupted store — start fresh" used to sit here, swallowing the read
      // failure and writing a one-entry store over the top. Storing one secret
      // silently deleted every other one, and the command printed "Stored: NAME"
      // and exited 0. A write is the worst possible moment to guess.
      const store: Record<string, string> = this.readStore();

      store[key] = value;
      const encrypted = this.encrypt(JSON.stringify(store));
      stillHeld();
      replaceFile(storePath, encrypted);

      // Update metadata
      const metaPath = path.join(this.storeDir, META_FILE);
      let meta: StoreMeta = { version: SUPPORTED_STORE_VERSION, entries: {} };
      try {
        if (fs.existsSync(metaPath)) {
          meta = JSON.parse(fs.readFileSync(metaPath, 'utf-8'));
        }
      } catch { /* ignore */ }

      // This build just wrote the store, so this build's format is what it is in.
      // Carrying forward whatever the file said would let an unstamped store stay
      // unstamped forever, and the version check has nothing to read.
      meta.version = SUPPORTED_STORE_VERSION;
      meta.entries = meta.entries ?? {};
      meta.entries[key] = { createdAt: new Date().toISOString() };
      replaceFile(metaPath, JSON.stringify(meta, null, 2));
    });
  }

  /** Delete a secret by key. Returns true if the key existed, false otherwise. */
  async delete(key: string): Promise<boolean> {
    const storePath = path.join(this.storeDir, STORE_FILE);
    if (!fs.existsSync(storePath)) return false;

    return this.withLock((stillHeld) => {
      // `false` here means "there was no such secret", and an unreadable store
      // cannot support that claim. `secret rm` reported the entry gone while it
      // sat in the store untouched.
      const store: Record<string, string> = this.readStore();

      if (!(key in store)) return false;

      delete store[key];
      const encrypted = this.encrypt(JSON.stringify(store));
      stillHeld();
      replaceFile(storePath, encrypted);

      // Update metadata
      const metaPath = path.join(this.storeDir, META_FILE);
      try {
        if (fs.existsSync(metaPath)) {
          const meta: StoreMeta = JSON.parse(fs.readFileSync(metaPath, 'utf-8'));
          delete meta.entries[key];
          replaceFile(metaPath, JSON.stringify(meta, null, 2));
        }
      } catch { /* ignore */ }

      return true;
    });
  }

  private encrypt(plaintext: string): Buffer {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.encryptionKey, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf-8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    // Format: [iv(16)][tag(16)][ciphertext]
    return Buffer.concat([iv, tag, encrypted]);
  }

  private decrypt(data: Buffer): string {
    const iv = data.subarray(0, 16);
    const tag = data.subarray(16, 32);
    const ciphertext = data.subarray(32);
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.encryptionKey, iv);
    decipher.setAuthTag(tag);
    return decipher.update(ciphertext) + decipher.final('utf-8');
  }
}
