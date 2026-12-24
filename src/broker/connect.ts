/**
 * `broker connect <id>`: add one exchange provider and one binding to the grant file.
 *
 * The command writes two entries a hand would otherwise write: `providers[<id>]` and one member
 * of `bindings`. It holds no rule on what either may be. The rules are the loader's
 * (`loadGrantConfig`), and the loader is asked twice: about the file as it stands, and about
 * the file as it would be, written under a new name beside it. Only a file the loader accepted
 * is renamed over the grant file, so a refusal leaves the grant file with the bytes it had.
 *
 * What is judged here is what the loader cannot see once the entries are in the file:
 *   - an id that `providers` already has. Assigning it would replace that provider without a
 *     word, and the loader would read one provider and accept it.
 *   - `--ttl` and `--min-trust-level` given as text that is not digits only. The file takes a
 *     number for each, and the text has to become one before the loader can judge its size.
 *
 * What the command is not:
 *   - It creates no grant file: `trust` and `assertion` say who the broker trusts and who it
 *     is, and no flag here states either.
 *   - It creates no key. Both loads are read-only, so a missing assertion key is refused.
 *   - It makes no request. Whether the token endpoint answers is for `broker check`.
 *   - It tells no running broker. The broker reads the grant file once, at start.
 *   - It takes no secret. No member of a grant file is one.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { loadGrantConfig } from './grant-config';
import { parseJsonRefusingDuplicates } from './strict-json';
import { DEFAULT_GRANT_FILE } from './daemon';
import { escapeForDisplay } from '../display-safe';
import { EXIT_USAGE } from '../argv';

/** What `broker connect` takes, said after each refusal of its arguments. */
export const CONNECT_USAGE =
  'Usage: secretless-ai broker connect <id> --token-endpoint <url> [--client-id <id>] ' +
  '--grant <grant://name> --trust-class <class> [--min-trust-level <n>] [--oasb-level <floor>] ' +
  '--scope <scope> --audience <url> --ttl <seconds> [--grant-file <path>]';

export interface ConnectOptions {
  /** `--token-endpoint`: the provider's `tokenEndpoint`. */
  tokenEndpoint: string;
  /** `--client-id`: the provider's `clientId`. Not given, the provider has none. */
  clientId?: string;
  /** `--grant`: the binding's `grant`. */
  grant: string;
  /** `--trust-class`: the binding's `match.trustClass`. */
  trustClass: string;
  /** `--min-trust-level`, as typed: the binding's `match.minTrustLevel`. Not given, it has none. */
  minTrustLevel?: string;
  /** `--oasb-level`: the binding's `match.oasbLevel`. Not given, it has none. */
  oasbLevel?: string;
  /** `--scope`: the binding's `resolve.scope`. */
  scope: string;
  /** `--audience`: the binding's `resolve.audience`. */
  audience: string;
  /** `--ttl`, as typed: the binding's `resolve.ttlSeconds`. */
  ttl: string;
  /** The grant file. Default: ~/.secretless-ai/broker-grants.json. */
  grantFile?: string;
  /** Where the `ok:` lines go. Default: console.log. */
  out?: (line: string) => void;
  /** Where a refusal or a usage line goes. Default: console.error. */
  err?: (line: string) => void;
}

/** The text of an error, for a line. */
function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** The number `text` writes when it is digits only, else undefined. */
function digitsOnly(text: string): number | undefined {
  return /^[0-9]+$/.test(text) ? Number(text) : undefined;
}

/**
 * Add the provider `id` and one binding that resolves through it to the grant file. Returns 0
 * when the grant file was replaced by one the loader accepted, 1 when the loader refused the
 * file as it stands or as it would be, or the id is already there, and EXIT_USAGE when there is
 * no grant file or a number is not digits only. On any return but 0 the grant file has the
 * bytes and mode it had, and no file is left beside it.
 */
export async function runConnect(id: string, options: ConnectOptions): Promise<number> {
  const out = options.out ?? ((line: string) => console.log(line));
  const err = options.err ?? ((line: string) => console.error(line));
  const grantFile = options.grantFile ?? DEFAULT_GRANT_FILE;
  const shownFile = escapeForDisplay(grantFile);
  const shownId = escapeForDisplay(id);

  // a. The grant file as it stands: there, and one the loader accepts.
  if (!fs.existsSync(grantFile)) {
    err(
      `  Grant file ${shownFile} does not exist. broker connect adds to a grant file and ` +
      'creates none: write one with trust, assertion, an empty providers and an empty ' +
      'bindings, or name the one to add to: --grant-file <path>',
    );
    return EXIT_USAGE;
  }
  try {
    await loadGrantConfig(grantFile, { readOnly: true });
  } catch (e) {
    err(`  ${escapeForDisplay(messageOf(e))}`);
    err(`  ${shownFile} was not changed.`);
    return 1;
  }

  // b. The text, read with the parser the loader reads it with. A file the loader just
  //    accepted parses and has both sections; the tests below hold for one that was changed
  //    between the two reads.
  const parsed = await parseJsonRefusingDuplicates(fs.readFileSync(grantFile, 'utf-8'));
  if (!parsed.ok || !isRecord(parsed.value) || !isRecord(parsed.value.providers) || !Array.isArray(parsed.value.bindings)) {
    err(`  ${shownFile} changed while it was being read, and no longer loads. It was not written to. Run the command again.`);
    return 1;
  }
  const root = parsed.value;
  const providers = root.providers as Record<string, unknown>;
  const bindings = root.bindings as unknown[];
  if (Object.prototype.hasOwnProperty.call(providers, id)) {
    err(
      `  ${shownFile} already has a provider "${shownId}" under providers, and broker connect ` +
      'never overwrites an entry. Give an id the file does not hold, or change that provider ' +
      'in the file by hand.',
    );
    err(`  ${shownFile} was not changed.`);
    return 1;
  }

  // c. The two entries. A member whose flag was not given is absent, and no value but the two
  //    numbers is looked at.
  const ttlSeconds = digitsOnly(options.ttl);
  if (ttlSeconds === undefined) {
    err(`  --ttl ${escapeForDisplay(options.ttl)} is not a whole number of seconds, written in digits only. ${CONNECT_USAGE}`);
    return EXIT_USAGE;
  }
  let minTrustLevel: number | undefined;
  if (options.minTrustLevel !== undefined) {
    minTrustLevel = digitsOnly(options.minTrustLevel);
    if (minTrustLevel === undefined) {
      err(`  --min-trust-level ${escapeForDisplay(options.minTrustLevel)} is not a whole number, written in digits only. ${CONNECT_USAGE}`);
      return EXIT_USAGE;
    }
  }
  const provider: Record<string, unknown> = { mode: 'exchange', tokenEndpoint: options.tokenEndpoint };
  if (options.clientId !== undefined) provider.clientId = options.clientId;
  const match: Record<string, unknown> = { trustClass: options.trustClass };
  if (minTrustLevel !== undefined) match.minTrustLevel = minTrustLevel;
  if (options.oasbLevel !== undefined) match.oasbLevel = options.oasbLevel;
  // Defined, not assigned: assigning the id `__proto__` sets the object's prototype and adds
  // no member, and the file would be written with a binding and without its provider.
  Object.defineProperty(providers, id, { value: provider, enumerable: true, writable: true, configurable: true });
  bindings.push({
    grant: options.grant,
    match,
    resolve: {
      mode: 'exchange',
      providerId: id,
      scope: options.scope,
      audience: options.audience,
      ttlSeconds,
    },
  });

  // d. The result under a new name in the grant file's folder: there a relative keyFile
  //    resolves as it does for the grant file, and the rename stays on one file system. The
  //    open is exclusive, so it replaces no file that is there.
  const mode = fs.statSync(grantFile).mode & 0o7777;
  const tried = path.join(
    path.dirname(path.resolve(grantFile)),
    `.${path.basename(grantFile)}.connect-${crypto.randomBytes(8).toString('hex')}.tmp`,
  );
  let leftOver = false;
  try {
    const fd = fs.openSync(tried, 'wx', mode);
    leftOver = true;
    try {
      // The mode an open gives is cut by the umask; the grant file's own is set after it.
      fs.fchmodSync(fd, mode);
      fs.writeFileSync(fd, `${JSON.stringify(root, null, 2)}\n`);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }

    // e. The loader's word on the result. Its text names the file it read, which is the new
    //    one; the reader's file is the grant file.
    try {
      await loadGrantConfig(tried, { readOnly: true });
    } catch (e) {
      err(`  ${escapeForDisplay(messageOf(e).split(tried).join(grantFile))}`);
      err(
        `  That is the grant file with the provider "${shownId}" and its binding added. ` +
        `${shownFile} was not changed.`,
      );
      return 1;
    }

    // f. Whole or not at all.
    fs.renameSync(tried, grantFile);
    leftOver = false;
  } catch (e) {
    err(`  ${shownFile} could not be written: ${escapeForDisplay(messageOf(e).split(tried).join(grantFile))}`);
    err(`  ${shownFile} was not changed.`);
    return 1;
  } finally {
    if (leftOver) fs.rmSync(tried, { force: true });
  }

  out(`  ok: added the provider ${shownId} and the binding of ${escapeForDisplay(options.grant)} to ${shownFile}.`);
  out('  The broker reads the grant file once, at start: restart a running broker to serve the grant.');
  out(
    '  Next, register the broker\'s public key with the provider, then test it: ' +
    `secretless-ai broker check ${shownId}` +
    (options.grantFile === undefined ? '' : ` --grant-file ${shownFile}`),
  );
  return 0;
}
