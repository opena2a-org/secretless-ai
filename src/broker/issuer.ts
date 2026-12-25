/**
 * Issuer export: the two files a verifier reads to trust the broker's assertions.
 *
 * An identity provider or a cloud that trusts the broker starts from the issuer URL, the `iss`
 * of every assertion. It reads `<issuer>/.well-known/openid-configuration` to learn where the
 * keys are, and `<issuer>/.well-known/jwks.json` to find, by the assertion's `kid`, the public
 * key that verifies the signature. Both files are made here from the broker's own key and its
 * grant file, so neither is written by hand.
 *
 * WHAT THIS DOES NOT DO. It serves nothing: it writes files, and the operator publishes them
 * at the issuer URL. It writes no private key member. It changes nothing the grant loader
 * accepts: a grant file with an issuer no verifier could fetch from still loads and still
 * serves grants, and only the export refuses it.
 *
 * A CHANGED KEY. When the grant loader finds another key in the key file, it keeps the old
 * public key beside it (`previousPublicKeyFile`), with the time. The key set carries that key
 * for PREVIOUS_KEY_OVERLAP_SECONDS after that time, so an assertion the old key signed
 * verifies until it has expired.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { BROKER_SIGNING_ALG, brokerPublicJwk } from './cpi/assertion';
import { DEFAULT_GRANT_FILE } from './daemon';
import {
  loadGrantConfig,
  previousPublicKeyFile,
  publicJwkMembers,
  type GrantConfig,
} from './grant-config';
import { escapeForDisplay } from '../display-safe';

/**
 * How long the previous public key stays in the key set after a key change: 24 hours.
 *
 * An assertion lives for its binding's TTL, at most MAX_GRANT_TTL_SECONDS (12 hours, in
 * src/broker/cpi/types.ts), so every assertion the old key signed has expired before the old
 * key leaves the set.
 */
export const PREVIOUS_KEY_OVERLAP_SECONDS = 24 * 60 * 60;

/** The directory under the issuer URL, and under the export folder, that holds both files. */
export const WELL_KNOWN_DIR = '.well-known';
export const DISCOVERY_FILE_NAME = 'openid-configuration';
export const JWKS_FILE_NAME = 'jwks.json';

/** What of a loaded grant file the export reads. */
export type IssuerSource = Pick<
  GrantConfig,
  'file' | 'assertionKeyFile' | 'assertionIssuer' | 'assertionKeyId'
>;

/** The discovery document: these five members and no others. */
export interface IssuerDiscoveryDocument {
  issuer: string;
  jwks_uri: string;
  response_types_supported: string[];
  subject_types_supported: string[];
  id_token_signing_alg_values_supported: string[];
}

/** The key set: the current public key, and the previous one during its overlap. */
export interface IssuerKeySet {
  keys: Record<string, string>[];
}

/** What became of the previous key in one export. */
export type PreviousKeyOutcome =
  /** No key change is on record. */
  | { state: 'none' }
  /** In the key set, until `until` (an ISO time). */
  | { state: 'included'; kid: string; until: string }
  /** Not in the key set: its overlap ended at `until`. */
  | { state: 'expired'; kid: string; until: string }
  /** Kept out of the key set on request. `kid` and `until` are absent when the file could not be read. */
  | { state: 'left-out'; kid?: string; until?: string; file: string };

export interface IssuerFiles {
  discovery: IssuerDiscoveryDocument;
  jwks: IssuerKeySet;
  /** The URL each file must be served at. */
  discoveryUrl: string;
  jwksUrl: string;
  currentKeyId: string;
  previous: PreviousKeyOutcome;
}

export interface BuildIssuerOptions {
  /**
   * False leaves the previous key out of the key set, for an old key that may have been
   * exposed: publishing it would let whoever holds it sign as the broker for the overlap.
   * Default true.
   */
  includePrevious?: boolean;
}

/** A grant file or key state the export will not publish. The message says what to change. */
export class IssuerExportRefusal extends Error {}

function refuse(source: IssuerSource, reason: string): IssuerExportRefusal {
  return new IssuerExportRefusal(
    `Cannot export the issuer files for grant file ${source.file}: ${reason}`,
  );
}

/**
 * Build the discovery document and the key set for a loaded grant file, as of `nowMs`
 * (milliseconds since the epoch). Writes nothing.
 *
 * Refused, each with the grant file's name and what to change: an issuer that is not an https
 * URL, or that carries a user name, a password, a query, a fragment or a trailing slash; and a
 * previous key under the `kid` of the current one.
 */
export function buildIssuerFiles(
  config: IssuerSource,
  nowMs: number,
  options: BuildIssuerOptions = {},
): IssuerFiles {
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) {
    throw new Error('buildIssuerFiles: nowMs must be a time in milliseconds since the epoch');
  }
  const includePrevious = options.includePrevious !== false;
  const issuer = config.assertionIssuer;
  checkIssuer(config);

  const current = currentPublicJwk(config);
  const keys = [current];
  const previous = previousKey(config, includePrevious);

  let outcome: PreviousKeyOutcome = { state: 'none' };
  if (previous !== undefined && previous.key === undefined) {
    // Reached only when the previous key is left out: otherwise `previousKey` refused the file.
    outcome = { state: 'left-out', file: previous.file };
  } else if (previous?.key !== undefined) {
    const { jwk, untilMs } = previous.key;
    const kid = jwk.kid;
    if (kid === current.kid) {
      throw refuse(
        config,
        `the key changed and assertion.keyId did not. The key before it is on record in ` +
        `${previous.file} under the same key id, and a verifier finds a key by its id: one ` +
        `that holds the old key under this id refuses every assertion the new key signs. ` +
        `Give the new key a new assertion.keyId in the grant file, restart the broker, and ` +
        `export again.`,
      );
    }
    const until = new Date(untilMs).toISOString();
    if (untilMs <= nowMs) {
      outcome = { state: 'expired', kid, until };
    } else if (!includePrevious) {
      outcome = { state: 'left-out', kid, until, file: previous.file };
    } else {
      keys.push(jwk);
      outcome = { state: 'included', kid, until };
    }
  }

  const base = `${issuer}/${WELL_KNOWN_DIR}`;
  const jwksUrl = `${base}/${JWKS_FILE_NAME}`;
  return {
    discovery: {
      issuer,
      jwks_uri: jwksUrl,
      // The broker signs assertions and has no authorization endpoint: a signed token is the
      // one thing it issues, and every agent's `sub` is the same for every verifier.
      response_types_supported: ['id_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: [BROKER_SIGNING_ALG],
    },
    jwks: { keys },
    discoveryUrl: `${base}/${DISCOVERY_FILE_NAME}`,
    jwksUrl,
    currentKeyId: config.assertionKeyId,
    previous: outcome,
  };
}

/**
 * Refuse an issuer a verifier cannot fetch the two files from, or cannot compare with `iss`.
 *
 * The issuer is never repeated in the refusal: what is refused here may be a URL that carries
 * a password or a token in its query.
 */
function checkIssuer(config: IssuerSource): void {
  const issuer = config.assertionIssuer;
  const change =
    'Change assertion.issuer in the grant file to the https URL the two files will be served ' +
    'under, such as "https://broker.example.com", restart the broker, and export again. Each ' +
    'identity provider that knows the broker by the old issuer has to be given the new one.';

  let url: URL | undefined;
  try {
    // A URL is written without spaces or control characters; `new URL` would trim some.
    if (!/[\s\x00-\x1f\x7f]/.test(issuer)) url = new URL(issuer);
  } catch {
    // Not a URL: refused below.
  }
  if (url === undefined) {
    throw refuse(
      config,
      `assertion.issuer is not a URL. A verifier reads the broker's keys from ` +
      `<issuer>/${WELL_KNOWN_DIR}/${JWKS_FILE_NAME}, so the issuer has to be an address it ` +
      `can fetch from. ${change}`,
    );
  }
  if (url.username !== '' || url.password !== '') {
    throw refuse(
      config,
      `assertion.issuer carries a user name or a password. The issuer is the "iss" of every ` +
      `assertion and is published in the discovery document, so anything in it is public. ` +
      `Remove the user name and password from assertion.issuer in the grant file, restart ` +
      `the broker, and export again.`,
    );
  }
  if (url.protocol !== 'https:') {
    throw refuse(
      config,
      `assertion.issuer uses the scheme "${url.protocol.slice(0, -1)}", and a verifier reads ` +
      `the broker's keys from <issuer>/${WELL_KNOWN_DIR}/${JWKS_FILE_NAME} over https only. ` +
      change,
    );
  }
  if (issuer.includes('?') || issuer.includes('#')) {
    throw refuse(
      config,
      `assertion.issuer carries a query or a fragment. The two files are served at paths ` +
      `under the issuer, and a path cannot follow a query or a fragment. Remove everything ` +
      `from the "?" or "#" on in assertion.issuer in the grant file, restart the broker, and ` +
      `export again.`,
    );
  }
  if (issuer.endsWith('/')) {
    throw refuse(
      config,
      `assertion.issuer ends with a slash. A verifier compares the "iss" of an assertion ` +
      `with the issuer character for character and reads the files from ` +
      `<issuer>/${WELL_KNOWN_DIR}/, so a trailing slash makes two addresses of one. Remove ` +
      `the trailing slash from assertion.issuer in the grant file, restart the broker, and ` +
      `export again.`,
    );
  }
}

/** The public JWK of the key the broker signs with now, derived from the key file. */
function currentPublicJwk(config: IssuerSource): Record<string, string> {
  let privateKey: crypto.KeyObject;
  try {
    privateKey = crypto.createPrivateKey(fs.readFileSync(config.assertionKeyFile, 'utf-8'));
  } catch {
    // The cause is not repeated: it describes a private key file.
    throw refuse(
      config,
      `the assertion key ${config.assertionKeyFile} could not be read. Start the broker with ` +
      `this grant file to see what is wrong with the key, then export again.`,
    );
  }
  // Only the public members, picked by name: no `d`.
  return publicJwkMembers(
    brokerPublicJwk({ kid: config.assertionKeyId, issuer: config.assertionIssuer, privateKey }),
  );
}

interface PreviousKey {
  file: string;
  /** Absent when the file is not as the grant loader writes it. */
  key?: {
    jwk: Record<string, string> & { kid: string };
    /** When the key's overlap ends: its `retiredAt` plus PREVIOUS_KEY_OVERLAP_SECONDS. */
    untilMs: number;
  };
}

/**
 * The previous key on record beside the key file, or undefined when there is none.
 *
 * A file that is not as the grant loader writes it is refused, since the key in it would
 * silently fall out of the key set. Unless the previous key is being left out: then nothing of
 * the file is published, and what it holds does not matter.
 */
function previousKey(config: IssuerSource, includePrevious: boolean): PreviousKey | undefined {
  const file = previousPublicKeyFile(config.assertionKeyFile);
  let text: string;
  try {
    text = fs.readFileSync(file, 'utf-8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    text = '';
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = undefined;
  }
  const record = isRecord(parsed) ? parsed : {};
  const jwk = isRecord(record.jwk) ? publicJwkMembers(record.jwk) : {};
  const retiredAtMs = typeof record.retiredAt === 'string' ? Date.parse(record.retiredAt) : NaN;
  const untilMs = retiredAtMs + PREVIOUS_KEY_OVERLAP_SECONDS * 1000;
  const kid = jwk.kid;
  // The end of the overlap has to be a time a Date can state, which also rules out NaN.
  const stated = Number.isFinite(new Date(untilMs).getTime());
  if (typeof kid === 'string' && kid !== '' && typeof jwk.x === 'string' && jwk.x !== '' && stated) {
    return { file, key: { jwk: { ...jwk, kid }, untilMs } };
  }
  if (!includePrevious) return { file };
  throw refuse(
    config,
    `the previous key file ${file} is not as the broker writes it: an object with ` +
    `"retiredAt", an ISO time, and "jwk", a public key with "kid" and "x". The key it held ` +
    `would be missing from the key set, and assertions it signed would be refused. Restore ` +
    `the file, or pass --no-previous to export the current key alone.`,
  );
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Where the two files of an export land under `outDir`. */
export function issuerFilePaths(outDir: string): { discoveryFile: string; jwksFile: string } {
  const dir = path.join(outDir, WELL_KNOWN_DIR);
  return {
    discoveryFile: path.join(dir, DISCOVERY_FILE_NAME),
    jwksFile: path.join(dir, JWKS_FILE_NAME),
  };
}

/**
 * Write the two files under `outDir`, each readable by all (mode 0644): both are public.
 *
 * Each file is written beside its place and renamed into it, so a web server that already
 * serves the folder never hands out half a file. The key set goes first: a verifier that reads
 * the new document finds the keys it points at.
 */
export function writeIssuerFiles(
  outDir: string,
  files: Pick<IssuerFiles, 'discovery' | 'jwks'>,
): { discoveryFile: string; jwksFile: string } {
  const paths = issuerFilePaths(outDir);
  fs.mkdirSync(path.dirname(paths.jwksFile), { recursive: true });
  replaceFile(paths.jwksFile, `${JSON.stringify(files.jwks, null, 2)}\n`);
  replaceFile(paths.discoveryFile, `${JSON.stringify(files.discovery, null, 2)}\n`);
  return paths;
}

function replaceFile(file: string, content: string): void {
  const tmp = `${file}.${process.pid}.tmp`;
  try {
    fs.writeFileSync(tmp, content, { mode: 0o644 });
    fs.renameSync(tmp, file);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
}

export interface IssuerExportOptions {
  /** The folder the two files are written under, in `.well-known/`. */
  outDir: string;
  /** The grant file to export for. Default: the one `broker start` loads when none is named. */
  grantFile?: string;
  /** False leaves the previous key out of the key set (`--no-previous`). Default true. */
  includePrevious?: boolean;
  /** The time of the export, in milliseconds since the epoch. Default: now. */
  nowMs?: number;
  /** Where a line of the report goes. Default: console.log. */
  out?: (line: string) => void;
  /** Where a line about a refusal goes. Default: console.error. */
  err?: (line: string) => void;
}

/**
 * `broker issuer export`: load the grant file as `broker start` does, write the two files, and
 * print where each must be served. Returns 0 when both files were written, and 1 when the
 * grant file did not load or the export was refused; then no file was written.
 */
export async function runIssuerExport(options: IssuerExportOptions): Promise<number> {
  const out = options.out ?? ((line: string) => console.log(line));
  const err = options.err ?? ((line: string) => console.error(line));
  const grantFile = options.grantFile ?? DEFAULT_GRANT_FILE;

  // Said in the export's own words: the loader's refusal of a missing file speaks of a broker
  // that was not started.
  if (!fs.existsSync(grantFile)) {
    err(
      `\n  Error: Grant file ${escapeForDisplay(grantFile)} does not exist, so there is no ` +
      `issuer to export. Name the grant file the broker runs with: --grant-file <path>\n`,
    );
    return 1;
  }

  let config: GrantConfig;
  let files: IssuerFiles;
  let written: { discoveryFile: string; jwksFile: string };
  try {
    config = await loadGrantConfig(grantFile);
    files = buildIssuerFiles(config, options.nowMs ?? Date.now(), {
      includePrevious: options.includePrevious,
    });
    written = writeIssuerFiles(options.outDir, files);
  } catch (e) {
    err(`\n  Error: ${e instanceof Error ? e.message : String(e)}\n`);
    return 1;
  }

  const show = escapeForDisplay;
  out('\n  Secretless Broker: issuer export\n');
  out(`  Grant file:    ${show(config.file)}`);
  out(`  Issuer:        ${show(files.discovery.issuer)}`);
  out(`  Current key:   ${show(files.currentKeyId)}`);
  previousKeyLines(files.previous).forEach((line, i) => {
    out(`${i === 0 ? '  Previous key:  ' : '                 '}${line}`);
  });
  if (config.assertionKeyCreated) {
    out('                 This run created the current key. No verifier has seen it before.');
  }
  out('\n  Publish each file at its URL, unchanged:\n');
  out(`    ${show(written.discoveryFile)}`);
  out(`      ${show(files.discoveryUrl)}`);
  out(`    ${show(written.jwksFile)}`);
  out(`      ${show(files.jwksUrl)}\n`);
  return 0;
}

/** What the report says of the previous key: whether it is in the key set, and until when. */
function previousKeyLines(previous: PreviousKeyOutcome): string[] {
  const show = escapeForDisplay;
  switch (previous.state) {
    case 'none':
      return ['none on record'];
    case 'included':
      return [`${show(previous.kid)}, in the key set until ${previous.until}`];
    case 'expired':
      return [`${show(previous.kid)}, not in the key set (its overlap ended ${previous.until})`];
    case 'left-out':
      return [
        previous.kid === undefined
          ? 'left out of the key set (--no-previous)'
          : `${show(previous.kid)}, left out of the key set (--no-previous)`,
        `Kept on record in ${show(previous.file)}`,
      ];
  }
}
