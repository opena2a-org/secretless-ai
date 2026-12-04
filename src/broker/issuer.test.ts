/**
 * `broker issuer export`: the discovery document and the key set a verifier reads.
 *
 * The verifier in this file is a stand-in: `verifiesFromExport` reads the two exported files
 * and nothing else, finds the key by the assertion's `kid`, checks the signature and compares
 * `iss` with the document's `issuer`. No request leaves the machine, and every key is made
 * here, for one test.
 *
 * A key, an assertion or a private member is never an operand of `expect`: a failing
 * comparison would print it. Each is reduced to a boolean first.
 */

import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { ResolutionContext } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };
import { BROKER_SIGNING_ALG, mintBrokerAssertion, type BrokerSigningKey } from './cpi/assertion';
import { MAX_GRANT_TTL_SECONDS, type ResourceBinding } from './cpi/types';
import { loadGrantConfig, previousPublicKeyFile } from './grant-config';
import {
  buildIssuerFiles,
  issuerFilePaths,
  runIssuerExport,
  IssuerExportRefusal,
  PREVIOUS_KEY_OVERLAP_SECONDS,
} from './issuer';
import { EXIT_USAGE } from '../argv';

const ISSUER = 'https://broker.example.test';
const OVERLAP_MS = PREVIOUS_KEY_OVERLAP_SECONDS * 1000;

const CTX: ResolutionContext = {
  agentId: 'aim_orders_reader',
  agentDid: 'did:opena2a:agent:example/orders-reader',
  issuerDid: 'did:opena2a:authority:issuer.test',
  issuerChain: ['did:opena2a:authority:issuer.test'],
  trustLevel: 4,
  trustScore: 0.95,
  capabilities: ['orders:read'],
  oasbLevel: 'L2',
  signedCapabilities: true,
};

const BINDING: ResourceBinding = {
  mode: 'exchange',
  providerId: 'orders-idp',
  scope: 'orders.read',
  audience: 'https://api.orders.example.test',
  ttlSeconds: 300,
  trustClass: 'orders:read',
} as ResourceBinding;

/** A grant file this build accepts, with the issuer and key id given. */
function grantContent(assertion: Record<string, unknown>): Record<string, unknown> {
  const trusted = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as { x: string };
  return {
    version: 1,
    trust: {
      trustedIssuers: ['did:opena2a:authority:issuer.test'],
      publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: Buffer.from(trusted.x, 'base64url').toString('hex') }],
    },
    assertion,
    providers: { 'orders-idp': { mode: 'exchange', tokenEndpoint: 'https://idp.example.test/oauth2/v1/token' } },
    bindings: [{
      grant: 'grant://orders-db',
      match: { trustClass: 'orders:read', minTrustLevel: 3, oasbLevel: '>=L2' },
      resolve: { mode: 'exchange', providerId: 'orders-idp', scope: 'orders.read', audience: 'https://api.orders.example.test', ttlSeconds: 300 },
    }],
  };
}

/** Put a new Ed25519 private key in `keyFile`, private to the owner. */
function plantKey(keyFile: string): void {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  fs.rmSync(keyFile, { force: true });
  fs.writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
}

/** The key in `keyFile` as the broker signs with it. */
function signingKey(keyFile: string, kid: string, issuer: string = ISSUER): BrokerSigningKey {
  return { kid, issuer, privateKey: crypto.createPrivateKey(fs.readFileSync(keyFile, 'utf-8')) };
}

/** What of the key in `keyFile` must appear nowhere: each line of its PEM body, and its `d`. */
function privateParts(keyFile: string): string[] {
  const pem = fs.readFileSync(keyFile, 'utf-8');
  const body = pem.split('\n').map((l) => l.trim()).filter((l) => l !== '' && !l.startsWith('-----'));
  const jwk = crypto.createPrivateKey(pem).export({ format: 'jwk' }) as { d: string };
  return [...body, jwk.d];
}

const segment = (text: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(text, 'base64url').toString('utf-8'));

/**
 * Whether `assertion` verifies for someone who holds the two exported files and nothing else.
 */
function verifiesFromExport(outDir: string, assertion: string): boolean {
  const { discoveryFile, jwksFile } = issuerFilePaths(outDir);
  const discovery = JSON.parse(fs.readFileSync(discoveryFile, 'utf-8'));
  const jwks = JSON.parse(fs.readFileSync(jwksFile, 'utf-8')) as { keys: Array<Record<string, string>> };
  // The key set is where the document says it is, under the issuer.
  if (discovery.jwks_uri !== `${discovery.issuer}/.well-known/jwks.json`) return false;

  const [header, payload, signature] = assertion.split('.');
  const { alg, kid } = segment(header);
  if (!discovery.id_token_signing_alg_values_supported.includes(alg)) return false;
  const matches = jwks.keys.filter((k) => k.kid === kid);
  if (matches.length !== 1 || matches[0].alg !== alg) return false;
  const publicKey = crypto.createPublicKey({ key: matches[0], format: 'jwk' });
  const signed = crypto.verify(
    null,
    Buffer.from(`${header}.${payload}`),
    publicKey,
    Buffer.from(signature, 'base64url'),
  );
  return signed && segment(payload).iss === discovery.issuer;
}

/** Every file under `dir`, as text. */
function allText(dir: string): string {
  if (!fs.existsSync(dir)) return '';
  return fs.readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((entry) => entry.isFile())
    .map((entry) => fs.readFileSync(path.join(entry.parentPath, entry.name), 'utf-8'))
    .join('\n');
}

describe('broker issuer export', () => {
  let dir: string;
  let outDir: string;
  let grantFile: string;
  let keyFile: string;

  /** Write the grant file with this issuer and key id; the key file is `assertion.key`. */
  function plantGrants(issuer: string = ISSUER, keyId: string = 'broker-key-1'): void {
    fs.writeFileSync(grantFile, JSON.stringify(grantContent({ issuer, keyId, keyFile: 'assertion.key' }), null, 2));
  }

  /** Run the export as the command does, at `nowMs`, keeping what it printed. */
  async function exportFiles(
    options: { nowMs?: number; includePrevious?: boolean } = {},
  ): Promise<{ code: number; stdout: string; stderr: string }> {
    const stdout: string[] = [];
    const stderr: string[] = [];
    const code = await runIssuerExport({
      outDir,
      grantFile,
      ...options,
      out: (line) => stdout.push(line),
      err: (line) => stderr.push(line),
    });
    return { code, stdout: stdout.join('\n'), stderr: stderr.join('\n') };
  }

  /** Change the key and its id, as the guide says to, and return an assertion of the old key. */
  async function changeKey(): Promise<{ oldAssertion: string; retiredAtMs: number }> {
    plantGrants(ISSUER, 'broker-key-1');
    expect((await exportFiles()).code).toBe(0);
    const oldAssertion = mintBrokerAssertion(CTX, BINDING, signingKey(keyFile, 'broker-key-1'));
    expect(verifiesFromExport(outDir, oldAssertion)).toBe(true);

    plantKey(keyFile);
    plantGrants(ISSUER, 'broker-key-2');
    // The restart: the loader finds another key in the key file and keeps the old public key.
    await loadGrantConfig(grantFile);
    const previous = JSON.parse(fs.readFileSync(previousPublicKeyFile(keyFile), 'utf-8'));
    return { oldAssertion, retiredAtMs: Date.parse(previous.retiredAt) };
  }

  const keyIds = (): string[] =>
    JSON.parse(fs.readFileSync(issuerFilePaths(outDir).jwksFile, 'utf-8')).keys.map((k: { kid: string }) => k.kid);

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'issuer-export-'));
    outDir = path.join(dir, 'site');
    grantFile = path.join(dir, 'grants.json');
    keyFile = path.join(dir, 'assertion.key');
    plantKey(keyFile);
    plantGrants();
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('keeps the previous key for longer than any assertion lives', () => {
    expect(PREVIOUS_KEY_OVERLAP_SECONDS).toBe(24 * 60 * 60);
    expect(PREVIOUS_KEY_OVERLAP_SECONDS).toBeGreaterThanOrEqual(MAX_GRANT_TTL_SECONDS);
  });

  it('(a) an assertion verifies from the two exported files alone', async () => {
    const res = await exportFiles();

    expect(res.code, res.stderr).toBe(0);
    const { discoveryFile, jwksFile } = issuerFilePaths(outDir);
    expect(discoveryFile).toBe(path.join(outDir, '.well-known', 'openid-configuration'));
    expect(jwksFile).toBe(path.join(outDir, '.well-known', 'jwks.json'));
    expect(JSON.parse(fs.readFileSync(discoveryFile, 'utf-8'))).toEqual({
      issuer: ISSUER,
      jwks_uri: `${ISSUER}/.well-known/jwks.json`,
      response_types_supported: ['id_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: [BROKER_SIGNING_ALG],
    });
    const jwks = JSON.parse(fs.readFileSync(jwksFile, 'utf-8'));
    expect(Object.keys(jwks)).toEqual(['keys']);
    expect(jwks.keys).toHaveLength(1);
    expect(Object.keys(jwks.keys[0]).sort()).toEqual(['alg', 'crv', 'kid', 'kty', 'use', 'x']);
    expect(jwks.keys[0]).toMatchObject({ kty: 'OKP', crv: 'Ed25519', kid: 'broker-key-1', use: 'sig', alg: BROKER_SIGNING_ALG });
    if (process.platform !== 'win32') {
      expect(fs.statSync(discoveryFile).mode & 0o777).toBe(0o644);
      expect(fs.statSync(jwksFile).mode & 0o777).toBe(0o644);
    }
    expect(fs.readdirSync(path.join(outDir, '.well-known')).sort()).toEqual(['jwks.json', 'openid-configuration']);

    const assertion = mintBrokerAssertion(CTX, BINDING, signingKey(keyFile, 'broker-key-1'));
    expect(verifiesFromExport(outDir, assertion)).toBe(true);
    // The stand-in verifier does refuse: another key under the same id, and another issuer.
    const stranger = path.join(dir, 'stranger.key');
    plantKey(stranger);
    expect(verifiesFromExport(outDir, mintBrokerAssertion(CTX, BINDING, signingKey(stranger, 'broker-key-1')))).toBe(false);
    expect(verifiesFromExport(outDir, mintBrokerAssertion(CTX, BINDING, signingKey(keyFile, 'broker-key-1', `${ISSUER}/other`)))).toBe(false);
  });

  it('(a) prints the URL each file must be served at, and that no previous key is on record', async () => {
    const res = await exportFiles();

    expect(res.code, res.stderr).toBe(0);
    const { discoveryFile, jwksFile } = issuerFilePaths(outDir);
    const lines = res.stdout.split('\n');
    expect(lines[lines.indexOf(`    ${discoveryFile}`) + 1]).toBe(`      ${ISSUER}/.well-known/openid-configuration`);
    expect(lines[lines.indexOf(`    ${jwksFile}`) + 1]).toBe(`      ${ISSUER}/.well-known/jwks.json`);
    expect(res.stdout).toContain(`  Grant file:    ${grantFile}`);
    expect(res.stdout).toContain('  Current key:   broker-key-1');
    expect(res.stdout).toContain('  Previous key:  none on record');
    expect(res.stderr).toBe('');
  });

  it('exports an issuer with a port and a path under the same rule', async () => {
    plantGrants('https://broker.example.test:8443/tenants/a');

    expect((await exportFiles()).code).toBe(0);
    const discovery = JSON.parse(fs.readFileSync(issuerFilePaths(outDir).discoveryFile, 'utf-8'));
    expect(discovery.jwks_uri).toBe('https://broker.example.test:8443/tenants/a/.well-known/jwks.json');
  });

  it('(b) after a key change the key set holds both keys, and an assertion of the old key still verifies', async () => {
    const { oldAssertion, retiredAtMs } = await changeKey();

    const res = await exportFiles({ nowMs: retiredAtMs + 60_000 });

    expect(res.code, res.stderr).toBe(0);
    expect(keyIds()).toEqual(['broker-key-2', 'broker-key-1']);
    expect(verifiesFromExport(outDir, oldAssertion)).toBe(true);
    expect(verifiesFromExport(outDir, mintBrokerAssertion(CTX, BINDING, signingKey(keyFile, 'broker-key-2')))).toBe(true);
    const until = new Date(retiredAtMs + OVERLAP_MS).toISOString();
    expect(res.stdout).toContain('  Current key:   broker-key-2');
    expect(res.stdout).toContain(`  Previous key:  broker-key-1, in the key set until ${until}`);
  });

  it('(b) the previous key is in the set up to the last millisecond of the overlap', async () => {
    const { oldAssertion, retiredAtMs } = await changeKey();

    expect((await exportFiles({ nowMs: retiredAtMs + OVERLAP_MS - 1 })).code).toBe(0);

    expect(keyIds()).toEqual(['broker-key-2', 'broker-key-1']);
    expect(verifiesFromExport(outDir, oldAssertion)).toBe(true);
  });

  it('(c) past the overlap only the current key is in the set', async () => {
    const { oldAssertion, retiredAtMs } = await changeKey();

    const res = await exportFiles({ nowMs: retiredAtMs + OVERLAP_MS });

    expect(res.code, res.stderr).toBe(0);
    expect(keyIds()).toEqual(['broker-key-2']);
    expect(verifiesFromExport(outDir, oldAssertion)).toBe(false);
    expect(verifiesFromExport(outDir, mintBrokerAssertion(CTX, BINDING, signingKey(keyFile, 'broker-key-2')))).toBe(true);
    const until = new Date(retiredAtMs + OVERLAP_MS).toISOString();
    expect(res.stdout).toContain(`  Previous key:  broker-key-1, not in the key set (its overlap ended ${until})`);
    // The record of the old key is the loader's, and the export leaves it.
    expect(fs.existsSync(previousPublicKeyFile(keyFile))).toBe(true);
  });

  it('(h) --no-previous leaves the old key out inside the overlap, says so, and keeps its file', async () => {
    const { oldAssertion, retiredAtMs } = await changeKey();
    const previousFile = previousPublicKeyFile(keyFile);
    const before = fs.readFileSync(previousFile, 'utf-8');

    const res = await exportFiles({ nowMs: retiredAtMs + 60_000, includePrevious: false });

    expect(res.code, res.stderr).toBe(0);
    expect(keyIds()).toEqual(['broker-key-2']);
    expect(verifiesFromExport(outDir, oldAssertion)).toBe(false);
    expect(verifiesFromExport(outDir, mintBrokerAssertion(CTX, BINDING, signingKey(keyFile, 'broker-key-2')))).toBe(true);
    expect(res.stdout).toContain('  Previous key:  broker-key-1, left out of the key set (--no-previous)');
    expect(res.stdout).toContain(`                 Kept on record in ${previousFile}`);
    expect(fs.readFileSync(previousFile, 'utf-8')).toBe(before);
    // The old public key is in no exported file.
    expect(allText(outDir).includes(JSON.parse(before).jwk.x)).toBe(false);
  });

  it('(h) --no-previous replaces a key set that held the old key', async () => {
    const { oldAssertion, retiredAtMs } = await changeKey();
    expect((await exportFiles({ nowMs: retiredAtMs + 60_000 })).code).toBe(0);
    expect(verifiesFromExport(outDir, oldAssertion)).toBe(true);

    expect((await exportFiles({ nowMs: retiredAtMs + 60_000, includePrevious: false })).code).toBe(0);

    expect(verifiesFromExport(outDir, oldAssertion)).toBe(false);
  });

  describe('(d) refused, with exit 1 and no file written', () => {
    /** An https issuer that carries a user name and a password, never written out as one. */
    function issuerWithLogin(): string {
      const url = new URL(ISSUER);
      url.username = 'operator';
      url.password = 'PLACEHOLDER';
      return url.href.replace(/\/$/, '');
    }

    const cases: Array<[string, () => string, string]> = [
      ['an http issuer', () => 'http://broker.example.test', 'assertion.issuer uses the scheme "http"'],
      ['a DID issuer', () => 'did:opena2a:broker:example', 'assertion.issuer uses the scheme "did"'],
      ['an issuer that is not a URL', () => 'broker.example.test', 'assertion.issuer is not a URL'],
      ['an issuer with a query', () => `${ISSUER}?tenant=a`, 'assertion.issuer carries a query or a fragment'],
      ['an issuer with an empty query', () => `${ISSUER}?`, 'assertion.issuer carries a query or a fragment'],
      ['an issuer with a fragment', () => `${ISSUER}#keys`, 'assertion.issuer carries a query or a fragment'],
      ['an issuer with a trailing slash', () => `${ISSUER}/`, 'assertion.issuer ends with a slash'],
      ['an issuer with a user name and password', issuerWithLogin, 'assertion.issuer carries a user name or a password'],
    ];

    it.each(cases)('%s', async (_name, issuer, reason) => {
      plantGrants(issuer());

      const res = await exportFiles();

      expect(res.code).toBe(1);
      expect(fs.existsSync(outDir)).toBe(false);
      expect(res.stdout).toBe('');
      expect(res.stderr).toContain(`Cannot export the issuer files for grant file ${grantFile}: ${reason}`);
      expect(res.stderr).toMatch(/assertion\.issuer in the grant file.*restart the broker, and export again/s);
      // What the loader accepts stays as it is: the same file still loads.
      const config = await loadGrantConfig(grantFile);
      expect(config.assertionIssuer).toBe(issuer());
      expect(config.assertionKeyId).toBe('broker-key-1');
    });

    it('never repeats an issuer that carries a password', async () => {
      plantGrants(issuerWithLogin());

      const res = await exportFiles();

      expect(res.code).toBe(1);
      expect((res.stdout + res.stderr).includes('PLACEHOLDER')).toBe(false);
    });

    it('a previous key with the current key id', async () => {
      const other = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }) as Record<string, string>;
      const config = await loadGrantConfig(grantFile);
      fs.writeFileSync(previousPublicKeyFile(keyFile), JSON.stringify({
        retiredAt: new Date().toISOString(),
        jwk: { ...other, kid: 'broker-key-1', use: 'sig', alg: BROKER_SIGNING_ALG },
      }));

      const res = await exportFiles();

      expect(res.code).toBe(1);
      expect(fs.existsSync(outDir)).toBe(false);
      expect(res.stdout).toBe('');
      expect(res.stderr).toContain(`Cannot export the issuer files for grant file ${grantFile}: the key changed and assertion.keyId did not.`);
      expect(res.stderr).toContain('Give the new key a new assertion.keyId in the grant file, restart the broker, and export again.');
      expect(() => buildIssuerFiles(config, Date.now())).toThrow(IssuerExportRefusal);
      // Leaving the old key out does not make the id free: a verifier may hold it under that id.
      expect((await exportFiles({ includePrevious: false })).code).toBe(1);
      expect(fs.existsSync(outDir)).toBe(false);
    });

    it('a previous key file that is not as the broker writes it, unless the previous key is left out', async () => {
      fs.writeFileSync(previousPublicKeyFile(keyFile), '{ "retiredAt": "yesterday" }');

      const res = await exportFiles();

      expect(res.code).toBe(1);
      expect(fs.existsSync(outDir)).toBe(false);
      expect(res.stderr).toContain(`the previous key file ${previousPublicKeyFile(keyFile)} is not as the broker writes it`);
      expect(res.stderr).toContain('pass --no-previous to export the current key alone');

      const alone = await exportFiles({ includePrevious: false });
      expect(alone.code, alone.stderr).toBe(0);
      expect(keyIds()).toEqual(['broker-key-1']);
      expect(alone.stdout).toContain('  Previous key:  left out of the key set (--no-previous)');
    });

    it('a grant file that does not exist', async () => {
      grantFile = path.join(dir, 'absent.json');

      const res = await exportFiles();

      expect(res.code).toBe(1);
      expect(fs.existsSync(outDir)).toBe(false);
      expect(res.stderr).toContain(`Grant file ${grantFile} does not exist`);
    });

    it('a grant file the loader refuses, in the loader\'s words', async () => {
      fs.writeFileSync(grantFile, JSON.stringify({ ...grantContent({ issuer: ISSUER, keyId: 'k' }), extra: 1 }));

      const res = await exportFiles();

      expect(res.code).toBe(1);
      expect(fs.existsSync(outDir)).toBe(false);
      expect(res.stderr).toContain(`Failed to load grants from ${grantFile}: it has an unknown top-level key "extra"`);
    });
  });

  it('(e) a key change that keeps the key id still loads, and the export refuses it', async () => {
    expect((await exportFiles()).code).toBe(0);
    fs.rmSync(outDir, { recursive: true });
    plantKey(keyFile);

    const config = await loadGrantConfig(grantFile);
    const res = await exportFiles();

    expect(config.assertionKeyId).toBe('broker-key-1');
    expect(config.assertionKeyCreated).toBe(false);
    expect(res.code).toBe(1);
    expect(fs.existsSync(outDir)).toBe(false);
    expect(res.stderr).toContain('the key changed and assertion.keyId did not.');

    // What the refusal says to do clears it, and the old key is still published for its overlap.
    plantGrants(ISSUER, 'broker-key-2');
    const fixed = await exportFiles();
    expect(fixed.code, fixed.stderr).toBe(0);
    expect(keyIds()).toEqual(['broker-key-2', 'broker-key-1']);
  });

  describe('the previous public key file the grant loader keeps', () => {
    it('is written when the key changes, with the old public key and the time, readable by all', async () => {
      await loadGrantConfig(grantFile);
      const old = JSON.parse(fs.readFileSync(`${keyFile}.pub.json`, 'utf-8'));
      const previousFile = previousPublicKeyFile(keyFile);
      expect(previousFile).toBe(`${keyFile}.previous.pub.json`);
      expect(fs.existsSync(previousFile)).toBe(false);

      plantKey(keyFile);
      plantGrants(ISSUER, 'broker-key-2');
      const before = Date.now();
      await loadGrantConfig(grantFile);
      const after = Date.now();

      const previous = JSON.parse(fs.readFileSync(previousFile, 'utf-8'));
      expect(Object.keys(previous)).toEqual(['retiredAt', 'jwk']);
      expect(previous.jwk).toEqual(old);
      expect(new Date(previous.retiredAt).toISOString()).toBe(previous.retiredAt);
      expect(Date.parse(previous.retiredAt)).toBeGreaterThanOrEqual(before);
      expect(Date.parse(previous.retiredAt)).toBeLessThanOrEqual(after);
      if (process.platform !== 'win32') expect(fs.statSync(previousFile).mode & 0o777).toBe(0o644);
      const current = JSON.parse(fs.readFileSync(`${keyFile}.pub.json`, 'utf-8'));
      expect(current.kid).toBe('broker-key-2');
      expect(current.x === old.x).toBe(false);
    });

    it('is not touched by a change of the key id alone, or by a load that changes nothing', async () => {
      await changeKey();
      const previousFile = previousPublicKeyFile(keyFile);
      const before = fs.readFileSync(previousFile, 'utf-8');

      await loadGrantConfig(grantFile);
      plantGrants(ISSUER, 'broker-key-3');
      await loadGrantConfig(grantFile);

      expect(fs.readFileSync(previousFile, 'utf-8')).toBe(before);
      expect(JSON.parse(fs.readFileSync(`${keyFile}.pub.json`, 'utf-8')).kid).toBe('broker-key-3');
    });

    it('is not written when the key id changes and the key does not', async () => {
      await loadGrantConfig(grantFile);
      plantGrants(ISSUER, 'broker-key-2');

      await loadGrantConfig(grantFile);

      expect(fs.existsSync(previousPublicKeyFile(keyFile))).toBe(false);
    });
  });

  describe('(f) no private key text in any file, line or error', () => {
    it('across an export, a key change, an export with both keys and every refusal', async () => {
      const secrets = privateParts(keyFile);
      const said: string[] = [];
      const run = async (options?: { includePrevious?: boolean }) => {
        const res = await exportFiles(options);
        said.push(res.stdout, res.stderr);
        return res;
      };

      expect((await run()).code).toBe(0);
      plantKey(keyFile);
      secrets.push(...privateParts(keyFile));
      expect((await run()).code).toBe(1); // the key id was kept
      plantGrants(ISSUER, 'broker-key-2');
      expect((await run()).code).toBe(0);
      expect(keyIds()).toEqual(['broker-key-2', 'broker-key-1']);
      expect((await run({ includePrevious: false })).code).toBe(0);
      for (const issuer of ['http://broker.example.test', 'did:opena2a:broker:example', `${ISSUER}?tenant=a`]) {
        plantGrants(issuer, 'broker-key-2');
        expect((await run()).code).toBe(1);
      }
      // A key file that is no key: refused by the loader, without the file's text.
      fs.writeFileSync(keyFile, 'not a key\n', { mode: 0o600 });
      plantGrants(ISSUER, 'broker-key-2');
      expect((await run()).code).toBe(1);

      const published = [
        allText(outDir),
        fs.readFileSync(`${keyFile}.pub.json`, 'utf-8'),
        fs.readFileSync(previousPublicKeyFile(keyFile), 'utf-8'),
      ].join('\n');
      const output = said.join('\n');
      expect(secrets.length).toBeGreaterThanOrEqual(4);
      for (const secret of secrets) {
        expect(secret.length).toBeGreaterThan(20);
        expect(published.includes(secret)).toBe(false);
        expect(output.includes(secret)).toBe(false);
      }
      expect(/"d"\s*:/.test(published)).toBe(false);
    });

    it('a private member planted in the public key file reaches neither the previous file nor the key set', async () => {
      await loadGrantConfig(grantFile);
      const planted = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as Record<string, string>;
      fs.writeFileSync(`${keyFile}.pub.json`, JSON.stringify({ ...planted, kid: 'broker-key-0', use: 'sig', alg: BROKER_SIGNING_ALG }));

      const res = await exportFiles();

      expect(res.code, res.stderr).toBe(0);
      expect(keyIds()).toEqual(['broker-key-1', 'broker-key-0']);
      const previous = JSON.parse(fs.readFileSync(previousPublicKeyFile(keyFile), 'utf-8'));
      expect(Object.keys(previous.jwk).sort()).toEqual(['alg', 'crv', 'kid', 'kty', 'use', 'x']);
      const everything = [allText(outDir), fs.readFileSync(previousPublicKeyFile(keyFile), 'utf-8'), res.stdout, res.stderr].join('\n');
      expect(everything.includes(planted.d)).toBe(false);
    });

    it('a private member planted in the previous key file does not reach the key set', async () => {
      await loadGrantConfig(grantFile);
      const planted = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as Record<string, string>;
      fs.writeFileSync(previousPublicKeyFile(keyFile), JSON.stringify({
        retiredAt: new Date().toISOString(),
        jwk: { ...planted, kid: 'broker-key-0', use: 'sig', alg: BROKER_SIGNING_ALG },
      }));

      const res = await exportFiles();

      expect(res.code, res.stderr).toBe(0);
      expect(keyIds()).toEqual(['broker-key-1', 'broker-key-0']);
      expect([allText(outDir), res.stdout, res.stderr].join('\n').includes(planted.d)).toBe(false);
      expect(/"d"\s*:/.test(allText(outDir))).toBe(false);
    });
  });

  it('names the signature algorithm once, outside the hybrid form', () => {
    const source = fs.readFileSync(path.join(__dirname, 'cpi', 'assertion.ts'), 'utf-8');
    const quoted = source.split('\n').filter((line) => line.includes(`'${BROKER_SIGNING_ALG}'`));

    expect(BROKER_SIGNING_ALG).toBe('EdDSA');
    expect(quoted).toHaveLength(2);
    expect(quoted[0]).toBe(`export const BROKER_SIGNING_ALG = '${BROKER_SIGNING_ALG}';`);
    expect(quoted[1]).toContain('edProtected');
  });
});

/**
 * Through the built CLI, so the options cross the argument table the dispatcher checks before
 * `runBroker` sees them. Each case runs under a HOME of its own.
 */
describe('broker issuer export (built CLI)', () => {
  const CLI = path.resolve(__dirname, '..', '..', 'dist', 'cli.js');
  let home: string;
  let outDir: string;

  function run(args: string[]): { status: number | null; stdout: string; stderr: string } {
    const res = spawnSync(process.execPath, [CLI, 'broker', 'issuer', ...args], {
      env: { ...process.env, HOME: home, USERPROFILE: home, OPENA2A_TELEMETRY: 'off', NO_COLOR: '1' },
      encoding: 'utf-8',
      timeout: 60_000,
    });
    return { status: res.status, stdout: res.stdout, stderr: res.stderr };
  }

  function plantDefaultGrants(issuer: string = ISSUER): string {
    const file = path.join(home, '.secretless-ai', 'broker-grants.json');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(grantContent({ issuer, keyId: 'broker-key-1' })));
    return file;
  }

  beforeAll(() => {
    if (!fs.existsSync(CLI)) {
      throw new Error(`dist/cli.js is missing at ${CLI}; run \`npm run build\` before this suite`);
    }
  });

  beforeEach(() => {
    home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'issuer-home-')));
    outDir = path.join(home, 'site');
  });

  afterEach(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('(g) `broker issuer export --out <dir>` exits 0 and writes both files for the default grant file', () => {
    const grantFile = plantDefaultGrants();

    const res = run(['export', '--out', outDir]);

    expect(res.status, res.stderr).toBe(0);
    expect(res.stdout).toContain(`  Grant file:    ${grantFile}`);
    expect(res.stdout).toContain(`      ${ISSUER}/.well-known/openid-configuration`);
    expect(res.stdout).toContain(`      ${ISSUER}/.well-known/jwks.json`);
    expect(res.stdout).toContain('  Previous key:  none on record');
    const keyFile = path.join(home, '.secretless-ai', 'broker-assertion.key');
    const assertion = mintBrokerAssertion(CTX, BINDING, signingKey(keyFile, 'broker-key-1'));
    expect(verifiesFromExport(outDir, assertion)).toBe(true);
    for (const secret of privateParts(keyFile)) {
      expect((res.stdout + res.stderr + allText(outDir)).includes(secret)).toBe(false);
    }
  });

  it('prints what the broker guide shows, the home folder aside', () => {
    const guide = fs.readFileSync(
      path.resolve(__dirname, '..', '..', 'docs', 'use-cases', 'run-broker.md'),
      'utf-8',
    );
    const command = '\nnpx secretless-ai broker issuer export --out ./issuer-site\n';
    const after = guide.slice(guide.indexOf(command));
    const sample = /\n```\n([\s\S]*?)\n```/.exec(after.slice(after.indexOf('```') + 3));
    if (guide.indexOf(command) === -1 || !sample) {
      throw new Error('run-broker.md: no sample block follows `npx secretless-ai broker issuer export`');
    }
    plantDefaultGrants('https://broker.example.com');

    const res = run(['export', '--out', path.join(home, 'issuer-site')]);

    expect(res.status, res.stderr).toBe(0);
    // The run made the key; the guide shows a broker that has run before.
    const shown = res.stdout
      .split(home).join('/Users/you')
      .split('\n').filter((l) => !l.includes('This run created the current key'))
      .map((l) => l.trimEnd()).join('\n').trim();
    expect(shown).toBe(sample[1].split('\n').map((l) => l.trimEnd()).join('\n').trim());
  });

  it('(g) takes --grant-file, --out=<dir> and --no-previous', () => {
    const grantFile = path.join(home, 'grants.json');
    fs.writeFileSync(grantFile, JSON.stringify(grantContent({ issuer: ISSUER, keyId: 'broker-key-1', keyFile: 'assertion.key' })));

    const res = run(['export', `--out=${outDir}`, '--grant-file', grantFile, '--no-previous']);

    expect(res.status, res.stderr).toBe(0);
    expect(res.stdout).toContain(`  Grant file:    ${grantFile}`);
    expect(fs.existsSync(issuerFilePaths(outDir).jwksFile)).toBe(true);
    expect(fs.existsSync(path.join(home, '.secretless-ai'))).toBe(false);
  });

  it('(g) a refusal exits 1 and writes no file', () => {
    plantDefaultGrants('http://broker.example.test');

    const res = run(['export', '--out', outDir]);

    expect(res.status).toBe(1);
    expect(res.stderr).toContain('assertion.issuer uses the scheme "http"');
    expect(fs.existsSync(outDir)).toBe(false);
  });

  it('(g) with no grant file under HOME exits 1 and names the option', () => {
    const res = run(['export', '--out', outDir]);

    expect(res.status).toBe(1);
    expect(res.stderr).toContain('--grant-file <path>');
    expect(fs.existsSync(outDir)).toBe(false);
    expect(fs.existsSync(path.join(home, '.secretless-ai'))).toBe(false);
  });

  it.each([
    ['no --out', ['export']],
    ['an option of another broker command', ['export', '--out', 'site', '--port', '19421']],
    ['an option no broker command takes', ['export', '--out', 'site', '--bogus']],
    ['--out with no value', ['export', '--out']],
    ['a value given to --no-previous', ['export', '--out', 'site', '--no-previous=yes']],
    ['a stray word', ['export', 'site']],
    ['no command', []],
    ['another command', ['rotate']],
  ])('(g) a bad option exits with EXIT_USAGE and writes nothing: %s', (_name, args) => {
    plantDefaultGrants();

    const res = run(args);

    expect(res.status).toBe(EXIT_USAGE);
    expect(res.stderr).not.toBe('');
    expect(fs.existsSync(outDir)).toBe(false);
    expect(fs.existsSync(path.join(home, 'site'))).toBe(false);
    // Refused before the grant file was loaded: no key was made.
    expect(fs.existsSync(path.join(home, '.secretless-ai', 'broker-assertion.key'))).toBe(false);
  });
});
