import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * The repository carries an inventory of every cryptographic use in its code:
 * cbom.cdx.json, a CycloneDX document with cryptographic properties, and
 * docs/cryptography-inventory.md, a table made from the same data.
 * scripts/generate-cbom.mjs writes both from the source.
 *
 * These tests hold the inventory to four things: the generator's `--check`
 * agrees with the committed files, so a crypto call that is added, removed or
 * moved without a regeneration fails here with the command to run; every
 * entry says where it is, what it protects, its kind and whether it is
 * replaceable; a call planted in a copy of the source is reported by file and
 * line, whether it is a direct call, a call of an alias such as
 * `scryptAsync = promisify(crypto.scrypt)`, or a call at the end of a file;
 * and text that only looks like a call is not reported.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const GENERATOR = path.join(REPO_ROOT, 'scripts', 'generate-cbom.mjs');
const CBOM_PATH = 'cbom.cdx.json';
const TABLE_PATH = 'docs/cryptography-inventory.md';
const RECORDS_PATH = 'scripts/crypto-uses.json';
const REGENERATE_COMMAND = 'node scripts/generate-cbom.mjs';

interface Property {
  name: string;
  value: string;
}

interface Occurrence {
  location: string;
  line: number;
  offset: number;
  symbol: string;
  additionalContext: string;
}

interface Component {
  type: string;
  'bom-ref': string;
  name: string;
  cryptoProperties: {
    assetType: string;
    algorithmProperties: { primitive: string; cryptoFunctions: string[]; mode?: string; curve?: string };
  };
  evidence: { occurrences: Occurrence[] };
  properties: Property[];
}

interface Cbom {
  bomFormat: string;
  specVersion: string;
  serialNumber?: string;
  metadata: { timestamp?: string; component: { name: string } };
  components: Component[];
}

interface Use {
  file: string;
  line: number;
  symbol: string;
  api: string;
  call: string;
  operation: string;
  algorithm: string;
  parameters: Record<string, unknown>;
  protects: string;
}

const tempRoots: string[] = [];

afterAll(() => {
  for (const dir of tempRoots) fs.rmSync(dir, { recursive: true, force: true });
});

function run(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [GENERATOR, ...args], { cwd: REPO_ROOT, encoding: 'utf-8' });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function readCbom(root: string): Cbom {
  return JSON.parse(fs.readFileSync(path.join(root, CBOM_PATH), 'utf-8')) as Cbom;
}

function property(component: Component, name: string): string | undefined {
  return component.properties.find((p) => p.name === name)?.value;
}

/** The 1-based line of the first line of a file that contains `text`. */
function lineOf(root: string, file: string, text: string): number {
  const lines = fs.readFileSync(path.join(root, file), 'utf-8').split('\n');
  const index = lines.findIndex((line) => line.includes(text));
  expect(index, `${file} has no line with ${text}`).toBeGreaterThanOrEqual(0);
  return index + 1;
}

/**
 * A copy of what the generator reads and writes: the program's source (no
 * tests), the scripts with the recorded facts among them, package.json and the
 * two committed files.
 */
function copyOfRepository(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-cbom-'));
  tempRoots.push(root);
  fs.cpSync(path.join(REPO_ROOT, 'src'), path.join(root, 'src'), {
    recursive: true,
    filter: (source) => !/\.test(-support)?\.ts$/.test(source) && path.basename(source) !== 'fixtures',
  });
  fs.cpSync(path.join(REPO_ROOT, 'scripts'), path.join(root, 'scripts'), { recursive: true });
  for (const file of ['package.json', CBOM_PATH, TABLE_PATH]) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.copyFileSync(path.join(REPO_ROOT, file), path.join(root, file));
  }
  return root;
}

/** A root that holds only the given source files, for reading what the generator finds in them. */
function rootWith(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-cbom-'));
  tempRoots.push(root);
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'planted', version: '0.0.0' }));
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  return root;
}

function usesOf(root: string): Use[] {
  const result = run(['--json', '--root', root]);
  expect(result.status, result.stderr).toBe(0);
  return JSON.parse(result.stdout) as Use[];
}

describe('the committed cryptography inventory', () => {
  it('is what the generator writes from the source now', () => {
    const result = run(['--check']);
    expect(
      result.status,
      `${result.stderr}\nThe cryptographic calls in the source changed. Run: ${REGENERATE_COMMAND}`,
    ).toBe(0);
  });

  it('is a CycloneDX document of cryptographic assets, each with a file and a line that exist', () => {
    const cbom = readCbom(REPO_ROOT);
    expect(cbom.bomFormat).toBe('CycloneDX');
    expect(cbom.specVersion).toBe('1.6');
    expect(cbom.metadata.component.name).toBe('secretless-ai');
    // The same source gives the same bytes: nothing that differs between two runs.
    expect(cbom.serialNumber).toBeUndefined();
    expect(cbom.metadata.timestamp).toBeUndefined();
    expect(cbom.components.length).toBeGreaterThan(50);

    const lineCounts = new Map<string, number>();
    for (const component of cbom.components) {
      expect(component.type).toBe('cryptographic-asset');
      expect(component.cryptoProperties.assetType).toBe('algorithm');
      expect(component.cryptoProperties.algorithmProperties.cryptoFunctions.length).toBeGreaterThan(0);
      expect(component.evidence.occurrences).toHaveLength(1);
      const { location, line } = component.evidence.occurrences[0];
      if (!lineCounts.has(location)) {
        lineCounts.set(location, fs.readFileSync(path.join(REPO_ROOT, location), 'utf-8').split('\n').length);
      }
      expect(line, component['bom-ref']).toBeGreaterThanOrEqual(1);
      expect(line, component['bom-ref']).toBeLessThanOrEqual(lineCounts.get(location) as number);
    }
  });

  it('says for every entry what it protects, its kind, and whether it is replaceable', () => {
    for (const component of readCbom(REPO_ROOT).components) {
      const ref = component['bom-ref'];
      expect(component.name, ref).not.toBe('not classified');
      expect(property(component, 'secretless:operation'), ref).not.toBe('not classified');
      const protects = property(component, 'secretless:protects');
      expect(protects, `${ref} has no record in ${RECORDS_PATH}`).toBeTruthy();
      expect(protects, `${ref} has no record in ${RECORDS_PATH}`).not.toBe('not recorded');
      expect(['classical only', 'post-quantum', 'hybrid'], ref).toContain(property(component, 'secretless:kind'));
      expect(['yes', 'no'], ref).toContain(property(component, 'secretless:replaceable'));
      expect(property(component, 'secretless:algorithm-named-in'), ref).toBeTruthy();
    }
  });

  it('lists the files the task named as likely to hold a use, where they hold one', () => {
    const files = new Set(readCbom(REPO_ROOT).components.map((c) => c.evidence.occurrences[0].location));
    for (const file of ['src/backends/vault.ts', 'src/vault-core.ts', 'src/broker/cpi/assertion.ts', 'src/bundle.ts']) {
      expect(files, file).toContain(file);
    }
  });

  it('lists the key derivation of the export bundle at the line that derives the key', () => {
    const deriving = lineOf(REPO_ROOT, 'src/bundle.ts', 'return scryptAsync(');
    const wrapping = lineOf(REPO_ROOT, 'src/bundle.ts', 'promisify(crypto.scrypt)');
    const inBundle = readCbom(REPO_ROOT).components.filter((c) => c.evidence.occurrences[0].location === 'src/bundle.ts');
    const derivation = inBundle.find((c) => c.evidence.occurrences[0].line === deriving);
    expect(derivation, `no entry at src/bundle.ts:${deriving}`).toBeDefined();
    expect(derivation?.name).toBe('scrypt');
    expect(property(derivation as Component, 'secretless:operation')).toBe('derive key');
    expect(derivation?.evidence.occurrences[0].additionalContext).toContain('scryptAsync');
    // The wrapping line derives nothing: the entry is the call.
    expect(inBundle.some((c) => c.evidence.occurrences[0].line === wrapping)).toBe(false);
  });

  it('marks the ML-DSA-65 signature post-quantum and the two-signature assertion hybrid', () => {
    const components = readCbom(REPO_ROOT).components;
    const kinds = (symbol: string) =>
      components
        .filter((c) => c.evidence.occurrences[0].symbol === symbol && property(c, 'secretless:operation') === 'sign')
        .map((c) => property(c, 'secretless:kind'));
    expect(kinds('signMlDsa65')).toEqual(['post-quantum']);
    expect(kinds('mintHybridBrokerAssertion')).toEqual(['hybrid']);
    expect(kinds('mintBrokerAssertion')).toEqual(['classical only']);
  });

  it('has one row in the docs table for every entry, with the same file and line', () => {
    const table = fs.readFileSync(path.join(REPO_ROOT, TABLE_PATH), 'utf-8');
    const rows = table.split('\n').filter((line) => /^\| `(src|scripts)\//.test(line));
    const components = readCbom(REPO_ROOT).components;
    expect(rows).toHaveLength(components.length);
    components.forEach((component, index) => {
      const { location, line } = component.evidence.occurrences[0];
      expect(rows[index]).toContain(`\`${location}:${line}\``);
      expect(rows[index]).toContain(`| ${property(component, 'secretless:kind')} |`);
      expect(rows[index]).toMatch(/\| (yes|no): [^|]+ \|$/);
    });
  });
});

describe('a cryptographic call added without regenerating the inventory', () => {
  it('fails the check, is reported by file and line, and passes once the inventory is regenerated', () => {
    const root = copyOfRepository();
    expect(run(['--check', '--root', root]).status).toBe(0);

    // One call of the alias `scryptAsync`, appended at the end of the file.
    const bundle = path.join(root, 'src', 'bundle.ts');
    const before = fs.readFileSync(bundle, 'utf-8');
    expect(before.endsWith('\n')).toBe(true);
    const planted = before.split('\n').length;
    fs.writeFileSync(bundle, `${before}export const plantedKey = scryptAsync('a', 'b', 32, { N: 2, r: 1, p: 1 });\n`);

    const failed = run(['--check', '--root', root]);
    expect(failed.status).toBe(1);
    expect(failed.stderr).toContain(`not in the inventory: src/bundle.ts:${planted} derive key, scrypt`);
    expect(failed.stderr).toContain(REGENERATE_COMMAND);

    const use = usesOf(root).find((u) => u.file === 'src/bundle.ts' && u.line === planted);
    expect(use).toMatchObject({ api: 'scrypt', operation: 'derive key', algorithm: 'scrypt' });
    expect(use?.parameters).toMatchObject({ keyBytes: 32, N: 2, r: 1, p: 1 });

    // Regenerating lists it, with no record of what it protects yet.
    const written = run(['--root', root]);
    expect(written.status, written.stderr).toBe(0);
    expect(written.stdout).toContain(`no record in ${RECORDS_PATH}`);
    expect(run(['--check', '--root', root]).status).toBe(0);
    const entry = readCbom(root).components.find((c) => c['bom-ref'].startsWith(`crypto:src/bundle.ts:${planted}:`));
    expect(entry?.name).toBe('scrypt');
    expect(property(entry as Component, 'secretless:protects')).toBe('not recorded');
    expect(fs.readFileSync(path.join(root, TABLE_PATH), 'utf-8')).toContain(`\`src/bundle.ts:${planted}\``);
  });

  it('reports a call of the alias planted in the middle of a file, and every entry below it moves', () => {
    const root = copyOfRepository();
    const bundle = path.join(root, 'src', 'bundle.ts');
    const lines = fs.readFileSync(bundle, 'utf-8').split('\n');
    const at = lines.findIndex((line) => line.startsWith('async function deriveKey('));
    expect(at).toBeGreaterThan(0);
    lines.splice(at, 0, "const plantedKey = scryptAsync('a', 'b', 16, { N: 4 });");
    fs.writeFileSync(bundle, lines.join('\n'));

    const failed = run(['--check', '--root', root]);
    expect(failed.status).toBe(1);
    expect(failed.stderr).toContain(`not in the inventory: src/bundle.ts:${at + 1} derive key, scrypt`);
    const use = usesOf(root).find((u) => u.file === 'src/bundle.ts' && u.line === at + 1);
    expect(use?.parameters).toMatchObject({ keyBytes: 16, N: 4 });
  });

  it('reports a fixture file with one planted call', () => {
    const root = copyOfRepository();
    fs.writeFileSync(
      path.join(root, 'src', 'planted-crypto.ts'),
      ["import { createHmac as tag } from 'node:crypto';", '', "export const planted = (key: Buffer): string => tag('sha512', key).digest('hex');", ''].join('\n'),
    );
    const failed = run(['--check', '--root', root]);
    expect(failed.status).toBe(1);
    expect(failed.stderr).toContain('not in the inventory: src/planted-crypto.ts:3 mac, HMAC-SHA-512');

    const planted = usesOf(root).filter((u) => u.file === 'src/planted-crypto.ts');
    expect(planted).toHaveLength(1);
    expect(planted[0]).toMatchObject({ line: 3, symbol: 'planted', api: 'createHmac', operation: 'mac', algorithm: 'HMAC-SHA-512' });
  });

  it('fails the check when a call is removed and the inventory still lists it', () => {
    const root = copyOfRepository();
    const file = path.join(root, 'src', 'transcript.ts');
    const text = fs.readFileSync(file, 'utf-8');
    expect(text).toContain("crypto.randomBytes(8).toString('hex')");
    fs.writeFileSync(file, text.replace("crypto.randomBytes(8).toString('hex')", "'fixed'"));
    const failed = run(['--check', '--root', root]);
    // The record of what the call protected now matches no call: that stops the program first.
    expect(failed.status).toBe(2);
    expect(failed.stderr).toContain('src/transcript.ts atomicWrite/randomBytes');
  });
});

describe('what the generator reads as a call into the crypto module', () => {
  const found = (files: Record<string, string>): string[] =>
    usesOf(rootWith(files)).map((u) => `${u.file}:${u.line} ${u.api} ${u.operation} ${u.algorithm}`);

  it('follows a promisified function, at each call and not at the declaration', () => {
    expect(
      found({
        'src/a.ts': [
          "import * as crypto from 'crypto';",
          "import { promisify } from 'util';",
          'const scryptAsync = promisify(crypto.scrypt) as (a: string, b: string, n: number) => Promise<Buffer>;',
          'export async function one(): Promise<Buffer> {',
          "  return scryptAsync('a', 'b', 32);",
          '}',
          "export const two = scryptAsync('a', 'b', 64);",
        ].join('\n'),
      }),
    ).toEqual(['src/a.ts:5 scrypt derive key scrypt', 'src/a.ts:7 scrypt derive key scrypt']);
  });

  it('follows an alias of an alias, a bound function, a destructured name and a renamed module', () => {
    expect(
      found({
        'src/a.ts': [
          "import nodeCrypto from 'node:crypto';",
          "import * as util from 'util';",
          'const first = util.promisify(nodeCrypto.pbkdf2);',
          'const second = first;',
          "export const a = second('a', 'b', 1000, 32, 'sha512');",
          'const digest = nodeCrypto.createHash.bind(nodeCrypto);',
          "export const b = digest('sha1');",
          'const { randomBytes: bytes, createCipheriv } = nodeCrypto;',
          'export const c = bytes(24);',
          "export const d = (k: Buffer, iv: Buffer) => createCipheriv('aes-128-cbc', k, iv);",
          'const other = nodeCrypto;',
          "export const e = other.generateKeyPairSync('ed25519');",
          "export const f = nodeCrypto['createHmac']('sha384', 'k');",
        ].join('\n'),
      }),
    ).toEqual([
      'src/a.ts:5 pbkdf2 derive key PBKDF2-HMAC-SHA-512',
      'src/a.ts:7 createHash hash SHA-1',
      'src/a.ts:9 randomBytes random platform random generator',
      'src/a.ts:10 createCipheriv encrypt AES-128-CBC',
      'src/a.ts:12 generateKeyPairSync generate key Ed25519',
      'src/a.ts:13 createHmac mac HMAC-SHA-384',
    ]);
  });

  it('follows require, a dynamic import, and a function called where it is made', () => {
    expect(
      found({
        'src/a.ts': [
          "const { scryptSync: kdf } = require('crypto');",
          "export const a = kdf('a', 'b', 32);",
          'export async function b(): Promise<unknown> {',
          "  const { createSign } = await import('node:crypto');",
          "  return createSign('RSA-SHA256');",
          '}',
          "const lib = require('node:crypto');",
          "const { promisify } = require('util');",
          "export const c = promisify(lib.hkdf)('sha256', 'k', 's', 'i', 32);",
          "export const d = require('crypto').randomUUID();",
        ].join('\n'),
      }),
    ).toEqual([
      'src/a.ts:2 scryptSync derive key scrypt',
      'src/a.ts:5 createSign sign RSA-SHA256',
      'src/a.ts:9 hkdf derive key HKDF-SHA-256',
      'src/a.ts:10 randomUUID random platform random generator',
    ]);
  });

  it('follows a function kept in a property to each call of that property', () => {
    expect(
      found({
        'src/a.ts': [
          "import * as crypto from 'crypto';",
          "import { promisify } from 'util';",
          'export class Store {',
          '  private kdf = promisify(crypto.scrypt);',
          '  private digest: typeof crypto.createHash;',
          '  constructor() {',
          '    this.digest = crypto.createHash;',
          '  }',
          '  async key(): Promise<unknown> {',
          "    return this.kdf('a', 'b', 32);",
          '  }',
          '  name(): unknown {',
          "    return this.digest('sha256');",
          '  }',
          '}',
          'const tools = { mac: crypto.createHmac };',
          "export const a = tools.mac('sha256', 'k');",
        ].join('\n'),
      }),
    ).toEqual([
      'src/a.ts:10 scrypt derive key scrypt',
      'src/a.ts:13 createHash hash SHA-256',
      'src/a.ts:17 createHmac mac HMAC-SHA-256',
    ]);
  });

  it('follows an exported alias into the file that imports it', () => {
    expect(
      found({
        'src/kdf.ts': [
          "import * as crypto from 'crypto';",
          "import { promisify } from 'util';",
          'export const scryptAsync = promisify(crypto.scrypt);',
        ].join('\n'),
        'src/user.ts': [
          "import { scryptAsync as derive } from './kdf';",
          "import * as kdf from './kdf';",
          "export const a = derive('a', 'b', 32);",
          "export const b = kdf.scryptAsync('a', 'b', 32);",
        ].join('\n'),
      }),
    ).toEqual(['src/user.ts:3 scrypt derive key scrypt', 'src/user.ts:4 scrypt derive key scrypt']);
  });

  it('reads the global Web Crypto object', () => {
    expect(
      found({
        'src/a.ts': [
          "export const a = (data: Uint8Array) => crypto.subtle.digest('SHA-256', data);",
          'export const b = globalThis.crypto.getRandomValues(new Uint8Array(8));',
          'const { subtle } = globalThis.crypto;',
          "export const c = (k: CryptoKey, data: Uint8Array) => subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, k, data);",
        ].join('\n'),
      }),
    ).toEqual([
      'src/a.ts:1 subtle.digest hash SHA-256',
      'src/a.ts:2 getRandomValues random platform random generator',
      'src/a.ts:4 subtle.sign sign ECDSA',
    ]);
  });

  it('lists a function that is handed on without being called, so it cannot leave unseen', () => {
    expect(
      found({
        'src/a.ts': [
          "import * as crypto from 'crypto';",
          'export const sizes = [8, 16].map(crypto.randomBytes);',
          'export function kdf(): typeof crypto.scryptSync {',
          '  return crypto.scryptSync;',
          '}',
        ].join('\n'),
      }),
    ).toEqual(['src/a.ts:2 randomBytes random platform random generator', 'src/a.ts:4 scryptSync derive key scrypt']);
  });

  it('lists a function of the module that it has no row for, as not classified', () => {
    expect(
      found({ 'src/a.ts': ["import * as crypto from 'crypto';", 'export const a = crypto.someNewPrimitive(1);'].join('\n') }),
    ).toEqual(['src/a.ts:2 someNewPrimitive not classified set by the key']);
  });

  it('lists a call of anything imported from a crypto package it has no table for', () => {
    expect(
      found({
        'src/a.ts': [
          "import { sha256 } from '@noble/hashes/sha2.js';",
          "import nacl from 'tweetnacl';",
          'export const a = (data: Uint8Array) => sha256(data);',
          'export const b = (m: Uint8Array, k: Uint8Array) => nacl.sign.detached(m, k);',
          "const { xchacha20poly1305: seal } = require('@noble/ciphers/chacha.js');",
          'export const c = (k: Uint8Array, n: Uint8Array) => seal(k, n);',
        ].join('\n'),
        'src/reexport.ts': "export { pbkdf2Sync as stretch } from 'node:crypto';\n",
        'src/b.ts': ["import { stretch } from './reexport';", "export const a = stretch('a', 'b', 10, 32, 'sha256');"].join('\n'),
      }),
    ).toEqual([
      'src/a.ts:3 sha256 not classified not classified',
      'src/a.ts:4 nacl.sign.detached not classified not classified',
      'src/a.ts:6 seal not classified not classified',
      'src/b.ts:2 pbkdf2Sync derive key PBKDF2-HMAC-SHA-256',
    ]);
  });

  it('does not list a type, a comment, a string, a test file, or a name that only resembles the module', () => {
    expect(
      found({
        'src/a.ts': [
          "import * as crypto from 'crypto';",
          'export type Key = crypto.KeyObject;',
          "// crypto.createHash('sha256') is named here and not called.",
          "export const text = \"crypto.createHash('sha256')\";",
          'export const names = crypto.getHashes();',
          'const signer = { sign: (x: string) => x, randomBytes: (n: number) => n };',
          "export const a = signer.sign('x') + signer.randomBytes(4);",
        ].join('\n'),
        'src/a.test.ts': ["import * as crypto from 'crypto';", 'export const a = crypto.randomBytes(8);'].join('\n'),
        'src/fixtures/b.ts': ["import * as crypto from 'crypto';", 'export const a = crypto.randomBytes(8);'].join('\n'),
      }),
    ).toEqual([]);
  });

  it('reads calls into the crypto dependencies, and names the post-quantum algorithm object', () => {
    expect(
      found({
        'src/a.ts': [
          "import { ml_dsa87, ml_kem768 } from '@noble/post-quantum/ml-dsa.js';",
          'export const a = (m: Uint8Array, k: Uint8Array) => ml_dsa87.sign(m, k);',
          'function kem() {',
          '  return ml_kem768;',
          '}',
          'export const b = (k: Uint8Array) => kem().encapsulate(k);',
        ].join('\n'),
        'src/b.ts': [
          "const core = require('@opena2a/aim-core');",
          "export const a = core.createIdentity('dir', 'name');",
          'export const b = (store: { storeCredential(n: string, v: Uint8Array): void }, v: Uint8Array) =>',
          "  store.storeCredential('n', v);",
        ].join('\n'),
      }),
    ).toEqual([
      'src/a.ts:2 ml_dsa87.sign sign ML-DSA-87',
      'src/a.ts:6 ml_kem768.encapsulate encapsulate key ML-KEM-768',
      'src/b.ts:2 createIdentity generate key Ed25519',
      'src/b.ts:4 storeCredential encrypt XSalsa20-Poly1305',
    ]);
  });
});
