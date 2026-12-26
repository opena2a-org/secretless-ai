#!/usr/bin/env node

/**
 * generate-cbom.mjs: writes the inventory of every cryptographic use in this
 * code, as a CycloneDX document with cryptographic properties (cbom.cdx.json)
 * and as a table for a reader (docs/cryptography-inventory.md).
 *
 * Usage: node scripts/generate-cbom.mjs            write both files
 *        node scripts/generate-cbom.mjs --check    write nothing; exit 1 when
 *                                                  a committed file differs
 *        node scripts/generate-cbom.mjs --json     print the uses, write nothing
 *        ... --root <dir>                          read and write under <dir>
 *
 * What is read from the source, with the TypeScript parser:
 *
 *   - every call into the platform crypto module (`crypto`, `node:crypto`, the
 *     global Web Crypto object), whether through a namespace import, a named
 *     import, `require`, a destructured binding, or an alias. An alias is a
 *     name whose initializer mentions a crypto function without calling it,
 *     as in `const scryptAsync = promisify(crypto.scrypt)`: each call of the
 *     alias is one use, at the line of the call. An exported alias is
 *     followed into the files that import it, and a function kept in a
 *     property (`this.kdf = promisify(crypto.scrypt)`, `{ kdf: crypto.scrypt }`)
 *     is followed to every call of a property of that name in its file. A
 *     mention that is neither a call nor such a declaration is listed itself,
 *     so no function leaves through a value this program does not follow;
 *   - every call into a crypto dependency that this code makes
 *     (@noble/post-quantum, @opena2a/aim-core, @opena2a/atx-verify), from the
 *     tables below, and every call of a name imported from any other package
 *     whose purpose is cryptography, listed as not classified until a table
 *     names it;
 *   - the file, the line, the enclosing function, the algorithm and the
 *     parameters the call states (digest, cipher, key size, mode, curve,
 *     scrypt cost, byte count).
 *
 * What a parser cannot see is what a result protects and whether the data it
 * lands in names the algorithm. Those two facts are read from
 * scripts/crypto-uses.json, keyed by file, enclosing function and function
 * called, never by line. A use with no record there is listed with
 * "not recorded", and a record that matches no use stops this program.
 *
 * The same source gives the same bytes: no timestamp, no serial number, no
 * network, uses in the order of file, line and column.
 *
 * src/crypto-inventory.test.ts runs `--check`, so a crypto call that is added,
 * removed or moved without a regeneration fails `npm test`.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Where the files are committed, relative to the root of the repository. */
export const CBOM_PATH = 'cbom.cdx.json';
export const TABLE_PATH = 'docs/cryptography-inventory.md';
export const USES_PATH = 'scripts/crypto-uses.json';

/** The command that writes both files again, printed when `--check` fails. */
export const REGENERATE_COMMAND = 'node scripts/generate-cbom.mjs';

/**
 * The CycloneDX version that introduced `cryptoProperties`. The fields used
 * are `cryptoProperties.assetType`, `algorithmProperties` (primitive,
 * parameterSetIdentifier, curve, mode, cryptoFunctions, executionEnvironment,
 * implementationPlatform) and `evidence.occurrences` (location, line, offset,
 * symbol, additionalContext). What the specification has no field for is a
 * `secretless:` property of the component.
 */
const SPEC_VERSION = '1.6';

const NOT_RECORDED = 'not recorded';
const NOT_CLASSIFIED = 'not classified';

/** Directories under src/ and scripts/ that hold no code of the program. */
const SKIPPED_DIRS = new Set(['node_modules', 'fixtures', 'vendor', 'dist', '__snapshots__']);

/** Whether a file is code a user runs, rather than a test or its support. */
function isProgramFile(name) {
  if (/\.d\.ts$/.test(name)) return false;
  if (/\.test\.[cm]?[jt]s$/.test(name) || /\.test-support\.[cm]?[jt]s$/.test(name)) return false;
  return /\.(ts|mts|cts|js|mjs|cjs)$/.test(name);
}

function listFiles(root) {
  const found = [];
  const walk = (rel) => {
    const abs = path.join(root, rel);
    if (!fs.existsSync(abs)) return;
    for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
      const child = `${rel}/${entry.name}`;
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRS.has(entry.name)) walk(child);
      } else if (entry.isFile() && isProgramFile(entry.name)) {
        found.push(child);
      }
    }
  };
  walk('src');
  walk('scripts');
  return found.sort();
}

// ---------------------------------------------------------------------------
// The platform crypto module
// ---------------------------------------------------------------------------

/** A table's own entry for a key, so `constructor` and `toString` find nothing. */
const own = (table, key) => (Object.hasOwn(table, key) ? table[key] : undefined);

const PLATFORM_MODULES = new Set(['crypto', 'node:crypto']);

/** Members of the module that are not functions doing cryptography. */
const NOT_A_USE = new Set([
  'constants', 'webcrypto', 'subtle', 'getHashes', 'getCiphers', 'getCurves', 'getFips', 'setFips',
  'getCipherInfo', 'setEngine', 'secureHeapUsed',
]);

/** operation, CycloneDX primitive, CycloneDX cryptoFunctions, for each function. */
const PLATFORM = {
  createHash: ['hash', 'hash', ['digest']],
  hash: ['hash', 'hash', ['digest']],
  createHmac: ['mac', 'mac', ['tag']],
  createCipheriv: ['encrypt', 'block-cipher', ['encrypt']],
  createDecipheriv: ['decrypt', 'block-cipher', ['decrypt']],
  createSign: ['sign', 'signature', ['sign']],
  createVerify: ['verify', 'signature', ['verify']],
  sign: ['sign', 'signature', ['sign']],
  verify: ['verify', 'signature', ['verify']],
  scrypt: ['derive key', 'kdf', ['keyderive']],
  scryptSync: ['derive key', 'kdf', ['keyderive']],
  pbkdf2: ['derive key', 'kdf', ['keyderive']],
  pbkdf2Sync: ['derive key', 'kdf', ['keyderive']],
  hkdf: ['derive key', 'kdf', ['keyderive']],
  hkdfSync: ['derive key', 'kdf', ['keyderive']],
  argon2: ['derive key', 'kdf', ['keyderive']],
  argon2Sync: ['derive key', 'kdf', ['keyderive']],
  generateKeyPair: ['generate key', 'other', ['keygen']],
  generateKeyPairSync: ['generate key', 'other', ['keygen']],
  generateKey: ['generate key', 'other', ['keygen']],
  generateKeySync: ['generate key', 'other', ['keygen']],
  randomBytes: ['random', 'drbg', ['generate']],
  randomFill: ['random', 'drbg', ['generate']],
  randomFillSync: ['random', 'drbg', ['generate']],
  randomInt: ['random', 'drbg', ['generate']],
  randomUUID: ['random', 'drbg', ['generate']],
  getRandomValues: ['random', 'drbg', ['generate']],
  createPublicKey: ['read key', 'other', ['other']],
  createPrivateKey: ['read key', 'other', ['other']],
  createSecretKey: ['read key', 'other', ['other']],
  timingSafeEqual: ['compare', 'other', ['other']],
  publicEncrypt: ['encrypt', 'pke', ['encrypt']],
  privateDecrypt: ['decrypt', 'pke', ['decrypt']],
  privateEncrypt: ['sign', 'pke', ['sign']],
  publicDecrypt: ['verify', 'pke', ['verify']],
  diffieHellman: ['agree key', 'key-agree', ['other']],
  createECDH: ['agree key', 'key-agree', ['other']],
  createDiffieHellman: ['agree key', 'key-agree', ['other']],
  createDiffieHellmanGroup: ['agree key', 'key-agree', ['other']],
  getDiffieHellman: ['agree key', 'key-agree', ['other']],
  encapsulate: ['encapsulate key', 'kem', ['encapsulate']],
  decapsulate: ['decapsulate key', 'kem', ['decapsulate']],
  'subtle.digest': ['hash', 'hash', ['digest']],
  'subtle.sign': ['sign', 'signature', ['sign']],
  'subtle.verify': ['verify', 'signature', ['verify']],
  'subtle.encrypt': ['encrypt', 'other', ['encrypt']],
  'subtle.decrypt': ['decrypt', 'other', ['decrypt']],
  'subtle.deriveKey': ['derive key', 'kdf', ['keyderive']],
  'subtle.deriveBits': ['derive key', 'kdf', ['keyderive']],
  'subtle.generateKey': ['generate key', 'other', ['keygen']],
  'subtle.importKey': ['read key', 'other', ['other']],
  'subtle.exportKey': ['write key', 'other', ['other']],
  'subtle.wrapKey': ['encrypt', 'other', ['encrypt']],
  'subtle.unwrapKey': ['decrypt', 'other', ['decrypt']],
};

// ---------------------------------------------------------------------------
// Crypto dependencies: the calls this code makes, and what the dependency's
// own type declarations say each one does. Nothing here is read from inside
// the dependency.
// ---------------------------------------------------------------------------

const NOBLE_PQ = '@noble/post-quantum';
const NOBLE_METHODS = {
  keygen: ['generate key', ['keygen']],
  sign: ['sign', ['sign']],
  verify: ['verify', ['verify']],
  encapsulate: ['encapsulate key', ['encapsulate']],
  decapsulate: ['decapsulate key', ['decapsulate']],
  getPublicKey: ['read key', ['other']],
};
const NOBLE_ALGORITHM = /\b(ml_dsa|ml_kem|slh_dsa)_?([0-9a-z_]+)\b/;

/**
 * Packages whose whole purpose is cryptography. A call of anything imported
 * from one is a use, listed as not classified until a table above names it.
 */
const CRYPTO_PACKAGE =
  /^(@noble\/|@scure\/|@stablelib\/|@peculiar\/|tweetnacl|libsodium|sodium-native|sodium-plus|node-forge|jose$|jose\/|jsonwebtoken|jws$|bcrypt|argon2|crypto-js|elliptic|openpgp|hash-wasm|js-sha|sha\.js|md5$|scrypt-js|pbkdf2$|hkdf$|secp256k1|ed25519|mlkem|pqc|hash\.js|bn\.js$)/;

const DEPENDENCY_CALLS = {
  '@opena2a/aim-core': {
    createIdentity: { operation: 'generate key', algorithm: 'Ed25519', primitive: 'signature', functions: ['keygen'], parameters: { curve: 'Ed25519' } },
    init: { operation: 'derive key', algorithm: 'X25519', primitive: 'key-agree', functions: ['keyderive'], parameters: { curve: 'X25519', from: 'the Ed25519 identity key' }, receiver: /store/i },
    unlock: { operation: 'derive key', algorithm: 'X25519', primitive: 'key-agree', functions: ['keyderive'], parameters: { curve: 'X25519', from: 'the Ed25519 identity key' }, receiver: /store/i },
    storeCredential: { operation: 'encrypt', algorithm: 'XSalsa20-Poly1305', primitive: 'ae', functions: ['encrypt'], parameters: {} },
    rotateCredential: { operation: 'encrypt', algorithm: 'XSalsa20-Poly1305', primitive: 'ae', functions: ['encrypt'], parameters: {} },
    resolveCredential: { operation: 'decrypt', algorithm: 'XSalsa20-Poly1305', primitive: 'ae', functions: ['decrypt'], parameters: {} },
    createResolutionRequest: { operation: 'sign', algorithm: 'Ed25519', primitive: 'signature', functions: ['sign'], parameters: { curve: 'Ed25519' } },
    resolveWithPolicy: { operation: 'verify, decrypt', algorithm: 'Ed25519, XSalsa20-Poly1305', primitive: 'other', functions: ['verify', 'decrypt'], parameters: {} },
  },
  '@opena2a/atx-verify': {
    verify: { operation: 'verify', algorithm: 'Ed25519', primitive: 'signature', functions: ['verify'], parameters: { curve: 'Ed25519', note: 'an ML-DSA-65 signature is recorded as present and not verified here' }, receiver: /verifier/i },
  },
};

// ---------------------------------------------------------------------------
// Reading one file
// ---------------------------------------------------------------------------

function unwrap(node) {
  let current = node;
  while (
    current &&
    (ts.isParenthesizedExpression(current) ||
      ts.isAsExpression(current) ||
      ts.isNonNullExpression(current) ||
      ts.isTypeAssertionExpression(current) ||
      (ts.isSatisfiesExpression && ts.isSatisfiesExpression(current)) ||
      ts.isAwaitExpression(current))
  ) {
    current = current.expression;
  }
  return current;
}

function isFunctionLike(node) {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

/** The module a `require('x')` or `import('x')` expression loads, or null. */
function loadedModule(node) {
  const expr = unwrap(node);
  if (!expr || !ts.isCallExpression(expr) || expr.arguments.length < 1) return null;
  const isRequire = ts.isIdentifier(expr.expression) && expr.expression.text === 'require';
  const isImport = expr.expression.kind === ts.SyntaxKind.ImportKeyword;
  const arg = expr.arguments[0];
  if ((isRequire || isImport) && ts.isStringLiteralLike(arg)) return arg.text;
  return null;
}

function memberName(node) {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
    return node.argumentExpression.text;
  }
  return null;
}

class FileScan {
  constructor(file, text) {
    this.file = file;
    const kind = /\.[cm]?js$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
    this.source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
    this.text = text;
    /** identifiers bound to the platform crypto module */
    this.namespaces = new Set();
    /** identifiers bound to its `subtle` object */
    this.subtles = new Set();
    /** identifier -> { fn, via } for a crypto function reachable by a bare name */
    this.functions = new Map();
    /** property name -> { fn, via } for a crypto function kept in a property */
    this.properties = new Map();
    /** the declarations that only give a crypto function another name */
    this.aliasNodes = new Set();
    /** identifier -> repository path, for `import * as x from './local'` */
    this.localNamespaces = new Map();
    /** [local name, imported name, specifier] of named imports of local modules */
    this.localImports = [];
    /** exported name -> local name */
    this.exported = new Map();
    /** identifier -> package, for a name imported from a crypto package */
    this.packageBindings = new Map();
    this.modules = new Set();
    this.importsPlatform = false;
    this.collectStatic();
  }

  collectStatic() {
    const visit = (node) => {
      if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
        const spec = node.moduleSpecifier.text;
        this.modules.add(spec);
        const clause = node.importClause;
        const platform = PLATFORM_MODULES.has(spec);
        if (platform) this.importsPlatform = true;
        if (clause && !clause.isTypeOnly && CRYPTO_PACKAGE.test(spec)) {
          if (clause.name) this.packageBindings.set(clause.name.text, spec);
          const bindings = clause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings)) this.packageBindings.set(bindings.name.text, spec);
          else if (bindings) for (const element of bindings.elements) this.packageBindings.set(element.name.text, spec);
        }
        if (clause && !clause.isTypeOnly) {
          if (clause.name && platform) this.namespaces.add(clause.name.text);
          const bindings = clause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings)) {
            if (platform) this.namespaces.add(bindings.name.text);
            else if (spec.startsWith('.')) this.localNamespaces.set(bindings.name.text, spec);
          } else if (bindings && ts.isNamedImports(bindings)) {
            for (const element of bindings.elements) {
              const imported = (element.propertyName ?? element.name).text;
              if (platform) this.bindMember(element.name.text, imported);
              else if (spec.startsWith('.')) this.localImports.push([element.name.text, imported, spec]);
            }
          }
        }
      } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteralLike(node.argument.literal)) {
        this.modules.add(node.argument.literal.text);
      } else if (ts.isCallExpression(node)) {
        const spec = loadedModule(node);
        if (spec) this.modules.add(spec);
      } else if (
        ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause) &&
        node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier) && PLATFORM_MODULES.has(node.moduleSpecifier.text)
      ) {
        // `export { scrypt as kdf } from 'crypto'`: the name is followed into its importers.
        for (const element of node.exportClause.elements) {
          const local = `export:${element.name.text}`;
          if (this.bindMember(local, (element.propertyName ?? element.name).text)) this.exported.set(element.name.text, local);
        }
      } else if (ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause) && !node.moduleSpecifier) {
        for (const element of node.exportClause.elements) {
          this.exported.set(element.name.text, (element.propertyName ?? element.name).text);
        }
      } else if (ts.isVariableStatement(node) && node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) {
        for (const declaration of node.declarationList.declarations) {
          if (ts.isIdentifier(declaration.name)) this.exported.set(declaration.name.text, declaration.name.text);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    // The global Web Crypto object, where no import gives `crypto` another meaning.
    if (!this.namespaces.has('crypto') && !this.functions.has('crypto')) this.globalCrypto = true;
  }

  /** `name` is the member `member` of the platform module. */
  bindMember(name, member) {
    if (member === 'webcrypto') return this.addTo(this.namespaces, name);
    if (member === 'subtle') return this.addTo(this.subtles, name);
    if (NOT_A_USE.has(member)) return false;
    if (this.functions.has(name)) return false;
    this.functions.set(name, { fn: member, via: null });
    return true;
  }

  addTo(set, name) {
    if (set.has(name)) return false;
    set.add(name);
    return true;
  }

  isNamespace(node) {
    const expr = unwrap(node);
    if (!expr) return false;
    if (ts.isIdentifier(expr)) {
      if (this.namespaces.has(expr.text)) return true;
      return expr.text === 'crypto' && this.globalCrypto === true && !this.declaresCrypto();
    }
    const spec = loadedModule(expr);
    if (spec && PLATFORM_MODULES.has(spec)) return true;
    const member = memberName(expr);
    if (member === 'webcrypto') return this.isNamespace(expr.expression);
    if (member === 'crypto') {
      const owner = unwrap(expr.expression);
      return ts.isIdentifier(owner) && ['globalThis', 'global', 'self', 'window'].includes(owner.text);
    }
    return false;
  }

  /** Whether the file itself declares a variable or parameter named `crypto`. */
  declaresCrypto() {
    if (this.cryptoDeclared === undefined) {
      let declared = false;
      const visit = (node) => {
        if (declared) return;
        if ((ts.isVariableDeclaration(node) || ts.isParameter(node)) && ts.isIdentifier(node.name) && node.name.text === 'crypto') {
          const init = node.initializer;
          if (!init || !this.isNamespaceInitializer(init)) declared = true;
        }
        ts.forEachChild(node, visit);
      };
      visit(this.source);
      this.cryptoDeclared = declared;
    }
    return this.cryptoDeclared;
  }

  isNamespaceInitializer(init) {
    const spec = loadedModule(init);
    return spec !== null && PLATFORM_MODULES.has(spec);
  }

  isSubtle(node) {
    const expr = unwrap(node);
    if (!expr) return false;
    if (ts.isIdentifier(expr)) return this.subtles.has(expr.text);
    return memberName(expr) === 'subtle' && this.isNamespace(expr.expression);
  }

  /**
   * The crypto function an expression names without calling it: `crypto.scrypt`,
   * `subtle.digest`, a bound name, or one of those with `.bind(...)`. Null for
   * any other expression.
   */
  functionNamed(node) {
    const expr = unwrap(node);
    if (!expr) return null;
    if (ts.isIdentifier(expr)) {
      const bound = this.functions.get(expr.text);
      if (!bound) return null;
      const how = bound.via && bound.via !== expr.text ? `${expr.text}, made with ${bound.via}` : expr.text;
      return { fn: bound.fn, via: expr.text === bound.fn && !bound.via ? null : how, alias: expr.text };
    }
    const member = memberName(expr);
    if (member !== null) {
      if (this.isNamespace(expr.expression)) return NOT_A_USE.has(member) ? null : { fn: member, via: null };
      if (this.isSubtle(expr.expression)) return { fn: `subtle.${member}`, via: null };
      const owner = unwrap(expr.expression);
      if (ts.isIdentifier(owner) && this.localNamespaces.has(owner.text)) {
        const target = this.resolveLocal?.(this.localNamespaces.get(owner.text));
        const local = target?.exported.get(member);
        const bound = local ? target.functions.get(local) : undefined;
        if (bound) return { fn: bound.fn, via: bound.via ?? member, alias: `${owner.text}.${member}` };
      }
    }
    return null;
  }

  /**
   * The crypto functions an expression mentions without calling them, not
   * looking inside function bodies: `promisify(crypto.scrypt)` mentions scrypt.
   */
  mentions(node, found = []) {
    const visit = (current, calleeOf) => {
      if (isFunctionLike(current)) return;
      const named = this.functionNamed(current);
      if (named && unwrap(current) === current) {
        if (!calleeOf) found.push({ ...named, node: current });
        return;
      }
      if (ts.isCallExpression(current) || ts.isNewExpression(current)) {
        const callee = this.calleeOf(current);
        if (callee) {
          // A call is a use of its own; its arguments are read on.
          for (const arg of current.arguments ?? []) visit(arg, false);
          return;
        }
      }
      ts.forEachChild(current, (child) => visit(child, false));
    };
    visit(node, false);
    return found;
  }

  /** The crypto function a call calls, or null. */
  calleeOf(call) {
    const callee = unwrap(call.expression);
    if (!callee) return null;
    const direct = this.functionNamed(callee);
    if (direct) return direct;
    const member = memberName(callee);
    if (member === 'call' || member === 'apply') {
      const target = this.functionNamed(callee.expression);
      if (target) return { ...target, via: target.via ?? `.${member}` };
    }
    if (member !== null && this.properties.has(member)) {
      const kept = this.properties.get(member);
      return { fn: kept.fn, via: kept.via ? `the property ${member}, made with ${kept.via}` : `the property ${member}` };
    }
    // `promisify(crypto.scrypt)(...)`, `crypto.scrypt.bind(crypto)(...)`
    if (ts.isCallExpression(callee)) {
      const inner = this.mentionsInCall(callee);
      if (inner) return { ...inner, via: inner.via ?? this.textOf(callee.expression) };
    }
    return null;
  }

  mentionsInCall(call) {
    if (this.calleeOf(call)) return null;
    const callee = unwrap(call.expression);
    if (memberName(callee) === 'bind') {
      const target = this.functionNamed(callee.expression);
      if (target) return target;
    }
    for (const arg of call.arguments) {
      const named = this.functionNamed(arg);
      if (named) return named;
    }
    return null;
  }

  textOf(node) {
    return node.getText(this.source).replace(/\s+/g, ' ');
  }

  /** One round of following bindings; true when a new name was bound. */
  bindRound() {
    let changed = false;
    for (const [local, imported, spec] of this.localImports) {
      if (this.functions.has(local)) continue;
      const target = this.resolveLocal?.(spec);
      const name = target?.exported.get(imported);
      const bound = name ? target.functions.get(name) : undefined;
      if (bound) {
        this.functions.set(local, { fn: bound.fn, via: bound.via ?? imported });
        changed = true;
      }
    }
    const bind = (nameNode, init) => {
      if (!init) return;
      const value = unwrap(init);
      const loaded = loadedModule(value);
      if (loaded !== null && CRYPTO_PACKAGE.test(loaded)) {
        const names = ts.isIdentifier(nameNode)
          ? [nameNode.text]
          : ts.isObjectBindingPattern(nameNode)
            ? nameNode.elements.filter((element) => ts.isIdentifier(element.name)).map((element) => element.name.text)
            : [];
        for (const name of names) {
          if (!this.packageBindings.has(name)) {
            this.packageBindings.set(name, loaded);
            changed = true;
          }
        }
        return;
      }
      if (ts.isIdentifier(nameNode)) {
        const name = nameNode.text;
        if (this.isNamespace(value) && !(ts.isIdentifier(value) && value.text === name)) {
          if (this.addTo(this.namespaces, name)) changed = true;
          return;
        }
        if (this.isSubtle(value)) {
          if (this.addTo(this.subtles, name)) changed = true;
          return;
        }
        if (isFunctionLike(value) || this.functions.has(name)) return;
        if (ts.isCallExpression(value) && this.calleeOf(value)) return;
        const mentioned = this.mentions(value)[0];
        if (mentioned) {
          const via = ts.isCallExpression(value) ? this.textOf(value.expression) : null;
          if (this.onlyRenames(value, mentioned)) this.aliasNodes.add(nameNode);
          this.functions.set(name, { fn: mentioned.fn, via: mentioned.via ?? via });
          changed = true;
        }
      } else if (ts.isObjectBindingPattern(nameNode)) {
        const fromNamespace = this.isNamespace(value);
        const fromSubtle = this.isSubtle(value);
        if (!fromNamespace && !fromSubtle) return;
        for (const element of nameNode.elements) {
          if (!ts.isIdentifier(element.name)) continue;
          const property = element.propertyName ?? element.name;
          const member = ts.isIdentifier(property) || ts.isStringLiteralLike(property) ? property.text : null;
          if (member === null) continue;
          if (fromSubtle) {
            if (!this.functions.has(element.name.text)) {
              this.functions.set(element.name.text, { fn: `subtle.${member}`, via: null });
              changed = true;
            }
          } else if (this.bindMember(element.name.text, member)) {
            changed = true;
          }
        }
      }
    };
    const keep = (holder, nameNode, init) => {
      const name =
        ts.isIdentifier(nameNode) || ts.isStringLiteralLike(nameNode) || ts.isPrivateIdentifier(nameNode) ? nameNode.text : null;
      const value = init ? unwrap(init) : undefined;
      if (name === null || !value || isFunctionLike(value) || this.properties.has(name)) return;
      if ((ts.isCallExpression(value) || ts.isNewExpression(value)) && this.calleeOf(value)) return;
      const mentioned = this.mentions(value)[0];
      if (!mentioned) return;
      const via = ts.isCallExpression(value) ? this.textOf(value.expression) : null;
      if (this.onlyRenames(value, mentioned)) this.aliasNodes.add(holder);
      this.properties.set(name, { fn: mentioned.fn, via: mentioned.via ?? via });
      changed = true;
    };
    const visit = (node) => {
      if (ts.isVariableDeclaration(node)) bind(node.name, node.initializer);
      else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const left = unwrap(node.left);
        if (ts.isIdentifier(left)) bind(left, node.right);
        else if (ts.isPropertyAccessExpression(left)) keep(node, left.name, node.right);
        else if (ts.isElementAccessExpression(left)) keep(node, left.argumentExpression, node.right);
      } else if (ts.isPropertyDeclaration(node) || ts.isPropertyAssignment(node)) {
        keep(node, node.name, node.initializer);
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return changed;
  }

  /**
   * Whether an initializer holds the function itself, bound or promisified.
   * Any other expression may call the function there, so its line is listed
   * as a use as well as followed.
   */
  onlyRenames(value, mentioned) {
    if (mentioned.node === value) return true;
    if (!ts.isCallExpression(value) || this.mentionsInCall(value) === null) return false;
    return /(^|\.)promisify$/.test(this.textOf(value.expression)) || memberName(unwrap(value.expression)) === 'bind';
  }

  // -------------------------------------------------------------------------

  position(node) {
    const { line, character } = this.source.getLineAndCharacterOfPosition(node.getStart(this.source));
    return { line: line + 1, column: character + 1 };
  }

  /** The nearest named function, method or class around a node. */
  symbolOf(node) {
    for (let current = node.parent; current; current = current.parent) {
      if ((ts.isFunctionDeclaration(current) || ts.isMethodDeclaration(current)) && current.name) {
        const own = current.name.getText(this.source);
        const owner = ts.isMethodDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name
          ? `${current.parent.name.text}.` : '';
        return owner + own;
      }
      if (ts.isConstructorDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name) {
        return `${current.parent.name.text}.constructor`;
      }
      if ((ts.isArrowFunction(current) || ts.isFunctionExpression(current)) && current.parent) {
        const holder = current.parent;
        if (ts.isVariableDeclaration(holder) && ts.isIdentifier(holder.name)) return holder.name.text;
        if (ts.isPropertyAssignment(holder) || ts.isPropertyDeclaration(holder)) return holder.name.getText(this.source);
      }
      if (ts.isPropertyDeclaration(current) && ts.isClassLike(current.parent) && current.parent.name) {
        return `${current.parent.name.text}.${current.name.getText(this.source)}`;
      }
      if (ts.isVariableDeclaration(current) && ts.isIdentifier(current.name) && ts.isSourceFile(current.parent?.parent?.parent ?? current)) {
        return current.name.text;
      }
    }
    return '(module)';
  }

  /** A literal the code states, the value of a constant of this file, or the expression. */
  valueOf(node, depth = 0) {
    const expr = unwrap(node);
    if (!expr) return { known: false, text: '' };
    if (ts.isStringLiteralLike(expr)) return { known: true, value: expr.text };
    if (ts.isNumericLiteral(expr)) return { known: true, value: Number(expr.text.replace(/_/g, '')) };
    if (expr.kind === ts.SyntaxKind.NullKeyword) return { known: true, value: null };
    if (ts.isIdentifier(expr) && expr.text === 'undefined') return { known: true, value: null };
    if (ts.isIdentifier(expr) && depth < 4) {
      const init = this.constantInitializer(expr.text);
      if (init) {
        const resolved = this.valueOf(init, depth + 1);
        if (resolved.known) return resolved;
      }
    }
    return { known: false, text: this.textOf(expr) };
  }

  constantInitializer(name) {
    if (!this.constants) {
      this.constants = new Map();
      for (const statement of this.source.statements) {
        if (!ts.isVariableStatement(statement)) continue;
        if (!(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
        for (const declaration of statement.declarationList.declarations) {
          if (ts.isIdentifier(declaration.name) && declaration.initializer) {
            this.constants.set(declaration.name.text, declaration.initializer);
          }
        }
      }
    }
    return this.constants.get(name);
  }

  shown(value) {
    return value.known ? value.value : `\`${value.text}\``;
  }

  optionsOf(node, names) {
    const out = {};
    const expr = node ? unwrap(node) : undefined;
    if (!expr) return out;
    if (!ts.isObjectLiteralExpression(expr)) {
      out.options = `\`${this.textOf(expr)}\``;
      return out;
    }
    for (const property of expr.properties) {
      if (!ts.isPropertyAssignment(property)) continue;
      const key = property.name.getText(this.source);
      if (names.includes(key)) out[key] = this.shown(this.valueOf(property.initializer));
    }
    return out;
  }

  // -------------------------------------------------------------------------

  /** The algorithm and parameters a call into the platform module states. */
  describePlatform(fn, args) {
    const arg = (index) => (args[index] ? this.valueOf(args[index]) : { known: true, value: null });
    const base = fn.replace(/Sync$/, '');
    const parameters = {};
    let algorithm = null;
    switch (base) {
      case 'createHash':
      case 'hash':
      case 'createHmac': {
        const digest = arg(0);
        const name = digest.known ? digestName(digest.value) : `\`${digest.text}\``;
        algorithm = base === 'createHmac' ? `HMAC-${name}` : name;
        if (digest.known) Object.assign(parameters, digestParameters(digest.value));
        break;
      }
      case 'createCipheriv':
      case 'createDecipheriv': {
        const cipher = arg(0);
        if (cipher.known) {
          const parsed = cipherParameters(cipher.value);
          algorithm = parsed.algorithm;
          Object.assign(parameters, parsed.parameters);
        } else {
          algorithm = `\`${cipher.text}\``;
        }
        Object.assign(parameters, this.optionsOf(args[3], ['authTagLength']));
        break;
      }
      case 'createSign':
      case 'createVerify': {
        const name = arg(0);
        algorithm = name.known ? String(name.value) : `\`${name.text}\``;
        break;
      }
      case 'sign':
      case 'verify': {
        const digest = arg(0);
        if (!digest.known) parameters.digest = `\`${digest.text}\``;
        else if (digest.value !== null) parameters.digest = digestName(digest.value);
        break;
      }
      case 'scrypt': {
        algorithm = 'scrypt';
        parameters.keyBytes = this.shown(arg(2));
        Object.assign(parameters, this.optionsOf(args[3], ['N', 'r', 'p', 'cost', 'blockSize', 'parallelization']));
        break;
      }
      case 'pbkdf2': {
        const digest = arg(4);
        algorithm = `PBKDF2-HMAC-${digest.known ? digestName(digest.value) : `\`${digest.text}\``}`;
        parameters.iterations = this.shown(arg(2));
        parameters.keyBytes = this.shown(arg(3));
        break;
      }
      case 'hkdf': {
        const digest = arg(0);
        algorithm = `HKDF-${digest.known ? digestName(digest.value) : `\`${digest.text}\``}`;
        parameters.keyBytes = this.shown(arg(4));
        break;
      }
      case 'argon2': {
        algorithm = String(this.shown(arg(0)));
        Object.assign(parameters, this.optionsOf(args[1], ['memory', 'passes', 'parallelism', 'tagLength']));
        break;
      }
      case 'generateKeyPair':
      case 'generateKey': {
        const type = arg(0);
        algorithm = type.known ? keyTypeName(type.value) : `\`${type.text}\``;
        if (type.known && /^(ed|x)(25519|448)$/i.test(String(type.value))) parameters.curve = keyTypeName(type.value);
        Object.assign(parameters, this.optionsOf(args[1], ['modulusLength', 'namedCurve', 'length']));
        break;
      }
      case 'randomBytes': {
        algorithm = 'platform random generator';
        parameters.bytes = this.shown(arg(0));
        break;
      }
      case 'randomFill':
      case 'randomInt':
      case 'randomUUID':
      case 'getRandomValues':
        algorithm = 'platform random generator';
        break;
      case 'timingSafeEqual':
        algorithm = 'constant-time comparison';
        break;
      case 'createECDH': {
        algorithm = 'ECDH';
        parameters.curve = this.shown(arg(0));
        break;
      }
      case 'publicEncrypt':
      case 'privateDecrypt':
      case 'privateEncrypt':
      case 'publicDecrypt':
        algorithm = 'RSA';
        break;
      default:
        if (fn.startsWith('subtle.')) {
          const index = fn === 'subtle.importKey' || fn === 'subtle.unwrapKey' ? 2 : 0;
          const spec = args[index] ? unwrap(args[index]) : undefined;
          if (spec && ts.isObjectLiteralExpression(spec)) {
            const read = this.optionsOf(spec, ['name', 'hash', 'length', 'namedCurve', 'iterations', 'modulusLength']);
            if (read.name !== undefined) algorithm = String(read.name);
            delete read.name;
            Object.assign(parameters, read);
          } else if (spec) {
            algorithm = String(this.shown(this.valueOf(spec)));
          }
        }
    }
    return { algorithm, parameters };
  }

  /** Every use in this file, in source order. */
  uses() {
    const found = [];
    const add = (node, use) => {
      found.push({ file: this.file, ...this.position(node), symbol: this.symbolOf(node), ...use });
    };
    const aliasDeclarations = this.aliasNodes;

    const platformUse = (node, named, args, form) => {
      const row = own(PLATFORM, named.fn);
      const { algorithm, parameters } = this.describePlatform(named.fn, args);
      add(node, {
        source: 'platform crypto module',
        api: named.fn,
        call: form === 'mention' ? `${named.fn} (named, not called here)` : named.via ? `${named.fn} through ${named.via}` : named.fn,
        operation: row ? row[0] : NOT_CLASSIFIED,
        primitive: row ? row[1] : 'unknown',
        functions: row ? row[2] : ['unknown'],
        algorithm,
        parameters,
      });
    };

    const nobleLoaded = [...this.modules].some((spec) => spec.startsWith(NOBLE_PQ));
    const dependencyTables = Object.entries(DEPENDENCY_CALLS).filter(([name]) =>
      [...this.modules].some((spec) => spec === name || spec.startsWith(`${name}/`)),
    );

    const visit = (node) => {
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const named = this.calleeOf(node);
        if (named) {
          platformUse(node, named, node.arguments ?? [], 'call');
          for (const arg of node.arguments ?? []) visit(arg);
          // A chain such as createHash(..).update(..) is read through its receiver.
          return;
        }
        const callee = unwrap(node.expression);
        const member = callee ? memberName(callee) : null;
        if (callee && member === null && this.packageOf(callee)) this.packageUse(add, node, callee);
        if (member !== null) {
          const receiver = this.textOf(callee.expression);
          if (nobleLoaded && own(NOBLE_METHODS, member)) {
            const algorithm = this.nobleAlgorithm(callee.expression);
            const [operation, functions] = NOBLE_METHODS[member];
            add(node, {
              source: NOBLE_PQ,
              api: `${algorithm ? algorithm.object : 'unknown'}.${member}`,
              call: `${receiver}.${member}`,
              operation,
              primitive: algorithm ? algorithm.primitive : 'unknown',
              functions,
              algorithm: algorithm ? algorithm.name : NOT_CLASSIFIED,
              parameters: algorithm ? { parameterSet: algorithm.name } : {},
              family: 'post-quantum',
            });
          } else if (this.packageOf(callee)) {
            this.packageUse(add, node, callee);
          } else {
            for (const [dependency, table] of dependencyTables) {
              const row = own(table, member);
              if (!row || (row.receiver && !row.receiver.test(receiver))) continue;
              add(node, {
                source: dependency,
                api: member,
                call: `${receiver}.${member}`,
                operation: row.operation,
                primitive: row.primitive,
                functions: row.functions,
                algorithm: row.algorithm,
                parameters: { ...row.parameters },
              });
            }
          }
        }
      } else if (!isFunctionLike(node)) {
        const named = this.functionNamed(node);
        if (named && unwrap(node) === node) {
          const parent = node.parent;
          const isCallee = parent && (ts.isCallExpression(parent) || ts.isNewExpression(parent)) && parent.expression === node;
          const declares = this.declaringAlias(node, aliasDeclarations);
          const isName =
            parent &&
            ((ts.isVariableDeclaration(parent) && parent.name === node) ||
              (ts.isBindingElement(parent)) ||
              ts.isImportSpecifier(parent) ||
              ts.isExportSpecifier(parent) ||
              (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
              (ts.isBinaryExpression(parent) && parent.left === node) ||
              ts.isTypeQueryNode(parent) ||
              ts.isShorthandPropertyAssignment(parent) === false && ts.isPropertyAssignment(parent) && parent.name === node);
          if (!isCallee && !declares && !isName && !this.inType(node)) {
            platformUse(node, named, [], 'mention');
            return;
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return found;
  }

  /** The crypto package a callee expression starts from, or undefined. */
  packageOf(callee) {
    let root = unwrap(callee);
    while (root && (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root) || ts.isCallExpression(root))) {
      root = unwrap(root.expression);
    }
    return root && ts.isIdentifier(root) ? this.packageBindings.get(root.text) : undefined;
  }

  packageUse(add, node, callee) {
    const text = this.textOf(callee);
    const algorithm = this.nobleAlgorithm(callee);
    add(node, {
      source: this.packageOf(callee),
      api: text,
      call: text,
      operation: NOT_CLASSIFIED,
      primitive: 'unknown',
      functions: ['unknown'],
      algorithm: algorithm ? algorithm.name : NOT_CLASSIFIED,
      parameters: {},
    });
  }

  inType(node) {
    for (let current = node.parent; current; current = current.parent) {
      if (ts.isTypeNode(current)) return true;
      if (ts.isStatement(current)) return false;
    }
    return false;
  }

  /** Whether a mention sits in the initializer that makes a name an alias. */
  declaringAlias(node, aliasDeclarations) {
    for (let current = node.parent; current; current = current.parent) {
      if (isFunctionLike(current)) return false;
      if (aliasDeclarations.has(current)) return true;
      if (ts.isVariableDeclaration(current)) return aliasDeclarations.has(current.name) || ts.isObjectBindingPattern(current.name);
      if (ts.isBinaryExpression(current) && current.operatorToken.kind === ts.SyntaxKind.EqualsToken && aliasDeclarations.has(unwrap(current.left))) return true;
      if (ts.isStatement(current)) return false;
    }
    return false;
  }

  /** The @noble/post-quantum algorithm object a receiver expression leads to. */
  nobleAlgorithm(receiver) {
    const read = (text) => {
      const match = NOBLE_ALGORITHM.exec(text);
      if (!match) return null;
      const kinds = { ml_dsa: ['ML-DSA', 'signature'], ml_kem: ['ML-KEM', 'kem'], slh_dsa: ['SLH-DSA', 'signature'] };
      const [label, primitive] = kinds[match[1]];
      return { object: match[0], name: `${label}-${match[2].replace(/_/g, '-').toUpperCase()}`, primitive };
    };
    const text = this.textOf(receiver);
    const direct = read(text);
    if (direct) return direct;
    let root = unwrap(receiver);
    while (root && (ts.isCallExpression(root) || ts.isPropertyAccessExpression(root))) root = unwrap(root.expression);
    if (!root || !ts.isIdentifier(root)) return null;
    let declared = null;
    const visit = (node) => {
      if (declared) return;
      if ((ts.isFunctionDeclaration(node) || ts.isVariableDeclaration(node)) && node.name && ts.isIdentifier(node.name) && node.name.text === root.text) {
        const body = ts.isFunctionDeclaration(node) ? node.body : node.initializer;
        if (body) declared = read(body.getText(this.source).replace(/\/\/.*$/gm, ''));
      }
      ts.forEachChild(node, visit);
    };
    visit(this.source);
    return declared;
  }
}

const DIGESTS = {
  sha1: ['SHA-1', 160], 'sha-1': ['SHA-1', 160], sha224: ['SHA-224', 224], sha256: ['SHA-256', 256],
  'sha-256': ['SHA-256', 256], sha384: ['SHA-384', 384], 'sha-384': ['SHA-384', 384], sha512: ['SHA-512', 512],
  'sha-512': ['SHA-512', 512], md5: ['MD5', 128], 'sha3-256': ['SHA3-256', 256], 'sha3-512': ['SHA3-512', 512],
};

function digestName(value) {
  const known = own(DIGESTS, String(value).toLowerCase());
  return known ? known[0] : String(value);
}

function digestParameters(value) {
  const known = own(DIGESTS, String(value).toLowerCase());
  return known ? { digestBits: known[1] } : {};
}

function cipherParameters(value) {
  const match = /^([a-z0-9]+?)-?(128|192|256)?-([a-z0-9]+)$/i.exec(String(value));
  if (!match) return { algorithm: String(value), parameters: {} };
  const parameters = {};
  if (match[2]) parameters.keyBits = Number(match[2]);
  parameters.mode = match[3].toUpperCase();
  return { algorithm: String(value).toUpperCase(), parameters };
}

function keyTypeName(value) {
  const names = { ed25519: 'Ed25519', ed448: 'Ed448', x25519: 'X25519', x448: 'X448', rsa: 'RSA', 'rsa-pss': 'RSA-PSS', ec: 'EC', dsa: 'DSA', dh: 'DH', hmac: 'HMAC', aes: 'AES' };
  return own(names, String(value).toLowerCase()) ?? String(value);
}

// ---------------------------------------------------------------------------
// The whole program
// ---------------------------------------------------------------------------

function resolveSpecifier(fromFile, spec, scans) {
  const base = path.posix.normalize(path.posix.join(path.posix.dirname(fromFile), spec));
  const stem = base.replace(/\.[cm]?js$/, '');
  for (const candidate of [base, `${stem}.ts`, `${stem}.mts`, `${stem}.mjs`, `${stem}.js`, `${base}/index.ts`]) {
    if (scans.has(candidate)) return scans.get(candidate);
  }
  return undefined;
}

/** The uses of the source under `root`, without the recorded facts. */
export function scan(root = REPO_ROOT) {
  const scans = new Map();
  for (const file of listFiles(root)) {
    scans.set(file, new FileScan(file, fs.readFileSync(path.join(root, file), 'utf8')));
  }
  for (const [file, fileScan] of scans) {
    fileScan.resolveLocal = (spec) => resolveSpecifier(file, spec, scans);
  }
  for (let round = 0; round < 8; round++) {
    let changed = false;
    for (const fileScan of scans.values()) if (fileScan.bindRound()) changed = true;
    if (!changed) break;
  }
  const uses = [];
  for (const fileScan of scans.values()) uses.push(...fileScan.uses());
  return uses.sort((a, b) =>
    a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || a.column - b.column,
  );
}

const POST_QUANTUM = /\b(ML-DSA|ML-KEM|SLH-DSA)\b/;

/** The uses of the source under `root`, each with its recorded facts. */
export function inventory(root = REPO_ROOT) {
  const uses = scan(root);
  const recordsPath = path.join(root, USES_PATH);
  const records = fs.existsSync(recordsPath) ? JSON.parse(fs.readFileSync(recordsPath, 'utf8')) : {};
  const matched = new Set();
  for (const use of uses) {
    const key = `${use.symbol}/${use.api}`;
    const record = records[use.file]?.[key];
    if (record) matched.add(`${use.file} ${key}`);
    use.key = key;
    if (use.algorithm === null) {
      use.algorithm = record?.keyAlgorithm ? record.keyAlgorithm : 'set by the key';
      if (record?.keyAlgorithm) use.parameters = { ...use.parameters, algorithmFrom: 'the key; the call names none' };
    }
    use.protects = record?.protects ?? NOT_RECORDED;
    if (!record) {
      use.namedIn = NOT_RECORDED;
      use.replaceable = NOT_RECORDED;
    } else if (record.namedIn) {
      use.namedIn = `named in ${record.namedIn}`;
      use.replaceable = 'yes';
    } else if (use.operation === 'random') {
      use.namedIn = 'random bytes read the same whichever generator made them';
      use.replaceable = 'yes';
    } else if (use.operation === 'compare') {
      use.namedIn = 'a comparison produces no data';
      use.replaceable = 'yes';
    } else if (record.kept === false) {
      use.namedIn = record.why ?? 'nothing made here is read back after the process ends';
      use.replaceable = 'yes';
    } else {
      use.namedIn = record.why ?? 'the data does not name the algorithm';
      use.replaceable = 'no';
    }
    use.family = record?.family ?? use.family ?? (POST_QUANTUM.test(use.algorithm) ? 'post-quantum' : 'classical only');
  }
  const stale = [];
  for (const [file, byKey] of Object.entries(records)) {
    if (file.startsWith('//')) continue;
    for (const key of Object.keys(byKey)) if (!matched.has(`${file} ${key}`)) stale.push(`${file} ${key}`);
  }
  return { uses, stale };
}

function parametersText(parameters) {
  return Object.entries(parameters)
    .map(([name, value]) => `${name}=${value}`)
    .join(', ');
}

/** The CycloneDX document for a list of uses and a package.json. */
export function buildCbom(uses, manifest) {
  const rootRef = `pkg:npm/${manifest.name}@${manifest.version}`;
  const components = uses.map((use) => {
    const algorithmProperties = {
      primitive: use.primitive,
      executionEnvironment: 'software-plain-ram',
      implementationPlatform: 'generic',
      cryptoFunctions: use.functions,
    };
    const size = use.parameters.keyBits ?? use.parameters.digestBits ?? use.parameters.parameterSet;
    if (size !== undefined) algorithmProperties.parameterSetIdentifier = String(size);
    const curve = use.parameters.curve ?? use.parameters.namedCurve;
    if (curve !== undefined) algorithmProperties.curve = String(curve);
    if (use.parameters.mode !== undefined) {
      const mode = String(use.parameters.mode).toLowerCase();
      algorithmProperties.mode = ['cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr'].includes(mode) ? mode : 'other';
      if (mode === 'gcm' || mode === 'ccm') algorithmProperties.primitive = 'ae';
    }
    const properties = [
      { name: 'secretless:operation', value: use.operation },
      { name: 'secretless:source', value: use.source },
      { name: 'secretless:parameters', value: parametersText(use.parameters) },
      { name: 'secretless:protects', value: use.protects },
      { name: 'secretless:kind', value: use.family },
      { name: 'secretless:algorithm-named-in', value: use.namedIn },
      { name: 'secretless:replaceable', value: use.replaceable },
    ];
    return {
      type: 'cryptographic-asset',
      'bom-ref': `crypto:${use.file}:${use.line}:${use.column}`,
      name: use.algorithm,
      cryptoProperties: { assetType: 'algorithm', algorithmProperties },
      evidence: {
        occurrences: [
          { location: use.file, line: use.line, offset: use.column, symbol: use.symbol, additionalContext: use.call },
        ],
      },
      properties,
    };
  });
  return {
    $schema: `http://cyclonedx.org/schema/bom-${SPEC_VERSION}.schema.json`,
    bomFormat: 'CycloneDX',
    specVersion: SPEC_VERSION,
    version: 1,
    metadata: {
      component: { type: 'application', 'bom-ref': rootRef, name: manifest.name, version: manifest.version, purl: rootRef },
    },
    components,
    dependencies: [{ ref: rootRef, dependsOn: components.map((component) => component['bom-ref']) }],
  };
}

function cell(text) {
  return String(text).replace(/\|/g, '\\|').replace(/\s+/g, ' ');
}

/** The table for a reader, made from the same uses as the CycloneDX document. */
export function buildTable(uses) {
  const count = (family) => uses.filter((use) => use.family === family).length;
  const lines = [
    '# Cryptography inventory',
    '',
    '<!-- Generated by scripts/generate-cbom.mjs. Do not edit: run `node scripts/generate-cbom.mjs`. -->',
    '',
    'This page lists every place the code of secretless-ai signs, verifies, encrypts, decrypts,',
    'hashes, derives a key, makes random bytes, reads a key or compares in constant time, through the',
    'platform crypto module or a crypto dependency. It is written by `node scripts/generate-cbom.mjs`,',
    'which reads the source, and `npm test` fails when the page or the list behind it is out of date.',
    'The same list, in CycloneDX form with cryptographic properties, is',
    '[`cbom.cdx.json`](../cbom.cdx.json) at the root of the repository.',
    '',
    'The page states what this code calls. It makes no statement about the strength of an algorithm or',
    'about any standard or regulation.',
    '',
    '## How to read the table',
    '',
    '- **Where**: the file and line of the call, and the function it sits in.',
    '- **Operation** and **Algorithm and parameters**: read from the call. A value in backticks is an',
    '  expression the code computes at run time. `algorithmFrom=the key` means the call names no',
    '  algorithm and the key decides it. For a call into a dependency, the algorithm is the one the type',
    "  declarations of the dependency name; the dependency's own code is not read.",
    '- **Protects**: what the result is used for.',
    '- **Kind**: `classical only`, `post-quantum`, or `hybrid` when a classical and a post-quantum',
    '  algorithm are used together over the same data.',
    '- **Replaceable**: `yes` when the data the call produces names the algorithm, so a reader of old',
    '  data can tell which algorithm made it, or when nothing the call makes is read back later.',
    '  `no` when stored or sent data depends on the algorithm and does not name it. The reason is in',
    '  the same cell.',
    '',
    'Protects and Replaceable are recorded by hand in `scripts/crypto-uses.json`, one record for each',
    'function that holds a call, because they are facts about the data and not about the call. A call',
    'with no record shows `not recorded`, and `npm test` fails on it.',
    '',
    `## The ${uses.length} uses`,
    '',
    `${count('classical only')} classical only, ${count('post-quantum')} post-quantum, ${count('hybrid')} hybrid. ` +
      `${uses.filter((use) => use.replaceable === 'yes').length} replaceable, ` +
      `${uses.filter((use) => use.replaceable === 'no').length} not.`,
    '',
    '| Where | Operation | Algorithm and parameters | Protects | Kind | Replaceable |',
    '| --- | --- | --- | --- | --- | --- |',
  ];
  for (const use of uses) {
    const parameters = parametersText(use.parameters);
    const where = `\`${use.file}:${use.line}\` in \`${use.symbol}\``;
    const algorithm = `${use.algorithm}${parameters ? ` (${parameters})` : ''}; called as \`${use.call}\``;
    const replaceable = use.replaceable === NOT_RECORDED ? NOT_RECORDED : `${use.replaceable}: ${use.namedIn}`;
    lines.push(
      `| ${cell(where)} | ${cell(use.operation)} | ${cell(algorithm)} | ${cell(use.protects)} | ${cell(use.family)} | ${cell(replaceable)} |`,
    );
  }
  lines.push('');
  return lines.join('\n');
}

/** The bytes of both files for the source under `root`. */
export function generate(root = REPO_ROOT) {
  const { uses, stale } = inventory(root);
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  return {
    uses,
    stale,
    files: {
      [CBOM_PATH]: `${JSON.stringify(buildCbom(uses, manifest), null, 2)}\n`,
      [TABLE_PATH]: buildTable(uses),
    },
  };
}

function main(argv) {
  const rootFlag = argv.indexOf('--root');
  const root = rootFlag >= 0 ? path.resolve(argv[rootFlag + 1] ?? '') : REPO_ROOT;
  const { uses, stale, files } = generate(root);
  if (argv.includes('--json')) {
    process.stdout.write(`${JSON.stringify(uses, null, 2)}\n`);
    return 0;
  }
  if (stale.length > 0) {
    process.stderr.write(
      `${USES_PATH} holds records that match no cryptographic use in the source:\n` +
        stale.map((entry) => `  ${entry}\n`).join('') +
        'Remove each, or rename it to the function that now holds the call.\n',
    );
    return 2;
  }
  if (argv.includes('--check')) {
    let failed = false;
    for (const [name, expected] of Object.entries(files)) {
      const target = path.join(root, name);
      const committed = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null;
      if (committed === expected) continue;
      failed = true;
      process.stderr.write(`${name} is ${committed === null ? 'missing' : 'out of date'}.\n`);
    }
    if (failed) {
      const cbomPath = path.join(root, CBOM_PATH);
      let listed = new Set();
      try {
        listed = new Set(JSON.parse(fs.readFileSync(cbomPath, 'utf8')).components.map((c) => c['bom-ref']));
      } catch {
        // A missing or unreadable file lists nothing; every use is then reported.
      }
      const current = new Set(uses.map((use) => `crypto:${use.file}:${use.line}:${use.column}`));
      for (const use of uses) {
        if (!listed.has(`crypto:${use.file}:${use.line}:${use.column}`)) {
          process.stderr.write(`  not in the inventory: ${use.file}:${use.line} ${use.operation}, ${use.algorithm} (${use.call})\n`);
        }
      }
      for (const ref of listed) {
        if (!current.has(ref)) process.stderr.write(`  no longer in the source: ${String(ref).replace(/^crypto:/, '')}\n`);
      }
      process.stderr.write(`Run: ${REGENERATE_COMMAND}\n`);
      return 1;
    }
    return 0;
  }
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), content);
  }
  const unrecorded = uses.filter((use) => use.protects === NOT_RECORDED);
  process.stdout.write(`Wrote ${CBOM_PATH} and ${TABLE_PATH}: ${uses.length} cryptographic uses.\n`);
  for (const use of unrecorded) {
    process.stdout.write(`  no record in ${USES_PATH}: "${use.file}" -> "${use.key}" (line ${use.line})\n`);
  }
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
