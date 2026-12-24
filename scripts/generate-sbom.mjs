#!/usr/bin/env node

/**
 * generate-sbom.mjs — writes src/sbom.cdx.json, the CycloneDX list of the
 * packages a user who installs secretless-ai receives.
 *
 * Usage: node scripts/generate-sbom.mjs           write src/sbom.cdx.json
 *        node scripts/generate-sbom.mjs --check   write nothing; exit 1 when
 *                                                 the committed file differs
 *
 * The list is read from package.json and package-lock.json alone: the package
 * itself is `metadata.component`, and every lockfile entry that is not
 * development-only is one component, with its name, version, purl and the
 * lockfile's integrity as a hash. An entry marked `optional` or `devOptional`
 * is listed with scope `optional`: npm installs it for a user unless the
 * platform or `--omit=optional` leaves it out.
 *
 * The same input gives the same bytes: no timestamp, no serial number, no
 * network, and components in the order of their purl.
 *
 * The file sits in src/ because the archive ships dist/ only (`files` in
 * package.json). tsconfig.json includes it, so `npm run build` emits it as
 * dist/sbom.cdx.json, and src/sbom-listed.test.ts fails when it is stale or
 * missing from the archive.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Where the list is committed, relative to the root of the repository. */
export const SBOM_PATH = 'src/sbom.cdx.json';

/** The command that writes the list again, printed when `--check` fails. */
export const REGENERATE_COMMAND = 'node scripts/generate-sbom.mjs';

const SPEC_VERSION = '1.5';

/** CycloneDX names for the digests a lockfile `integrity` can carry. */
const HASH_ALGORITHMS = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };

/**
 * The package URL of an npm package. The `@` of a scope is written `%40`, as
 * the purl specification requires: `pkg:npm/%40scope/name@1.0.0`.
 */
export function purlOf(name, version) {
  const encoded = name
    .split('/')
    .map((part) => encodeURIComponent(part))
    .join('/');
  return `pkg:npm/${encoded}@${version}`;
}

/**
 * A lockfile `integrity` value as CycloneDX hashes: each `alg-base64` digest
 * becomes the algorithm's CycloneDX name and the digest in hexadecimal. A
 * digest of an algorithm CycloneDX has no name for is left out.
 */
export function hashesOf(integrity) {
  if (typeof integrity !== 'string') return [];
  const hashes = [];
  for (const digest of integrity.split(/\s+/)) {
    const match = /^([a-z0-9]+)-([A-Za-z0-9+/]+=*)(?:\?.*)?$/.exec(digest);
    if (!match) continue;
    const alg = HASH_ALGORITHMS[match[1]];
    if (!alg) continue;
    hashes.push({ alg, content: Buffer.from(match[2], 'base64').toString('hex') });
  }
  return hashes;
}

/** The package name of a lockfile entry: its `name` when aliased, else the path after the last node_modules/. */
function nameOf(location, entry) {
  if (typeof entry.name === 'string') return entry.name;
  const marker = 'node_modules/';
  return location.slice(location.lastIndexOf(marker) + marker.length);
}

/**
 * The CycloneDX document for a package.json and its package-lock.json, both
 * already parsed.
 */
export function buildSbom(manifest, lock) {
  if (!lock || typeof lock.packages !== 'object' || lock.packages === null) {
    throw new Error('package-lock.json has no `packages` map (lockfileVersion 2 or later is required)');
  }
  const root = lock.packages[''];
  if (!root || root.name !== manifest.name || root.version !== manifest.version) {
    throw new Error(
      `package-lock.json is for ${root?.name}@${root?.version}, package.json is ${manifest.name}@${manifest.version}`,
    );
  }

  const byPurl = new Map();
  for (const [location, entry] of Object.entries(lock.packages)) {
    // The root is metadata.component. A development-only entry never reaches
    // a user, and a link is a workspace of this repository, not a package
    // npm fetches.
    if (location === '' || entry.dev === true || entry.link === true) continue;
    if (!location.includes('node_modules/')) continue;
    const name = nameOf(location, entry);
    const purl = purlOf(name, entry.version);
    const optional = entry.optional === true || entry.devOptional === true;
    const listed = byPurl.get(purl);
    if (listed) {
      // The same version installed at two paths is one component; it is
      // required when any copy is.
      if (!optional) listed.scope = 'required';
      continue;
    }
    const component = {
      type: 'library',
      'bom-ref': purl,
      name,
      version: entry.version,
      scope: optional ? 'optional' : 'required',
      purl,
    };
    const hashes = hashesOf(entry.integrity);
    if (hashes.length > 0) component.hashes = hashes;
    byPurl.set(purl, component);
  }

  const components = [...byPurl.values()].sort((a, b) =>
    a.purl < b.purl ? -1 : a.purl > b.purl ? 1 : 0,
  );
  const rootPurl = purlOf(manifest.name, manifest.version);
  return {
    $schema: `http://cyclonedx.org/schema/bom-${SPEC_VERSION}.schema.json`,
    bomFormat: 'CycloneDX',
    specVersion: SPEC_VERSION,
    version: 1,
    metadata: {
      component: {
        type: 'application',
        'bom-ref': rootPurl,
        name: manifest.name,
        version: manifest.version,
        purl: rootPurl,
      },
    },
    components,
  };
}

/** The bytes of the list for the package.json and package-lock.json in `root`. */
export function generate(root = REPO_ROOT) {
  const read = (name) => JSON.parse(fs.readFileSync(path.join(root, name), 'utf8'));
  return `${JSON.stringify(buildSbom(read('package.json'), read('package-lock.json')), null, 4)}\n`;
}

function main(argv) {
  const unknown = argv.filter((arg) => arg !== '--check');
  if (unknown.length > 0) {
    console.error(`generate-sbom: unknown argument ${unknown[0]}`);
    console.error(`usage: ${REGENERATE_COMMAND} [--check]`);
    return 2;
  }
  const expected = generate();
  const target = path.join(REPO_ROOT, SBOM_PATH);
  if (!argv.includes('--check')) {
    fs.writeFileSync(target, expected);
    console.log(`wrote ${SBOM_PATH}: ${JSON.parse(expected).components.length} components`);
    return 0;
  }
  let committed = null;
  try {
    committed = fs.readFileSync(target, 'utf8');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  if (committed === expected) {
    console.log(`${SBOM_PATH} matches package.json and package-lock.json`);
    return 0;
  }
  console.error(
    committed === null
      ? `${SBOM_PATH} is missing.`
      : `${SBOM_PATH} differs from what package.json and package-lock.json give.`,
  );
  console.error(`Regenerate it and commit the result: ${REGENERATE_COMMAND}`);
  return 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
