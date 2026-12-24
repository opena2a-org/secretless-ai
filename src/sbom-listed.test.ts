import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * The npm archive carries a CycloneDX list of the packages a user who installs
 * secretless-ai receives. scripts/generate-sbom.mjs writes it to
 * src/sbom.cdx.json from package.json and package-lock.json, and the build
 * emits it into dist/, the one directory `files` in package.json ships.
 *
 * These tests hold the list to three things: the committed file is a
 * CycloneDX document that names every lockfile entry that is not
 * development-only, the generator's `--check` agrees with it (so a lockfile
 * or version change that is not followed by a regeneration fails here, with
 * the command to run), and the archive `npm pack` would build includes it.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const SBOM_PATH = 'src/sbom.cdx.json';
const GENERATOR = 'scripts/generate-sbom.mjs';
const REGENERATE_COMMAND = `node ${GENERATOR}`;

interface Hash {
  alg: string;
  content: string;
}

interface Component {
  type: string;
  'bom-ref': string;
  name: string;
  version: string;
  scope?: string;
  purl: string;
  hashes?: Hash[];
}

interface Bom {
  bomFormat: string;
  specVersion: string;
  version: number;
  serialNumber?: string;
  metadata: { timestamp?: string; component: Component };
  components: Component[];
}

interface LockEntry {
  name?: string;
  version: string;
  integrity?: string;
  dev?: boolean;
  link?: boolean;
}

function readJson<T>(root: string, name: string): T {
  return JSON.parse(fs.readFileSync(path.join(root, name), 'utf-8')) as T;
}

/** The purl of an npm package, with the `@` of a scope written `%40`. */
function purlOf(name: string, version: string): string {
  return `pkg:npm/${name.replace(/^@/, '%40')}@${version}`;
}

/** The lockfile entries a user receives, by purl: every entry that is not the root and not development-only. */
function shippedLockEntries(root: string): Map<string, LockEntry & { name: string }> {
  const lock = readJson<{ packages: Record<string, LockEntry> }>(root, 'package-lock.json');
  const shipped = new Map<string, LockEntry & { name: string }>();
  for (const [location, entry] of Object.entries(lock.packages)) {
    if (location === '' || entry.dev === true || entry.link === true) continue;
    const name = entry.name ?? location.slice(location.lastIndexOf('node_modules/') + 'node_modules/'.length);
    shipped.set(purlOf(name, entry.version), { ...entry, name });
  }
  return shipped;
}

function runGenerator(root: string, args: string[]) {
  return spawnSync(process.execPath, [path.join(root, GENERATOR), ...args], {
    cwd: root,
    encoding: 'utf-8',
  });
}

const scratchDirs: string[] = [];

afterAll(() => {
  for (const dir of scratchDirs) fs.rmSync(dir, { recursive: true, force: true });
});

/**
 * A copy of what the generator reads and writes, in a directory of its own,
 * so a test can change the inputs without touching the repository.
 */
function scratchCopy(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-sbom-'));
  scratchDirs.push(root);
  for (const name of [GENERATOR, 'package.json', 'package-lock.json', SBOM_PATH]) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.copyFileSync(path.join(REPO_ROOT, name), path.join(root, name));
  }
  return root;
}

function rewriteJson(root: string, name: string, change: (value: any) => void): void {
  const value = readJson<any>(root, name);
  change(value);
  fs.writeFileSync(path.join(root, name), `${JSON.stringify(value, null, 2)}\n`);
}

describe('the committed list of dependencies is a CycloneDX document', () => {
  const bom = readJson<Bom>(REPO_ROOT, SBOM_PATH);
  const manifest = readJson<{ name: string; version: string }>(REPO_ROOT, 'package.json');

  it('declares the format, a spec version and version 1', () => {
    expect(bom.bomFormat).toBe('CycloneDX');
    expect(bom.specVersion).toMatch(/^1\.\d+$/);
    expect(bom.version).toBe(1);
  });

  it('carries no timestamp and no serial number, so the same input gives the same bytes', () => {
    expect(bom.serialNumber).toBeUndefined();
    expect(bom.metadata.timestamp).toBeUndefined();
  });

  it('names this package and its version as metadata.component', () => {
    expect(bom.metadata.component.name).toBe(manifest.name);
    expect(bom.metadata.component.version).toBe(manifest.version);
    expect(bom.metadata.component.purl).toBe(purlOf(manifest.name, manifest.version));
  });

  it('lists each lockfile entry that is not development-only, once, and nothing else', () => {
    const shipped = shippedLockEntries(REPO_ROOT);
    expect(shipped.size).toBeGreaterThan(0);
    const listed = bom.components.map((component) => component.purl);
    expect(new Set(listed).size, 'a component is listed twice').toBe(listed.length);
    expect([...listed].sort()).toEqual([...shipped.keys()].sort());
  });

  it('gives each component its name, version, purl and the lockfile integrity as a hash', () => {
    const shipped = shippedLockEntries(REPO_ROOT);
    for (const component of bom.components) {
      const entry = shipped.get(component.purl);
      expect(entry, `${component.purl} is not in package-lock.json`).toBeDefined();
      expect(component.name).toBe(entry!.name);
      expect(component.version).toBe(entry!.version);
      expect(component.purl).toBe(purlOf(component.name, component.version));
      if (entry!.integrity === undefined) {
        expect(component.hashes).toBeUndefined();
        continue;
      }
      // The lockfile writes `sha512-<base64>`; CycloneDX takes the digest in hexadecimal.
      const [algorithm, digest] = entry!.integrity.split('-');
      expect(algorithm, `${component.purl} integrity`).toBe('sha512');
      expect(component.hashes).toEqual([
        { alg: 'SHA-512', content: Buffer.from(digest, 'base64').toString('hex') },
      ]);
    }
  });

  it('lists no development-only package', () => {
    const lock = readJson<{ packages: Record<string, LockEntry> }>(REPO_ROOT, 'package-lock.json');
    const names = new Set(bom.components.map((component) => component.name));
    for (const name of ['vitest', 'typescript', 'hackmyagent', '@types/node']) {
      expect(lock.packages[`node_modules/${name}`]?.dev, `${name} is development-only`).toBe(true);
      expect(names.has(name), `${name} is listed`).toBe(false);
    }
  });
});

describe('generate-sbom.mjs --check', () => {
  it('passes on the committed file', () => {
    const run = runGenerator(REPO_ROOT, ['--check']);
    expect(run.status, `${run.stderr}\nRun: ${REGENERATE_COMMAND}`).toBe(0);
  });

  it('writes the committed bytes again from the same input', () => {
    const root = scratchCopy();
    fs.rmSync(path.join(root, SBOM_PATH));
    expect(runGenerator(root, []).status).toBe(0);
    expect(fs.readFileSync(path.join(root, SBOM_PATH), 'utf-8')).toBe(
      fs.readFileSync(path.join(REPO_ROOT, SBOM_PATH), 'utf-8'),
    );
  });

  it('exits 1 after a version change, names the command and writes nothing', () => {
    const root = scratchCopy();
    const bumped = '999.0.0';
    rewriteJson(root, 'package.json', (manifest) => {
      manifest.version = bumped;
    });
    rewriteJson(root, 'package-lock.json', (lock) => {
      lock.version = bumped;
      lock.packages[''].version = bumped;
    });
    const before = fs.readFileSync(path.join(root, SBOM_PATH), 'utf-8');
    const run = runGenerator(root, ['--check']);
    expect(run.status).toBe(1);
    expect(run.stderr).toContain(REGENERATE_COMMAND);
    expect(fs.readFileSync(path.join(root, SBOM_PATH), 'utf-8')).toBe(before);

    // The command it names brings the file back in step.
    expect(runGenerator(root, []).status).toBe(0);
    expect(runGenerator(root, ['--check']).status).toBe(0);
    expect(readJson<Bom>(root, SBOM_PATH).metadata.component.version).toBe(bumped);
  });

  it('exits 1 after a lockfile change to a shipped dependency', () => {
    const root = scratchCopy();
    const [first] = shippedLockEntries(root).values();
    rewriteJson(root, 'package-lock.json', (lock) => {
      lock.packages[`node_modules/${first.name}`].version = '999.0.0';
    });
    const run = runGenerator(root, ['--check']);
    expect(run.status).toBe(1);
    expect(run.stderr).toContain(REGENERATE_COMMAND);
  });

  it('passes after a change to a development-only lockfile entry', () => {
    const root = scratchCopy();
    rewriteJson(root, 'package-lock.json', (lock) => {
      lock.packages['node_modules/vitest'].version = '999.0.0';
    });
    expect(runGenerator(root, ['--check']).status).toBe(0);
  });

  it('exits 1 and names the command when the file is missing', () => {
    const root = scratchCopy();
    fs.rmSync(path.join(root, SBOM_PATH));
    const run = runGenerator(root, ['--check']);
    expect(run.status).toBe(1);
    expect(run.stderr).toContain(REGENERATE_COMMAND);
    expect(fs.existsSync(path.join(root, SBOM_PATH))).toBe(false);
  });
});

describe('the npm archive includes the list', () => {
  it('npm pack --dry-run --json lists dist/sbom.cdx.json', () => {
    const run = spawnSync('npm', ['pack', '--dry-run', '--json'], {
      cwd: REPO_ROOT,
      encoding: 'utf-8',
      shell: process.platform === 'win32',
      maxBuffer: 64 * 1024 * 1024,
    });
    expect(run.status, run.stderr).toBe(0);
    const [packed] = JSON.parse(run.stdout) as { files: { path: string }[] }[];
    const entries = packed.files.map((file) => file.path);
    expect(entries.filter((entry) => /(^|\/)sbom\.cdx\.json$/.test(entry))).toEqual([
      'dist/sbom.cdx.json',
    ]);
  });

  it('the build output holds the same document as the committed file', () => {
    expect(readJson<Bom>(REPO_ROOT, 'dist/sbom.cdx.json')).toEqual(readJson<Bom>(REPO_ROOT, SBOM_PATH));
  });
});
