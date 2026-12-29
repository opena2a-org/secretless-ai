import { describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';

/**
 * The npm archive ships a CycloneDX list of the package's dependencies, and
 * docs/install.md tells a user where it is. This test holds the page to the
 * archive: the file is found in what `npm pack` says it would publish, by its
 * content and not by a name written here, and the test fails when
 *
 *   1. the page does not name that file by its path inside the package;
 *   2. the page names a CycloneDX file the package does not ship.
 *
 * What the list holds, and that the archive includes it, is the subject of
 * sbom-listed.test.ts.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/install.md';

const { name: PACKAGE } = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')) as { name: string };

/** The paths, inside the package, of every file `npm pack` would publish. */
function publishedFiles(): string[] {
  const run = spawnSync('npm', ['pack', '--dry-run', '--json'], {
    cwd: REPO_ROOT,
    encoding: 'utf-8',
    shell: process.platform === 'win32',
    maxBuffer: 64 * 1024 * 1024,
  });
  expect(run.status, run.stderr).toBe(0);
  const [packed] = JSON.parse(run.stdout) as { files: { path: string }[] }[];
  return packed.files.map((file) => file.path);
}

/** Whether a published file is a CycloneDX document: JSON that declares the format. */
function isCycloneDx(file: string): boolean {
  if (!file.endsWith('.json')) return false;
  const document = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8')) as { bomFormat?: unknown } | null;
  return document?.bomFormat === 'CycloneDX';
}

/**
 * The CycloneDX files a page names, each as a path inside the package: what
 * comes before the package's own directory, as in
 * `node_modules/<package>/dist/x.json`, is left out. A JSON or XML file is
 * taken for one when its name holds `cdx`, `bom` or `cyclonedx`.
 */
function cycloneDxNamed(text: string): string[] {
  const files = text.replace(/<!--[\s\S]*?-->/g, '').match(/[\w@%+./-]+\.(?:json|xml)\b/gi) ?? [];
  return files
    .filter((file) => /cdx|bom|cyclonedx/i.test(path.posix.basename(file)))
    .map((file) => {
      const root = file.lastIndexOf(`/${PACKAGE}/`);
      return root === -1 ? file.replace(/^\.\//, '') : file.slice(root + PACKAGE.length + 2);
    });
}

/** What is wrong with the CycloneDX files `text` names, given the ones the package ships. */
function problems(text: string, shipped: string[]): string[] {
  const named = new Set(cycloneDxNamed(text));
  return [
    ...shipped.filter((file) => !named.has(file)).map((file) => `${PAGE} does not name ${file}, which the package ships`),
    ...[...named].filter((file) => !shipped.includes(file)).map((file) => `${PAGE} names ${file}, which the package does not ship`),
  ];
}

describe('docs/install.md names the CycloneDX list the package ships', () => {
  const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');

  it('names each CycloneDX file of the archive by its path, and no other', () => {
    const shipped = publishedFiles().filter(isCycloneDx);
    // Guards the comparison against passing because nothing was found.
    expect(shipped, 'the package ships no CycloneDX file: run `npm run build` first').not.toEqual([]);
    expect(problems(page, shipped)).toEqual([]);
  });
});

describe('comparing a page with the files the package ships', () => {
  const shipped = ['dist/list.cdx.json'];
  const missing = `${PAGE} does not name dist/list.cdx.json, which the package ships`;
  const extra = (file: string): string => `${PAGE} names ${file}, which the package does not ship`;

  it('passes on the path inside the package, alone or after the directory of an install', () => {
    expect(problems('The list is `dist/list.cdx.json`.', shipped)).toEqual([]);
    expect(problems(`Run \`tail "$(npm root -g)/${PACKAGE}/dist/list.cdx.json"\`.`, shipped)).toEqual([]);
    expect(problems(`See node_modules/${PACKAGE}/dist/list.cdx.json.`, shipped)).toEqual([]);
  });

  it('fails when the page does not name the file, or gives its name without the path', () => {
    expect(problems('Read `package.json`.', shipped)).toEqual([missing]);
    expect(problems('<!-- dist/list.cdx.json -->', shipped)).toEqual([missing]);
    expect(problems('The list is `list.cdx.json`.', shipped)).toEqual([missing, extra('list.cdx.json')]);
  });

  it('fails on a CycloneDX file the package does not ship, beside the one it does', () => {
    for (const other of ['dist/old.cdx.json', 'src/list.cdx.json', 'dist/bom.xml', 'dist/sbom.json']) {
      expect(problems(`\`dist/list.cdx.json\` and \`${other}\``, shipped)).toEqual([extra(other)]);
    }
  });
});
