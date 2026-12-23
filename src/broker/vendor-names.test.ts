/**
 * A vendor's name appears only in that vendor's adapter (AAP Principle 4).
 *
 * For each adapter name in EXCHANGE_ADAPTERS, no source file of the broker outside
 * `cpi/adapters/` (the adapters) and `cpi/vendor/` (vendored conformance material) contains
 * it, in any case. Test files are left out: they exercise the adapters by name. The search is
 * kept to `src/broker/`, and to the deprecated alias lines of the package entry.
 */

import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { EXCHANGE_ADAPTERS } from './cpi/adapters';

const BROKER_DIR = __dirname;
const EXCLUDED_DIRS = [path.join(BROKER_DIR, 'cpi', 'adapters'), path.join(BROKER_DIR, 'cpi', 'vendor')];

/** Every non-test `.ts` file under `dir`, outside the excluded directories. */
function sourceFiles(dir: string): string[] {
  const files: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!EXCLUDED_DIRS.includes(full)) files.push(...sourceFiles(full));
    } else if (entry.name.endsWith('.ts') && !/\.test\.ts$/.test(entry.name)) {
      files.push(full);
    }
  }
  return files;
}

/** The lines of `file` that contain `name`, in any case, as `<path>:<line>`. */
function linesNaming(file: string, name: string): Array<{ where: string; text: string }> {
  const needle = name.toLowerCase();
  return fs
    .readFileSync(file, 'utf-8')
    .split('\n')
    .map((text, i) => ({ where: `${path.relative(BROKER_DIR, file)}:${i + 1}`, text: text.trim() }))
    .filter((line) => line.text.toLowerCase().includes(needle));
}

describe('vendor names stay in their adapter', () => {
  const names = [...EXCHANGE_ADAPTERS.keys()];

  it('has adapters to look for, and finds source files to look in', () => {
    expect(names.length).toBeGreaterThan(0);
    const files = sourceFiles(BROKER_DIR);
    expect(files).toContain(path.join(BROKER_DIR, 'grant-config.ts'));
    expect(files).toContain(path.join(BROKER_DIR, 'cpi', 'exchange.ts'));
    expect(files.some((f) => f.startsWith(EXCLUDED_DIRS[0]))).toBe(false);
  });

  it.each(names)('no broker source file outside cpi/adapters/ names "%s"', (name) => {
    const found = sourceFiles(BROKER_DIR).flatMap((file) => linesNaming(file, name).map((l) => l.where));
    expect(found).toEqual([]);
  });

  it.each(names)('the package entry names "%s" only on its deprecated alias lines', (name) => {
    const entry = path.resolve(BROKER_DIR, '..', 'index.ts');
    const found = linesNaming(entry, name).map((l) => l.text);
    const aliasLines = [
      'createOktaExchangeProvider as adapterFactory,',
      'type OktaAdapterOptions as AdapterFactoryOptions,',
      "} from './broker/cpi/adapters/okta';",
      'export const createOktaExchangeProvider = adapterFactory;',
      'export type OktaAdapterOptions = AdapterFactoryOptions;',
    ].filter((line) => line.toLowerCase().includes(name.toLowerCase()));
    expect(found).toEqual(aliasLines);

    // Each export of the alias is marked deprecated on the line above it.
    const lines = fs.readFileSync(entry, 'utf-8').split('\n');
    lines.forEach((line, i) => {
      if (/^export\b/.test(line) && line.toLowerCase().includes(name.toLowerCase())) {
        expect(lines[i - 1]).toContain('@deprecated');
      }
    });
  });
});
