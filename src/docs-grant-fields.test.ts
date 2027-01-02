import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadGrantConfig } from './broker/grant-config';
import { GrantPolicy } from './broker/grant-policy';
import { parseJsonRefusingDuplicates } from './broker/strict-json';
import { fencedBlocks } from './docs-pages.test-support';

/**
 * The pages under docs/use-cases/ against the code that reads a grant.
 *
 * An operator writes a grant as a binding of the grant file. src/grant/ reads the
 * reference that names it (`grant://name`) and carries no other field; the fields
 * are read by `GrantPolicy` (src/broker/grant-policy.ts), reached through
 * `loadGrantConfig`. This test holds that:
 *
 *   1. every field a binding, its `match` or its `resolve` may carry is written on
 *      a page about grants, as code. The names are the ones `GrantPolicy` lists
 *      when it refuses an unknown field, so there is no second list here;
 *   2. every example grant of those pages loads. A whole grant file is loaded as
 *      printed, and a binding or a part of a file inside a file this build
 *      accepts. Only the issuer's public key, a placeholder on the pages, and the
 *      place of the signing key are filled in, and both are made for the run.
 */

const ROOT = path.join(__dirname, '..');
const PAGES_DIR = path.join(ROOT, 'docs', 'use-cases');

type Json = Record<string, unknown>;
interface Page { name: string; text: string }

const PAGES: Page[] = fs
  .readdirSync(PAGES_DIR)
  .filter((name) => name.endsWith('.md'))
  .sort()
  .map((name) => ({ name, text: fs.readFileSync(path.join(PAGES_DIR, name), 'utf-8') }));

const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

/** A field of a grant: its name, and the clause that holds it (empty for the binding itself). */
interface Field { clause: string; name: string }
const label = (f: Field): string => (f.clause === '' ? f.name : `${f.clause}.${f.name}`);

/** The parts of a binding that hold fields, by the name of the set each is checked with in grant-policy.ts. */
const CLAUSES: Record<string, string> = {
  KNOWN_BINDING_KEYS: '',
  KNOWN_MATCH_KEYS: 'match',
  KNOWN_RESOLVE_KEYS: 'resolve',
  KNOWN_GUARD_KEYS: 'guard',
};

/** The fields one clause may carry, as `GrantPolicy` lists them when it refuses one it does not know. */
function fieldsOf(clause: string): Field[] {
  const unknown = { 'not-a-field': true };
  const binding = {
    grant: 'grant://orders-db',
    match: { trustClass: 'orders:read' },
    resolve: {},
    ...(clause === '' ? unknown : { [clause]: unknown }),
  };
  let message = '';
  try {
    new GrantPolicy([binding]);
  } catch (err) {
    message = (err as Error).message;
  }
  const listed = /unknown field "not-a-field".*?It may carry: ([A-Za-z, ]+)\./.exec(message);
  if (!listed) throw new Error(`GrantPolicy did not list the fields of ${clause || 'a binding'}: ${message}`);
  return listed[1].split(', ').map((name) => ({ clause, name }));
}

const FIELDS: Field[] = Object.values(CLAUSES).flatMap(fieldsOf);

/**
 * True when `text` writes the field as code: a code span that is the name, alone or
 * after its clause (`standIn`, `match.oasbLevel`), or the name as a JSON member in a
 * span or a `json` block. A word of the prose does not count, and neither does a
 * name inside a longer span, such as a refusal that suggests a spelling.
 */
function writes(text: string, field: Field): boolean {
  const member = new RegExp(`"${field.name}"\\s*:`);
  const { lines, blocks } = fencedBlocks(text);
  const fenced = new Set<number>();
  for (const block of blocks) {
    for (let i = block.start; i <= block.start + block.body.length + 1; i++) fenced.add(i);
    if (block.language === 'json' && member.test(block.body.join('\n'))) return true;
  }
  const whole = new Set([field.name, `"${field.name}"`, label(field)]);
  return lines.some((line, i) =>
    !fenced.has(i) && [...line.matchAll(/`([^`]+)`/g)].some(([, span]) => whole.has(span) || member.test(span)));
}

/** The fields no page about grants writes. A page that names no `grant://` uses such a word for something else. */
function missingFrom(pages: Page[]): string[] {
  const about = pages.filter((page) => page.text.includes('grant://'));
  return FIELDS.filter((field) => !about.some((page) => writes(page.text, field))).map(label);
}

/** An example of a page: a grant file, some of its sections, or one binding. */
interface Example { page: Page; line: number; value: Json }

/**
 * The `json` blocks of a page that hold a grant, a list of them or a label map, parsed the way the
 * loader parses a file. A block of members with no braces gets them. Other blocks (the lines of the
 * audit log, say) are left out.
 */
async function jsonBlocks(page: Page): Promise<Array<{ line: number; end: number; value: unknown }>> {
  const found = [];
  for (const block of fencedBlocks(page.text).blocks) {
    if (block.language !== 'json') continue;
    const text = block.body.join('\n');
    if (!/"(?:grant|bindings|patterns)"\s*:/.test(text)) continue;
    let parsed = await parseJsonRefusingDuplicates(text);
    if (!parsed.ok && parsed.reason === 'invalid-json') parsed = await parseJsonRefusingDuplicates(`{${text}}`);
    if (!parsed.ok) throw new Error(`docs/use-cases/${page.name}:${block.start + 1} is not JSON: ${JSON.stringify(parsed)}`);
    found.push({ line: block.start + 1, end: block.start + block.body.length + 2, value: parsed.value });
  }
  return found;
}

/** The body an agent posts to /grant names a grant too, and an operation, which no binding carries. */
const isRequest = (value: Json): boolean => 'grant' in value && 'operation' in value;

async function examplesOf(page: Page): Promise<Example[]> {
  if (!page.text.includes('grant://') && !page.text.includes('"bindings"')) return [];
  const blocks = await jsonBlocks(page);
  // An example under another fence, or under none, would be shown and never loaded.
  page.text.split('\n').forEach((line, i) => {
    if (!/^\s*"(?:grant|bindings)"\s*:/.test(line)) return;
    if (blocks.some((b) => b.line <= i && i + 1 < b.end)) return;
    throw new Error(`docs/use-cases/${page.name}:${i + 1} is part of a grant outside a \`json\` block`);
  });
  return blocks.flatMap(({ line, value }) =>
    isObject(value) && ('grant' in value || 'bindings' in value) && !isRequest(value) ? [{ page, line, value }] : []);
}

describe('the pages under docs/use-cases/ say what a grant may carry', () => {
  let dir: string;
  let count = 0;
  let publicKeyHex: string;

  beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-grant-fields-'));
    // The issuer key a grant file trusts is made here, for the run. No request is verified with it.
    const { publicKey } = crypto.generateKeyPairSync('ed25519');
    publicKeyHex = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  });

  afterAll(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  /** Write the example as a grant file in a new folder, with the label maps its page prints, and load it. */
  async function load({ page, value }: Example): Promise<{ bindingCount: number }> {
    const folder = path.join(dir, String(++count));
    fs.mkdirSync(folder);

    const sections: Json = 'grant' in value ? { bindings: [value] } : value;
    if ('grant' in value && typeof value.labelMap === 'string') {
      sections.labelMaps = { [value.labelMap]: `${value.labelMap}.labels.json` };
    }
    const file: Json = {
      version: 1,
      trust: {
        trustedIssuers: ['did:web:issuer.example.test'],
        publicKeys: [{ algorithm: 'Ed25519', publicKeyHex }],
      },
      assertion: { issuer: 'https://broker.example.test', keyId: 'broker-key-1' },
      providers: {},
      ...sections,
    };
    // Without this the loader would create the key in the home folder of whoever runs the test.
    if (isObject(file.assertion)) file.assertion = { ...file.assertion, keyFile: 'assertion.key' };

    if (isObject(file.labelMaps)) {
      const maps = (await jsonBlocks(page)).filter((b) => isObject(b.value) && 'patterns' in b.value);
      expect(maps, `label maps docs/use-cases/${page.name} prints for its example`).toHaveLength(1);
      for (const name of Object.values(file.labelMaps)) {
        fs.writeFileSync(path.join(folder, String(name)), JSON.stringify(maps[0].value));
      }
    }
    const target = path.join(folder, 'broker-grants.json');
    fs.writeFileSync(target, JSON.stringify(file, null, 2).replace(/("publicKeyHex": )"<[^"]*>"/g, `$1"${publicKeyHex}"`));
    return loadGrantConfig(target);
  }

  it('reads the fields of every clause the grant code checks', () => {
    const source = fs.readFileSync(path.join(ROOT, 'src', 'broker', 'grant-policy.ts'), 'utf-8');
    const sets = [...source.matchAll(/^const (KNOWN_\w+) = new Set\(/gm)].map((m) => m[1]);
    expect(sets.sort(), 'a set of known fields with no clause here: add it to CLAUSES').toEqual(Object.keys(CLAUSES).sort());
  });

  it('every field a grant may carry is on a page', () => {
    expect(
      missingFrom(PAGES),
      'fields of a grant no page under docs/use-cases/ writes: say what each does, with an example grant, ' +
      'in docs/use-cases/run-broker.md or the page nearest to it',
    ).toEqual([]);
  });

  it.each(FIELDS.map((field) => [label(field), field] as const))('names %s when the pages lose it', (name, field) => {
    const word = new RegExp(`(?<![\\w/-])${field.name}(?![\\w:/-])`, 'g');
    const without = PAGES.map((page) => ({ ...page, text: page.text.replace(word, '') }));
    expect(missingFrom(without)).toEqual([name]);
  });

  it('every example grant on the pages is accepted by the grant code', async () => {
    const refused: string[] = [];
    let bindings = 0;
    for (const page of PAGES) {
      for (const example of await examplesOf(page)) {
        try {
          bindings += (await load(example)).bindingCount;
        } catch (err) {
          refused.push(`docs/use-cases/${page.name}:${example.line} ${(err as Error).message}`);
        }
      }
    }
    expect(refused, `example grants the grant code refuses:\n${refused.join('\n')}`).toEqual([]);
    expect(bindings, 'example grants found on the pages').toBeGreaterThan(0);
  });

  it('reports an example grant the grant code refuses', async () => {
    const page = PAGES.find((p) => p.name === 'run-broker.md') as Page;
    const edited = { ...page, text: page.text.replace('"minTrustLevel": 3', '"minTrustLevl": 3') };
    const [example] = await examplesOf(edited);
    await expect(load(example)).rejects.toThrow('unknown field "minTrustLevl"');
  });
});
