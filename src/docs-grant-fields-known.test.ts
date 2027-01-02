import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { EXCHANGE_ADAPTERS } from './broker/cpi/adapters';
import { loadGrantConfig } from './broker/grant-config';
import { parseJsonRefusingDuplicates } from './broker/strict-json';
import { fencedBlocks } from './docs-pages.test-support';

/**
 * Every field a grant example under docs/use-cases/ shows is one the grant code accepts.
 * docs-grant-fields.test.ts holds the other direction: every field is on a page.
 *
 * HOW AN EXAMPLE IS RECOGNISED. A grant example is a fenced block, of any language, that writes a
 * member named by one of GRANT_WORDS: `"match":`, or `match:` at the start of a line. It may be a
 * whole grant file, some of its sections, one binding, or a smaller part. The broker reads a
 * grant as JSON, so a recognised block that is not JSON is reported, not skipped, and so is a line
 * outside every fence that starts with such a member. Three things are not grant examples:
 *
 *   - the body an agent posts to /grant, which names a grant and an operation and no `match`,
 *     `resolve` or `bindings`;
 *   - a label map, a file of its own, which docs-grant-fields.test.ts loads;
 *   - code inside a sentence or a table. broker-policy-refused.md lists there, on purpose, the
 *     fields the broker refuses.
 *
 * WHERE THE ACCEPTED FIELDS COME FROM. The grant file loader is given an unknown field at each
 * level, and its refusal lists the fields that level may carry. src/grant/ reads only the
 * reference `grant://name`, which carries no field. A field that is listed and still refused
 * whatever it holds, a predicate the broker does not evaluate, is not an accepted one.
 */

const ROOT = path.join(__dirname, '..');
const PAGES_DIR = path.join(ROOT, 'docs', 'use-cases');

type Json = Record<string, unknown>;
interface Page { name: string; text: string }

const PAGES: Page[] = fs
  .readdirSync(PAGES_DIR, { recursive: true })
  .map(String)
  .filter((name) => name.endsWith('.md'))
  .sort()
  .map((name) => ({ name, text: fs.readFileSync(path.join(PAGES_DIR, name), 'utf-8') }));

const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Members that only a grant writes on these pages. Names such as `version` or `mode` are not among them. */
const GRANT_WORDS = [
  'grant', 'bindings', 'match', 'resolve', 'trustClass', 'providerId', 'labelMap', 'standIn',
  'trust', 'trustedIssuers', 'assertion', 'providers', 'tokenEndpoint', 'adapter', 'labelMaps',
];
const WORDS = GRANT_WORDS.join('|');
const GRANT_MEMBER = new RegExp(`"(?:${WORDS})"\\s*:|^[\\s-]*(?:${WORDS})\\s*:`, 'm');
const LOOSE_MEMBER = new RegExp(`^\\s*"(?:${WORDS})"\\s*:`);

const isRequest = (text: string): boolean =>
  /"grant"\s*:/.test(text) && /"operation"\s*:/.test(text) && !/"(?:match|resolve|bindings)"\s*:/.test(text);

/**
 * The levels of a grant file, each with the set that checks it in src/broker/ and the members that
 * hold a further level: one object, a list of them, or a map of them by a name the operator chose.
 * `adapterOptions` is a level too, and the adapter it is written for checks it.
 */
interface Nested { level: string; holds: 'one' | 'list' | 'map' }
const LEVELS: Record<string, { set: string; nested: Record<string, Nested> }> = {
  file: {
    set: 'ENVELOPE_KEYS',
    nested: {
      trust: { level: 'trust', holds: 'one' },
      assertion: { level: 'assertion', holds: 'one' },
      providers: { level: 'provider', holds: 'map' },
      bindings: { level: 'binding', holds: 'list' },
    },
  },
  binding: {
    set: 'KNOWN_BINDING_KEYS',
    nested: {
      match: { level: 'match', holds: 'one' },
      resolve: { level: 'resolve', holds: 'one' },
      guard: { level: 'guard', holds: 'one' },
    },
  },
  match: { set: 'KNOWN_MATCH_KEYS', nested: {} },
  resolve: { set: 'KNOWN_RESOLVE_KEYS', nested: {} },
  trust: {
    set: 'TRUST_KEYS',
    nested: { publicKeys: { level: 'publicKey', holds: 'list' }, crl: { level: 'crl', holds: 'one' } },
  },
  publicKey: { set: 'PUBLIC_KEY_KEYS', nested: {} },
  crl: { set: 'CRL_KEYS', nested: { entries: { level: 'crlEntry', holds: 'list' } } },
  crlEntry: { set: 'CRL_ENTRY_KEYS', nested: {} },
  assertion: { set: 'ASSERTION_KEYS', nested: {} },
  provider: { set: 'PROVIDER_KEYS', nested: { adapterOptions: { level: 'options', holds: 'one' } } },
  guard: { set: 'KNOWN_GUARD_KEYS', nested: {} },
};

/** A grant file with every level in it, and `extra` added to the object at `level`. */
function grantFile(level: string, extra: Json, publicKeyHex: string, adapter = [...EXCHANGE_ADAPTERS.keys()][0]): Json {
  const at = (name: string, value: Json): Json => (name === level ? { ...value, ...extra } : value);
  return at('file', {
    trust: at('trust', {
      trustedIssuers: ['did:web:issuer.example.test'],
      publicKeys: [at('publicKey', { algorithm: 'Ed25519', publicKeyHex })],
      crl: at('crl', { entries: [at('crlEntry', { agentId: 'did:web:agent.example.test' })] }),
    }),
    assertion: at('assertion', { issuer: 'https://broker.example.test', keyId: 'broker-key-1' }),
    providers: {
      'orders-idp': at('provider', level === 'options'
        ? { mode: 'exchange', adapter, adapterOptions: extra }
        : { mode: 'exchange', tokenEndpoint: 'https://idp.example.test/token' }),
    },
    bindings: [at('binding', {
      grant: 'grant://orders-db',
      match: at('match', { trustClass: 'orders:read' }),
      resolve: at('resolve', {
        mode: 'exchange',
        providerId: 'orders-idp',
        scope: 'orders.read',
        audience: 'https://api.example.test',
        ttlSeconds: 300,
      }),
      guard: at('guard', { name: 'credential-patterns', outbound: 'replace' }),
    })],
  });
}

describe('the grant examples under docs/use-cases/ carry only fields the grant code accepts', () => {
  let dir: string;
  let publicKeyHex: string;
  /** By level, the fields the grant code accepts there. An adapter's options are under `options:<adapter>`. */
  const accepted = new Map<string, Set<string>>();

  /** What the loader says when it refuses `file`. It writes no key: `readOnly`, with no key there, is refused. */
  async function refusal(file: Json): Promise<string> {
    const target = path.join(dir, 'broker-grants.json');
    const assertion = isObject(file.assertion) ? { ...file.assertion, keyFile: 'absent.key' } : file.assertion;
    fs.writeFileSync(target, JSON.stringify({ ...file, assertion }));
    return loadGrantConfig(target, { readOnly: true }).then(() => '', (err: Error) => err.message);
  }

  /** The fields a level may carry, as the loader lists them when it refuses one it does not know. */
  async function listed(level: string, adapter?: string): Promise<string[]> {
    const message = await refusal(grantFile(level, { 'not-a-field': true }, publicKeyHex, adapter));
    const names = /"not-a-field".*?(?:may carry|This adapter reads): ([A-Za-z]+(?:, [A-Za-z]+)*)\./.exec(message);
    if (!names) throw new Error(`the loader did not list the fields of ${level}: ${message}`);
    return names[1].split(', ');
  }

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-grant-fields-known-'));
    const { publicKey } = crypto.generateKeyPairSync('ed25519');
    publicKeyHex = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');

    for (const level of Object.keys(LEVELS)) accepted.set(level, new Set(await listed(level)));
    for (const adapter of EXCHANGE_ADAPTERS.keys()) {
      accepted.set(`options:${adapter}`, new Set(await listed('options', adapter)));
    }
    const match = accepted.get('match') as Set<string>;
    for (const name of [...match]) {
      const message = await refusal(grantFile('match', { [name]: {} }, publicKeyHex));
      if (message.includes(`match.${name} is`) && message.includes('does not evaluate')) match.delete(name);
    }
  });

  afterAll(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  /**
   * The level an example starts at: the one that accepts most of the names it carries. An example
   * none of whose names is known may be a part of `providers`, whose names the operator chooses.
   */
  function startOf(value: Json): Nested | undefined {
    const known = (names: Json, level: string): number =>
      Object.keys(names).filter((name) => accepted.get(level)?.has(name)).length;
    const levels = Object.keys(LEVELS);
    const best = levels.reduce((a, b) => (known(value, b) > known(value, a) ? b : a));
    if (known(value, best) > 0) return { level: best, holds: 'one' };
    const parts = Object.values(value);
    const isProviders = parts.length > 0 && parts.every((part) => isObject(part) && known(part, 'provider') > 0);
    return isProviders ? { level: 'provider', holds: 'map' } : undefined;
  }

  /** Every field of `value` the grant code does not accept, and every part whose fields cannot be read. */
  function unknownIn(value: unknown, { level, holds }: Nested, at: string): string[] {
    if (holds === 'list' && Array.isArray(value)) {
      return value.flatMap((item, i) => unknownIn(item, { level, holds: 'one' }, `${at}[${i}]`));
    }
    if (holds === 'list' || !isObject(value)) return [`${at || 'the example'} does not hold what the grant code reads there`];
    const inside = (name: string): string => (at ? `${at}.${name}` : name);
    if (holds === 'map') {
      return Object.entries(value).flatMap(([name, item]) => unknownIn(item, { level, holds: 'one' }, inside(name)));
    }
    const names = accepted.get(level);
    if (!names) return [`${at} is for an adapter this build does not have`];
    return Object.entries(value).flatMap(([name, item]) => {
      if (!names.has(name)) {
        return [`field "${name}" (${inside(name)}) is not accepted by the grant code, which reads there: ${[...names].join(', ')}`];
      }
      const nested = LEVELS[level]?.nested[name];
      if (!nested) return [];
      const next = nested.level === 'options' ? `options:${String(value.adapter)}` : nested.level;
      return unknownIn(item, { ...nested, level: next }, inside(name));
    });
  }

  /** What is wrong with the grant examples of `pages`, a line for each fault. No example at all is a fault. */
  async function faultsOf(pages: Page[]): Promise<string[]> {
    const faults: string[] = [];
    let examples = 0;
    for (const page of pages) {
      const report = (line: number, fault: string): void => {
        faults.push(`docs/use-cases/${page.name}:${line} ${fault}`);
      };
      // A block inside a list or a quote is read like one at the margin.
      const text = page.text.replace(/^(?:[ \t]*>)+ ?/gm, '').replace(/^[ \t]+(?=```)/gm, '');
      const { lines, blocks } = fencedBlocks(text);
      const fenced = new Set<number>();
      for (const block of blocks) {
        block.body.forEach((_, i) => fenced.add(block.start + 1 + i));
        const body = block.body.join('\n');
        if (!GRANT_MEMBER.test(body) || isRequest(body)) continue;
        examples += 1;

        // Some sections of a file may be shown without the braces around them.
        let parsed = await parseJsonRefusingDuplicates(body);
        if (!parsed.ok && parsed.reason === 'invalid-json') parsed = await parseJsonRefusingDuplicates(`{${body}}`);
        if (!parsed.ok) {
          report(block.start + 1, `a grant example that cannot be parsed: ${JSON.stringify(parsed)}`);
          continue;
        }
        const { value } = parsed;
        const start: Nested | undefined = Array.isArray(value)
          ? { level: 'binding', holds: 'list' }
          : isObject(value) ? startOf(value) : undefined;
        if (!start) report(block.start + 1, 'a grant example that starts with no field the grant code reads');
        else for (const fault of unknownIn(value, start, '')) report(block.start + 1, fault);
      }
      lines.forEach((line, i) => {
        if (!fenced.has(i) && LOOSE_MEMBER.test(line)) report(i + 1, 'a part of a grant outside a fenced block');
      });
    }
    if (examples === 0) faults.push('no grant example was found');
    return faults;
  }

  const pageOf = (body: string, language = 'json'): Page =>
    ({ name: 'made-here.md', text: `# A page\n\n\`\`\`${language}\n${body}\n\`\`\`\n` });

  it('knows every level the grant code checks', () => {
    const sets = ['grant-config.ts', 'grant-policy.ts'].flatMap((name) => {
      const source = fs.readFileSync(path.join(ROOT, 'src', 'broker', name), 'utf-8');
      return [...source.matchAll(/^const (\w+_KEYS) = new Set\(/gm)].map((m) => m[1]);
    });
    // The optional sections are a part of ENVELOPE_KEYS, not a level.
    expect(sets.filter((name) => name !== 'OPTIONAL_ENVELOPE_KEYS').sort(), 'a set of fields with no level here: add it to LEVELS')
      .toEqual(Object.values(LEVELS).map(({ set }) => set).sort());

    for (const [level, { nested }] of Object.entries(LEVELS)) {
      expect([...accepted.get(level) as Set<string>], `members of ${level}`).toEqual(expect.arrayContaining(Object.keys(nested)));
    }
    const all = [...accepted.values()].flatMap((names) => [...names]);
    expect(all, 'words an example is recognised by').toEqual(expect.arrayContaining(GRANT_WORDS));
  });

  it('every field of every example on the pages is accepted', async () => {
    const faults = await faultsOf(PAGES);
    expect(faults, `correct the page to what the grant code does:\n${faults.join('\n')}`).toEqual([]);
  });

  it.each([...Object.keys(LEVELS), 'options'])('reports an invented field at the level %s, with the page', async (level) => {
    const shown = (extra: Json): Page => pageOf(JSON.stringify(grantFile(level, extra, publicKeyHex), null, 2));
    expect(await faultsOf([shown({})])).toEqual([]);

    const faults = await faultsOf([shown({ inventedField: 'x' })]);
    expect(faults).toHaveLength(1);
    expect(faults[0]).toMatch(/^docs\/use-cases\/made-here\.md:3 field "inventedField" /);
  });

  it.each([
    ['one binding', '{ "grant": "grant://a", "match": { "trustClass": "a:read", "inventedField": 1 } }'],
    ['a list of bindings', '[{ "grant": "grant://a", "inventedField": 1 }]'],
    ['sections with no braces', '"providers": {},\n"bindings": [{ "grant": "grant://a", "inventedField": 1 }]'],
    ['a part of providers', '{ "idp": { "mode": "exchange", "tokenEndpoint": "https://idp.example.test", "inventedField": 1 } }'],
    ['a binding with an operation', '{ "grant": "grant://a", "operation": "read", "match": {}, "inventedField": 1 }'],
  ])('reports an invented field in %s', async (_, body) => {
    expect((await faultsOf([pageOf(body)])).join('\n')).toContain('docs/use-cases/made-here.md:3 field "inventedField"');
  });

  it('reports a field the grant code knows and refuses', async () => {
    const body = (match: string): string => `{ "grant": "grant://a", "match": { "trustClass": "a:read", ${match} } }`;
    for (const [name, value] of [['jurisdiction', '{ "in": ["eu"] }'], ['issuerChainIncludes', '{ "partnersSet": "p" }']]) {
      const [fault] = await faultsOf([pageOf(body(`"${name}": ${value}`))]);
      expect(fault, 'if the broker now evaluates it, take it out of this case').toContain(`field "${name}" (match.${name})`);
    }
    const [fault] = await faultsOf([pageOf('{ "grant": "grant://a", "resolve": { "trustClass": "a:read" } }')]);
    expect(fault).toContain('field "trustClass" (resolve.trustClass)');
  });

  it('reports an example in a list or a quote', async () => {
    const { text } = pageOf('{ "grant": "grant://a", "inventedField": 1 }');
    for (const margin of ['   ', '> ']) {
      const [fault] = await faultsOf([{ name: 'made-here.md', text: text.replace(/^(?=.)/gm, margin) }]);
      expect(fault).toContain('field "inventedField"');
    }
  });

  it('reports an example it cannot parse', async () => {
    const cut = pageOf('{ "grant": "grant://a", "match": { ... } }');
    const twice = pageOf('{ "grant": "grant://a", "match": {}, "match": {} }');
    const yaml = pageOf('bindings:\n  - grant: grant://a', 'yaml');
    for (const page of [cut, twice, yaml]) {
      const faults = await faultsOf([page]);
      expect(faults).toHaveLength(1);
      expect(faults[0]).toContain('docs/use-cases/made-here.md:3 a grant example that cannot be parsed');
    }
    const loose = { name: 'made-here.md', text: '~~~json\n{\n  "grant": "grant://a"\n}\n~~~\n' };
    expect((await faultsOf([loose]))[0]).toBe('docs/use-cases/made-here.md:3 a part of a grant outside a fenced block');
  });

  it('reports pages with no grant example, and does not count a request body as one', async () => {
    const request = pageOf('{ "grant": "grant://a", "operation": { "method": "GET", "path": "/" } }');
    expect(await faultsOf([])).toEqual(['no grant example was found']);
    expect(await faultsOf([request])).toEqual(['no grant example was found']);
  });
});
