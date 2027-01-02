import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { fencedBlocks } from './docs-pages.test-support';

/**
 * docs/use-cases/broker-policy-refused.md against the two loaders it documents:
 * the policy file's (`PolicyEngine.loadPolicies`, src/broker/policy.ts) and the
 * one that reads a grant file's bindings (`GrantPolicy`, src/broker/grant-policy.ts,
 * reached through `loadGrantConfig`).
 *
 * Each case below is one fault. The test takes the valid file the page prints,
 * makes that one change (or puts a folder where the file belongs), writes the
 * result into a temporary folder and loads it with the built code under dist/.
 * It starts no process. It holds that:
 *
 *   1. the load is refused, and the reason holds the case's `says`;
 *   2. the page carries the reason: a code span or an output line of the page is
 *      the beginning of the reason and runs at least to the end of `says`. The
 *      path of the file is not part of the reason, and the offending value is the
 *      one the page's row names, so the two agree to the letter;
 *   3. the file with the page's fix applied loads. The fix is the page's valid
 *      file unless the case names another;
 *   4. every `throw new Error(` of the two source files belongs to a case, or to
 *      the short list of throws that are not a fault of the file. A refusal added
 *      to a loader fails here until it has a case, and by 2 a row on the page.
 */

const ROOT = path.join(__dirname, '..');
const PAGE = fs.readFileSync(path.join(ROOT, 'docs', 'use-cases', 'broker-policy-refused.md'), 'utf-8');
const built = (name: string): any => require(path.join(ROOT, 'dist', 'broker', name));

type Json = Record<string, any>;

interface Case {
  /** The fault, as the test's name says it. */
  fault: string;
  /** Text of the one `throw` statement in the loader's source that raises it. Absent: the text is Node's. */
  site?: string;
  /** Text of the reason the page's row must reach. Absent: `site`. */
  says?: string;
  /** The change to the page's valid file. Given the parsed file and its text, returns the content to write, or `A_FOLDER`. */
  change: (valid: Json, text: string) => unknown;
  /** The page's fix, where it is not the valid file itself. */
  fixed?: (valid: Json) => unknown;
}

/** A throw of a loader's source that no content of the file reaches, and why. */
interface Aside { site: string; why: string }

/** In place of a file's content: the path of the file holds a folder. */
const A_FOLDER = Symbol('a folder at the path of the file');

/** Replace text that must be there, so a case cannot pass on a file it did not change. */
function swap(text: string, from: string, to: string): string {
  expect(text, `the page's valid file holds ${from}`).toContain(from);
  return text.replace(from, to);
}

/** The first rule of a policy file, and its constraints. */
const rule = (v: Json): Json => v.rules[0];
const onRule = (edit: (r: Json) => void) => (v: Json): Json => { edit(rule(v)); return v; };
const onConstraints = (edit: (c: Json) => void) => onRule((r) => edit(r.constraints));

const POLICY_CASES: Case[] = [
  {
    fault: 'a comma after the last member of the rule',
    site: 'is not a single well-formed JSON value',
    change: (_v, text) => swap(text, '"effect": "allow"', '"effect": "allow",'),
  },
  {
    fault: 'a value without its quotes',
    says: 'Unexpected token',
    change: (_v, text) => swap(text, '"effect": "allow"', '"effect": allow'),
  },
  {
    fault: 'a file that holds only null',
    says: "Cannot read properties of null (reading 'rules')",
    change: () => 'null',
  },
  {
    fault: 'a folder at the path of the file',
    says: 'EISDIR: illegal operation on a directory',
    change: () => A_FOLDER,
  },
  {
    fault: 'a member twice in one rule',
    site: 'Policy file has a duplicate member "',
    says: 'Policy file has a duplicate member "effect".',
    change: (_v, text) => swap(text, '"effect": "allow"', '"effect": "deny",\n      "effect": "allow"'),
  },
  {
    fault: '"rule" in place of "rules"',
    site: 'must contain a "rules" array',
    says: 'Policy file must contain a "rules" array or be a JSON array',
    change: (v) => ({ version: v.version, rule: v.rules }),
  },
  {
    fault: 'an unknown top-level key',
    site: 'has an unknown top-level key "',
    says: 'Policy file has an unknown top-level key "denyRules".',
    change: (v) => ({ ...v, denyRules: [] }),
  },
  {
    fault: 'a rule that is not an object',
    site: 'Policy rule must be an object',
    change: (v) => ({ ...v, rules: [rule(v).id] }),
  },
  {
    fault: 'a rule with no id',
    site: 'Policy rule must have a non-empty "id" string',
    change: onRule((r) => { delete r.id; }),
  },
  {
    fault: 'a misspelled rule field',
    site: '": unknown field "',
    says: 'unknown field "contraints" (did you mean "constraints"?).',
    change: onRule((r) => { r.contraints = r.constraints; delete r.constraints; }),
  },
  {
    fault: 'a note with no name after x-',
    site: '${problem}',
    says: 'has no name after the "x-" prefix.',
    change: onRule((r) => { r['x-'] = 'owned by the platform team'; }),
    fixed: onRule((r) => { r['x-note'] = 'owned by the platform team'; }),
  },
  {
    fault: 'a note named like a policy field',
    site: '${problem}',
    says: 'reads like the policy field "constraints".',
    change: onRule((r) => { r['x-constraints'] = 'office hours only'; }),
    fixed: onRule((r) => { r['x-note'] = 'office hours only'; }),
  },
  {
    fault: 'a note that is not a string',
    site: '" must be a string ',
    says: 'must be a string (got number).',
    change: onRule((r) => { r['x-note'] = 7; }),
    fixed: onRule((r) => { r['x-note'] = '7'; }),
  },
  {
    fault: 'an empty agentSelector',
    site: 'agentSelector must be a non-empty string',
    change: onRule((r) => { r.agentSelector = ''; }),
  },
  {
    fault: 'an empty credentialSelector',
    site: 'credentialSelector must be a non-empty string',
    change: onRule((r) => { r.credentialSelector = ''; }),
  },
  {
    fault: 'an effect that is neither allow nor deny',
    site: 'effect must be "allow" or "deny"',
    change: onRule((r) => { r.effect = 'permit'; }),
  },
  {
    fault: 'constraints that is not an object',
    site: 'constraints must be an object',
    change: onRule((r) => { r.constraints = 'office-hours'; }),
  },
  {
    fault: 'a note inside constraints',
    site: 'constraints carries the annotation "',
    says: 'constraints carries the annotation "x-note".',
    change: onConstraints((c) => { c['x-note'] = 'office hours only'; }),
    fixed: onRule((r) => { r['x-note'] = 'office hours only'; }),
  },
  {
    fault: 'a misspelled constraint',
    site: 'unknown constraint "',
    says: 'unknown constraint "timeWindoww".',
    change: onConstraints((c) => { c.timeWindoww = c.timeWindow; delete c.timeWindow; }),
  },
  {
    fault: 'a timeWindow that is not an object',
    site: 'timeWindow must be an object with "start" and "end"',
    change: onConstraints((c) => { c.timeWindow = '09:00-18:00'; }),
  },
  {
    fault: 'a timeWindow end that is not a string',
    site: 'must be "HH:MM" strings ',
    says: 'must be "HH:MM" strings (got string and number)',
    change: onConstraints((c) => { c.timeWindow.end = 18; }),
  },
  {
    fault: 'a timeWindow start with a one-digit hour',
    site: 'must be "HH:MM", 00:00-23:59',
    change: onConstraints((c) => { c.timeWindow.start = '9:00'; }),
  },
  {
    fault: 'a timeWindow with a field the broker does not read',
    site: 'has an unknown field "',
    says: 'timeWindow has an unknown field "timezone".',
    change: onConstraints((c) => { c.timeWindow.timezone = 'UTC'; }),
  },
  {
    fault: 'a rateLimit with a field the broker does not read',
    site: 'has an unknown field "',
    says: 'rateLimit has an unknown field "maxPerHour".',
    change: onConstraints((c) => { c.rateLimit.maxPerHour = 600; }),
  },
  {
    fault: 'a rateLimit that is not an object',
    site: 'rateLimit must be an object with "maxPerMinute"',
    change: onConstraints((c) => { c.rateLimit = 30; }),
  },
  {
    fault: 'a maxPerMinute in quotes',
    site: 'rateLimit.maxPerMinute must be a positive number',
    says: 'rateLimit.maxPerMinute must be a positive number (got "30")',
    change: onConstraints((c) => { c.rateLimit.maxPerMinute = '30'; }),
  },
  {
    fault: 'a minTrustScore in quotes',
    site: 'minTrustScore must be a number',
    says: 'minTrustScore must be a number (got "80")',
    change: onConstraints((c) => { c.minTrustScore = '80'; }),
    fixed: onConstraints((c) => { c.minTrustScore = 80; }),
  },
  {
    fault: 'a requireCapability that is a list',
    site: 'requireCapability must be a string',
    change: onConstraints((c) => { c.requireCapability = ['deploy']; }),
    fixed: onConstraints((c) => { c.requireCapability = 'deploy'; }),
  },
  {
    fault: 'an empty requireCapability',
    site: 'requireCapability must not be empty',
    change: onConstraints((c) => { c.requireCapability = ''; }),
    fixed: onConstraints((c) => { c.requireCapability = 'deploy'; }),
  },
  {
    fault: 'scopeCheck set to false',
    site: 'scopeCheck must be true',
    says: 'scopeCheck must be true (got false).',
    change: onConstraints((c) => { c.scopeCheck = false; }),
    fixed: onConstraints((c) => { c.scopeCheck = true; }),
  },
];

const POLICY_ASIDES: Aside[] = [
  { site: 'Failed to load policies from', why: 'the line every reason above is printed under' },
  { site: 'Cannot load policies from', why: 'a fault of the installation, which the page names apart' },
  { site: 'Invalid time format', why: 'raised when a request is decided; the load refuses such a time first' },
  { site: 'Invalid time value', why: 'raised when a request is decided; the load refuses such a time first' },
];

/** The binding of a grant file, and its two clauses. */
const binding = (v: Json): Json => v.bindings[0];
const onBinding = (edit: (b: Json) => void) => (v: Json): Json => { edit(binding(v)); return v; };
const onMatch = (edit: (m: Json) => void) => onBinding((b) => edit(b.match));
const onResolve = (edit: (r: Json) => void) => onBinding((b) => edit(b.resolve));
const paths = (count: number): string[] => Array.from({ length: count }, (_, i) => `items[].f${i}`);
const labels = (count: number): string[] => Array.from({ length: count }, (_, i) => `label-${i}`);
const byLabel = (b: Json): void => { b.labels = ['public']; b.labelMap = 'orders-api'; };

const GRANT_CASES: Case[] = [
  {
    fault: 'a binding that is not an object',
    site: 'Grant binding must be an object',
    change: (v) => ({ ...v, bindings: [binding(v).grant] }),
  },
  {
    fault: 'a binding with no grant',
    site: 'Grant binding must have a non-empty "grant" string',
    change: onBinding((b) => { delete b.grant; }),
  },
  {
    fault: 'a grant without grant://',
    site: 'not a grant reference.',
    change: onBinding((b) => { b.grant = 'orders-db'; }),
  },
  {
    fault: 'two bindings for one grant',
    site: 'duplicate binding.',
    change: (v) => ({ ...v, bindings: [binding(v), binding(v)] }),
  },
  {
    fault: 'a misspelled binding field',
    site: ': unknown field "',
    says: '": unknown field "feilds" (did you mean "fields"?).',
    change: onBinding((b) => { b.feilds = ['items[].id']; }),
    fixed: onBinding((b) => { b.fields = ['items[].id']; }),
  },
  {
    fault: 'a misspelled match predicate',
    site: ': unknown field "',
    says: 'match: unknown field "oasbLevl" (did you mean "oasbLevel"?).',
    change: onMatch((m) => { m.oasbLevl = m.oasbLevel; delete m.oasbLevel; }),
  },
  {
    fault: 'a resolve field the broker does not read',
    site: ': unknown field "',
    says: 'resolve: unknown field "region".',
    change: onResolve((r) => { r.region = 'eu-west-1'; }),
  },
  {
    fault: 'trustClass written under resolve',
    site: '${what}: ${reason}',
    says: 'resolve.trustClass is set by the broker',
    change: onResolve((r) => { r.trustClass = 'orders:read'; }),
  },
  {
    fault: 'a match that is not an object',
    site: 'match must be an object',
    change: onBinding((b) => { b.match = 'orders:read'; }),
  },
  {
    fault: 'a resolve that is not an object',
    site: 'resolve must be an object',
    change: onBinding((b) => { b.resolve = 'orders-idp'; }),
  },
  {
    fault: 'an empty trustClass',
    site: 'match.trustClass must be a non-empty string',
    change: onMatch((m) => { m.trustClass = ''; }),
  },
  {
    fault: 'a minTrustLevel in quotes',
    site: 'match.minTrustLevel must be a whole number of zero or more, not ',
    says: 'match.minTrustLevel must be a whole number of zero or more, not "3".',
    change: onMatch((m) => { m.minTrustLevel = '3'; }),
  },
  {
    fault: 'an oasbLevel that is a number',
    site: 'match.oasbLevel must be a non-empty string',
    says: 'match.oasbLevel must be a non-empty string like ">=L2", not a number.',
    change: onMatch((m) => { m.oasbLevel = 2; }),
  },
  {
    fault: 'an OASB level the build does not rank',
    site: 'names a level this build cannot rank',
    says: 'match.oasbLevel ">=L4" names a level this build cannot rank.',
    change: onMatch((m) => { m.oasbLevel = '>=L4'; }),
  },
  {
    fault: 'an OASB level in lower case',
    site: 'names a level this build cannot rank',
    says: 'match.oasbLevel ">=l2" names a level this build cannot rank (did you mean "L2"? levels are case-sensitive).',
    change: onMatch((m) => { m.oasbLevel = '>=l2'; }),
  },
  {
    fault: 'the federation predicate issuerChainIncludes',
    site: 'match.issuerChainIncludes is a federation predicate',
    change: onMatch((m) => { m.issuerChainIncludes = { partnersSet: 'partners' }; }),
  },
  {
    fault: 'the residency predicate jurisdiction',
    site: 'match.jurisdiction is a residency predicate',
    change: onMatch((m) => { m.jurisdiction = { in: ['eu'] }; }),
  },
  {
    fault: 'a misspelled mode',
    site: 'resolve.mode must be one of',
    says: 'resolve.mode must be one of retrieve, assume, exchange, not "exchnage" (did you mean "exchange"?).',
    change: onResolve((r) => { r.mode = 'exchnage'; }),
  },
  {
    fault: 'an empty scope',
    site: 'resolve.${key} must be a non-empty string',
    says: 'resolve.scope must be a non-empty string, not ""',
    change: onResolve((r) => { r.scope = ''; }),
  },
  {
    fault: 'a ttlSeconds in quotes',
    site: 'resolve.ttlSeconds must be a whole number of seconds greater than zero',
    says: 'resolve.ttlSeconds must be a whole number of seconds greater than zero, not "300".',
    change: onResolve((r) => { r.ttlSeconds = '300'; }),
  },
  {
    fault: 'a ttlSeconds of a day',
    site: 'resolve.ttlSeconds must be at most',
    says: 'resolve.ttlSeconds must be at most 43200 (12 hours), not 86400.',
    change: onResolve((r) => { r.ttlSeconds = 86400; }),
  },
  {
    fault: 'fields that is not a list',
    site: 'fields must be an array of paths',
    says: 'fields must be an array of paths into the answer, such as ["items[].id"], not "items[].id".',
    change: onBinding((b) => { b.fields = 'items[].id'; }),
    fixed: onBinding((b) => { b.fields = ['items[].id']; }),
  },
  {
    fault: 'an empty fields list',
    site: 'fields is an empty list.',
    change: onBinding((b) => { b.fields = []; }),
  },
  {
    fault: 'more fields than a binding may list',
    site: 'fields lists ${paths.length} paths',
    says: 'fields lists 257 paths; it may list at most 256.',
    change: onBinding((b) => { b.fields = paths(257); }),
    fixed: onBinding((b) => { b.fields = paths(256); }),
  },
  {
    fault: 'a field path with a wildcard',
    site: 'which is not a path this build reads',
    says: 'fields[0] is "items[].*", which is not a path this build reads: a path has no wildcard',
    change: onBinding((b) => { b.fields = ['items[].*']; }),
    fixed: onBinding((b) => { b.fields = ['items[].id']; }),
  },
  {
    fault: 'a field path listed twice',
    site: 'twice. List each path once.',
    says: 'fields lists "items[].id" twice.',
    change: onBinding((b) => { b.fields = ['items[].id', 'items[].id']; }),
    fixed: onBinding((b) => { b.fields = ['items[].id']; }),
  },
  {
    fault: 'fields and labels in one binding',
    site: 'carries both fields and labels.',
    change: onBinding((b) => { byLabel(b); b.fields = ['items[].id']; }),
    fixed: onBinding(byLabel),
  },
  {
    fault: 'a labelMap with no labels',
    site: 'is read only with labels',
    says: 'labelMap is read only with labels',
    change: onBinding((b) => { b.labelMap = 'orders-api'; }),
    fixed: onBinding(byLabel),
  },
  {
    fault: 'labels that is not a list',
    site: 'labels must be an array of labels',
    says: 'labels must be an array of labels, such as ["public", "contact"], not "public".',
    change: onBinding((b) => { byLabel(b); b.labels = 'public'; }),
    fixed: onBinding(byLabel),
  },
  {
    fault: 'an empty labels list',
    site: 'labels is an empty list.',
    change: onBinding((b) => { byLabel(b); b.labels = []; }),
    fixed: onBinding(byLabel),
  },
  {
    fault: 'more labels than a binding may name',
    site: 'labels names ${labels.length} labels',
    says: 'labels names 65 labels; it may name at most 64.',
    change: onBinding((b) => { byLabel(b); b.labels = labels(65); }),
    fixed: onBinding(byLabel),
  },
  {
    fault: 'labels with no labelMap',
    site: 'labelMap must be the name of a label map',
    says: 'labelMap must be the name of a label map under the grant file\'s labelMaps, not undefined.',
    change: onBinding((b) => { b.labels = ['public']; }),
    fixed: onBinding(byLabel),
  },
  {
    fault: 'a labelMap the grant file does not name',
    site: 'is not a label map that was loaded.',
    says: 'labelMap "orders" is not a label map that was loaded.',
    change: onBinding((b) => { byLabel(b); b.labelMap = 'orders'; }),
    fixed: onBinding(byLabel),
  },
  {
    fault: 'a label with a capital letter',
    site: 'which is not a label: ',
    says: 'labels[0] is "Public", which is not a label',
    change: onBinding((b) => { byLabel(b); b.labels = ['Public']; }),
    fixed: onBinding(byLabel),
  },
  {
    fault: 'a label named twice',
    site: 'twice. Name each label once.',
    says: 'labels names "public" twice.',
    change: onBinding((b) => { byLabel(b); b.labels = ['public', 'public']; }),
    fixed: onBinding(byLabel),
  },
  {
    fault: 'a label the map does not give',
    site: 'gives that label',
    says: 'gives that label, so nothing would be served under it.',
    change: onBinding((b) => { byLabel(b); b.labels = ['internal']; }),
    fixed: onBinding(byLabel),
  },
  {
    fault: 'a standIn that is neither label nor token',
    site: 'standIn must be "label" or "token"',
    says: 'standIn must be "label" or "token", not "hash".',
    change: onBinding((b) => { byLabel(b); b.standIn = 'hash'; }),
    fixed: onBinding((b) => { byLabel(b); b.standIn = 'token'; }),
  },
  {
    fault: 'a guard that is not an object',
    site: 'guard must be an object such as',
    says: 'guard must be an object such as { "name": "credential-patterns", "outbound": "refuse" }, not "credential-patterns".',
    change: onBinding((b) => { b.guard = 'credential-patterns'; }),
    fixed: onBinding((b) => { b.guard = { name: 'credential-patterns', outbound: 'refuse' }; }),
  },
  {
    fault: 'a guard with no name',
    site: 'guard.name must be the name of a guard',
    says: 'guard.name must be the name of a guard, "credential-patterns" or one under the grant file\'s guards, not undefined.',
    change: onBinding((b) => { b.guard = { outbound: 'refuse' }; }),
    fixed: onBinding((b) => { b.guard = { name: 'credential-patterns', outbound: 'refuse' }; }),
  },
  {
    fault: 'a guard the grant file does not name',
    site: 'is not a guard that was loaded.',
    says: 'guard.name "compliance" is not a guard that was loaded.',
    change: onBinding((b) => { b.guard = { name: 'compliance', outbound: 'refuse' }; }),
    fixed: onBinding((b) => { b.guard = { name: 'credential-patterns', outbound: 'refuse' }; }),
  },
  {
    fault: 'a guard.outbound that is neither replace nor refuse',
    site: 'guard.outbound must be "replace" or "refuse"',
    says: 'guard.outbound must be "replace" or "refuse", not "block".',
    change: onBinding((b) => { b.guard = { name: 'credential-patterns', outbound: 'block' }; }),
    fixed: onBinding((b) => { b.guard = { name: 'credential-patterns', outbound: 'replace' }; }),
  },
];

/** What the page can carry a reason in: its code spans and the lines of its output blocks. */
function pageTexts(): string[] {
  const { lines, blocks } = fencedBlocks(PAGE);
  const fenced = new Set<number>();
  const texts: string[] = [];
  for (const block of blocks) {
    for (let i = block.start; i <= block.start + block.body.length + 1; i++) fenced.add(i);
    if (block.language !== '') continue;
    for (const line of block.body) {
      texts.push(line.trim().replace(/^Error: Failed to load (?:policies|grants) from \S+: /, ''));
    }
  }
  lines.forEach((line, i) => {
    if (fenced.has(i)) return;
    for (const span of line.matchAll(/`([^`]+)`/g)) texts.push(span[1]);
  });
  return texts.filter((text) => text !== '');
}

/** The one `json` block of the page that holds `mark`, parsed and as text. */
function pageJson(mark: string): { text: string; value: Json } {
  const found = fencedBlocks(PAGE).blocks.filter((b) => b.language === 'json' && b.body.join('\n').includes(mark));
  expect(found.map((b) => b.start + 1), `json blocks of the page that hold ${mark}`).toHaveLength(1);
  const text = found[0].body.join('\n');
  return { text, value: JSON.parse(text) };
}

/** Every `throw new Error(` statement of a source file, with the line it starts on. */
function throwSites(file: string): Array<{ line: number; text: string }> {
  const source = fs.readFileSync(path.join(ROOT, 'src', 'broker', file), 'utf-8');
  const sites: Array<{ line: number; text: string }> = [];
  for (const found of source.matchAll(/throw new Error\(/g)) {
    const end = source.indexOf(');\n', found.index);
    sites.push({
      line: source.slice(0, found.index).split('\n').length,
      text: source.slice(found.index, end === -1 ? undefined : end),
    });
  }
  return sites;
}

/** What the loader said of `file`: the reason of its refusal, or null when it loaded. */
async function reasonOf(load: (file: string) => Promise<unknown>, file: string, opening: string): Promise<string | null> {
  try {
    await load(file);
    return null;
  } catch (err) {
    const message = (err as Error).message;
    const head = `${opening} ${file}: `;
    expect(message.startsWith(head), `the refusal opens with "${head}": ${message}`).toBe(true);
    return message.slice(head.length);
  }
}

interface Loader {
  name: string;
  source: string;
  opening: string;
  cases: Case[];
  asides: Aside[];
  /** A copy of the page's valid file, and its text as the page prints it. */
  valid: () => { value: Json; text: string };
  load: (file: string) => Promise<unknown>;
}

describe('docs/use-cases/broker-policy-refused.md carries every refusal of the broker policy loaders', () => {
  const texts = pageTexts();
  let dir: string;
  let count = 0;
  let publicKeyHex: string;

  beforeAll(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-policy-refusals-'));
    // The issuer key a grant file trusts is made here, for the run. No request is verified with it.
    const { publicKey } = crypto.generateKeyPairSync('ed25519');
    publicKeyHex = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  });

  afterAll(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  /** Write `content` as the file `name` of a new folder under the temporary one. */
  function write(name: string, content: unknown, beside?: Record<string, unknown>): string {
    const folder = path.join(dir, String(++count));
    fs.mkdirSync(folder);
    for (const [other, value] of Object.entries(beside ?? {})) {
      fs.writeFileSync(path.join(folder, other), JSON.stringify(value, null, 2));
    }
    const file = path.join(folder, name);
    if (content === A_FOLDER) fs.mkdirSync(file);
    else fs.writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
    return file;
  }

  const policyFile = pageJson('"rules"');
  const pageBinding = pageJson('"grant://');
  /** A grant file this build accepts around the page's binding. The page documents the binding only. */
  const grantFile = (): Json => ({
    version: 1,
    trust: {
      trustedIssuers: ['did:web:issuer.example.test'],
      publicKeys: [{ algorithm: 'Ed25519', publicKeyHex }],
    },
    assertion: { issuer: 'https://broker.example.test', keyId: 'broker-key-1', keyFile: 'assertion.key' },
    providers: {
      'orders-idp': { mode: 'exchange', tokenEndpoint: 'https://idp.example.test/oauth2/v1/token' },
    },
    labelMaps: { 'orders-api': 'orders-api.labels.json' },
    bindings: [JSON.parse(pageBinding.text)],
  });
  const LABEL_MAP = {
    version: 1,
    patterns: [
      { path: 'items[].id', label: 'public' },
      { path: 'items[].customer.*', label: 'contact' },
    ],
  };

  const loaders: Loader[] = [
    {
      name: 'the policy file',
      source: 'policy.ts',
      opening: 'Failed to load policies from',
      cases: POLICY_CASES,
      asides: POLICY_ASIDES,
      valid: () => ({ value: JSON.parse(policyFile.text), text: policyFile.text }),
      load: (file) => new (built('policy.js').PolicyEngine)({ policyFile: file }).loadPolicies(),
    },
    {
      name: 'the bindings of the grant file',
      source: 'grant-policy.ts',
      opening: 'Failed to load grants from',
      cases: GRANT_CASES,
      asides: [],
      valid: () => { const value = grantFile(); return { value, text: JSON.stringify(value, null, 2) }; },
      load: (file) => built('grant-config.js').loadGrantConfig(file),
    },
  ];

  for (const loader of loaders) {
    const fileName = loader.source === 'policy.ts' ? 'broker-policies.json' : 'broker-grants.json';
    const put = (content: unknown): string => write(fileName, content, { 'orders-api.labels.json': LABEL_MAP });

    describe(loader.name, () => {
      it('loads as the page prints it', async () => {
        expect(await reasonOf(loader.load, put(loader.valid().text), loader.opening)).toBeNull();
        expect(PAGE, 'the page names the line the reasons are printed under').toContain(`\`${loader.opening}\``);
      });

      for (const c of loader.cases) {
        const says = c.says ?? (c.site as string);

        it(`${c.fault}: the page carries the refusal, and the fix loads`, async () => {
          const valid = loader.valid();
          const reason = await reasonOf(loader.load, put(c.change(valid.value, valid.text)), loader.opening);
          expect(reason, 'the file with this one fault is refused').not.toBeNull();
          expect(reason).toContain(says);

          const reach = (reason as string).indexOf(says) + says.length;
          const carried = texts.filter((text) => text.length >= reach && (reason as string).startsWith(text));
          expect(
            carried.length,
            `docs/use-cases/broker-policy-refused.md has no code span or output line that begins this ` +
            `reason and runs to the end of "${says}". The loader said: ${reason}`,
          ).toBeGreaterThan(0);

          const fixed = c.fixed ? c.fixed(loader.valid().value) : loader.valid().text;
          expect(await reasonOf(loader.load, put(fixed), loader.opening), 'the file with the fix applied').toBeNull();
        });
      }

      it(`every throw of src/broker/${loader.source} is a case above or a named aside`, () => {
        const sites = throwSites(loader.source);
        expect(sites.length).toBeGreaterThan(0);
        const named = [...loader.cases.filter((c) => c.site !== undefined).map((c) => c.site as string), ...loader.asides.map((a) => a.site)];
        for (const site of new Set(named)) {
          const at = sites.filter((s) => s.text.includes(site));
          expect(at.map((s) => s.line), `throw statements of ${loader.source} that hold ${JSON.stringify(site)}`).toHaveLength(1);
        }
        const unowned = sites
          .filter((s) => !named.some((site) => s.text.includes(site)))
          .map((s) => `src/broker/${loader.source}:${s.line} ${s.text.split('\n').slice(0, 3).join(' ').replace(/\s+/g, ' ')}`);
        expect(
          unowned,
          'a refusal with no case here: add the case, and its row to docs/use-cases/broker-policy-refused.md',
        ).toEqual([]);
      });
    });
  }
});
