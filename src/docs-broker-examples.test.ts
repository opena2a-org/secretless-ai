import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { DEFAULT_ASSERTION_KEY_FILE, loadGrantConfig } from './broker/grant-config';
import { GrantPolicy } from './broker/grant-policy';
import { PolicyEngine } from './broker/policy';
import { parseJsonRefusingDuplicates } from './broker/strict-json';
import { fencedBlocks } from './docs-pages.test-support';

/**
 * Every whole policy and grant example of docs/use-cases/run-broker.md is accepted by the loader
 * the broker reads such a file with: `PolicyEngine.loadPolicies` and `loadGrantConfig`. This file
 * checks no field itself; a refusal it reports is the loader's own.
 *
 * docs-grant-fields.test.ts loads the grant examples of every page inside a file it completes with
 * sections of its own, so it does not see that an example lacks one. Here nothing is added.
 *
 * WHICH BLOCKS ARE WHOLE EXAMPLES. A fenced block, of any language, that starts with `{` or `[`,
 * leaves nothing out (it has no `...` and no `…`) and is one of these, tried in this order:
 *
 *   policy file   it writes the member `rules`
 *   rule          it writes two or more of `agentSelector`, `credentialSelector` and `effect`
 *   grant file    it writes the member `bindings`
 *   binding       it writes two or more of `grant`, `match` and `resolve`
 *
 * Every other block is a fragment (one field, or one section of a grant file, shown alone) or no
 * example of either kind (a command, its output, a request body). The members are looked for in the
 * text, so an example that is not well-formed JSON is still an example, and is refused.
 *
 * WHAT IS PASSED ON. The text of the block, as printed, with one exception: the page prints
 * `"publicKeyHex": "<...>"` where the operator writes the issuer's key, and a key made for the run
 * takes that place. A rule is loaded as a policy file that is a list of one rule. A binding goes to
 * `GrantPolicy`, which is where the grant file loader hands its bindings.
 */

/**
 * The grant example names no `keyFile`, so the loader creates the signing key in the home folder,
 * at a path it fixes when it is imported. Hoisted above the imports, this makes that folder a
 * temporary one.
 */
const suite = vi.hoisted(() => {
  const fs = require('fs') as typeof import('fs');
  const os = require('os') as typeof import('os');
  const path = require('path') as typeof import('path');
  const saved = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-broker-examples-'));
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  return { home, saved };
});

afterAll(() => {
  for (const [name, value] of Object.entries(suite.saved)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  fs.rmSync(suite.home, { recursive: true, force: true });
});

const PAGE_NAME = 'docs/use-cases/run-broker.md';
const PAGE = fs.readFileSync(path.join(__dirname, '..', PAGE_NAME), 'utf-8');

type Kind = 'policy file' | 'rule' | 'grant file' | 'binding';
interface Example { kind: Kind; line: number; text: string }

const PUBLIC_KEY_HEX = crypto
  .generateKeyPairSync('ed25519')
  .publicKey.export({ type: 'spki', format: 'der' })
  .subarray(-32)
  .toString('hex');

/** What kind of whole example a block is, by the rule above, or undefined when it is none. */
function kindOf(text: string): Kind | undefined {
  if (!/^\s*[{[]/.test(text) || /\.\.\.|…/.test(text)) return undefined;
  const written = (...names: string[]): number =>
    names.filter((name) => new RegExp(`"${name}"\\s*:`).test(text)).length;
  if (written('rules') === 1) return 'policy file';
  if (written('agentSelector', 'credentialSelector', 'effect') >= 2) return 'rule';
  if (written('bindings') === 1) return 'grant file';
  if (written('grant', 'match', 'resolve') >= 2) return 'binding';
  return undefined;
}

/** The whole examples of a page, each with the line its fence opens on. A block in a list counts too. */
function examplesOf(page: string): Example[] {
  return fencedBlocks(page.replace(/^[ \t]+(?=```)/gm, '')).blocks.flatMap(({ start, body }) => {
    const text = body.join('\n');
    const kind = kindOf(text);
    return kind ? [{ kind, line: start + 1, text }] : [];
  });
}

let files = 0;

/** Write `text` as a file in the temporary folder, and return its path. */
function write(text: string): string {
  const file = path.join(suite.home, `example-${++files}.json`);
  fs.writeFileSync(file, text);
  return file;
}

/** Load an example as the broker does. Rejects with the loader's refusal. */
async function load({ kind, text }: Example): Promise<void> {
  if (kind === 'policy file') {
    await new PolicyEngine({ policyFile: write(text) }).loadPolicies();
  } else if (kind === 'rule') {
    await new PolicyEngine({ policyFile: write(`[${text}]`) }).loadPolicies();
  } else if (kind === 'grant file') {
    if (!DEFAULT_ASSERTION_KEY_FILE.startsWith(suite.home)) {
      throw new Error(`the signing key would be created outside the test's folder: ${DEFAULT_ASSERTION_KEY_FILE}`);
    }
    await loadGrantConfig(write(text.replace(/("publicKeyHex"\s*:\s*)"<[^"]*>"/g, `$1"${PUBLIC_KEY_HEX}"`)));
  } else {
    const parsed = await parseJsonRefusingDuplicates(text);
    if (!parsed.ok) throw new Error(`the binding cannot be parsed: ${JSON.stringify(parsed)}`);
    new GrantPolicy([parsed.value]);
  }
}

/** What is wrong with the examples of `page`, a line for each fault. No policy file or no grant file is one. */
async function faultsOf(page: string): Promise<string[]> {
  const faults: string[] = [];
  const examples = examplesOf(page);
  for (const kind of ['policy file', 'grant file']) {
    if (!examples.some((example) => example.kind === kind)) faults.push(`${PAGE_NAME} no example of a ${kind} was found`);
  }
  for (const example of examples) {
    await load(example).catch((err: Error) => {
      faults.push(`${PAGE_NAME}:${example.line} the broker refuses this ${example.kind}: ${err.message}`);
    });
  }
  return faults;
}

/** The page with one example changed. The text to change must be in it, so a case cannot pass on the page as it is. */
function withExample(example: Example, from: string | RegExp, to: string): string {
  const changed = example.text.replace(from, to);
  expect(changed, `the ${example.kind} at line ${example.line} holds ${from}`).not.toBe(example.text);
  return PAGE.replace(example.text, () => changed);
}

function exampleOf(kind: Kind): Example {
  const found = examplesOf(PAGE).find((example) => example.kind === kind);
  if (!found) throw new Error(`${PAGE_NAME} holds no example of a ${kind}`);
  return found;
}

describe('the policy and grant examples of docs/use-cases/run-broker.md load as printed', () => {
  it('the broker accepts every whole example', async () => {
    const faults = await faultsOf(PAGE);
    expect(faults, `correct the example on the page, not the loader:\n${faults.join('\n')}`).toEqual([]);
  });

  it.each<[string, Kind, string | RegExp, string, string]>([
    ['a renamed field in a policy file', 'policy file', '"credentialSelector"', '"credentialSelectr"', 'unknown field "credentialSelectr"'],
    ['a renamed field in a rule', 'rule', '"agentSelector"', '"agentSelectr"', 'unknown field "agentSelectr"'],
    ['a renamed field in a grant file', 'grant file', '"minTrustLevel"', '"minTrustLevl"', 'unknown field "minTrustLevl"'],
    ['a missing field', 'policy file', /"id": .*\n/, '', 'must have a non-empty "id" string'],
    ['a missing section', 'grant file', /"assertion": \{[^}]*\},/, '', 'assertion must be an object'],
    ['a value of the wrong type', 'policy file', '"maxPerMinute": 30', '"maxPerMinute": "30"', 'maxPerMinute must be a positive number'],
    ['a field at the wrong level', 'grant file', '"trustedIssuers"', '"keyId": "k", "trustedIssuers"', '"keyId"'],
    ['text that is not JSON', 'policy file', '"effect": "allow"', '"effect": "allow",', 'not a single well-formed JSON value'],
  ])('reports %s, with the line and the refusal of the loader', async (_fault, kind, from, to, refusal) => {
    const example = exampleOf(kind);
    const faults = await faultsOf(withExample(example, from, to));
    expect(faults).toHaveLength(1);
    expect(faults[0]).toContain(`${PAGE_NAME}:${example.line} the broker refuses this ${kind}: `);
    expect(faults[0]).toContain(refusal);
  });

  it('reports a page whose examples are no longer found', async () => {
    const missing = ['policy file', 'grant file'].map((kind) => `${PAGE_NAME} no example of a ${kind} was found`);
    expect(await faultsOf(PAGE.replace(/^```/gm, '~~~'))).toEqual(missing);
  });

  it('loads a binding shown alone, and leaves fragments and request bodies out', async () => {
    const page = (text: string): string => `\`\`\`json\n${text}\n\`\`\``;
    const { bindings } = JSON.parse(exampleOf('grant file').text) as { bindings: unknown[] };
    const [binding] = examplesOf(page(JSON.stringify(bindings[0], null, 2)));
    expect(binding.kind).toBe('binding');
    await load(binding);
    await expect(load({ ...binding, text: binding.text.replace('"scope"', '"scoop"') })).rejects.toThrow('"scoop"');

    for (const fragment of [
      '{ "match": { "trustClass": "orders:read" } }',
      '"rules": []',
      '{ "version": 1, "rules": [ ... ] }',
      '{ "grant": "grant://orders-db", "operation": { "method": "GET", "path": "/orders" } }',
    ]) {
      expect(examplesOf(page(fragment)), fragment).toEqual([]);
    }
  });
});
