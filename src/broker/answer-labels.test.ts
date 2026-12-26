/**
 * Labels: which values of a JSON answer an agent reads by the label a map gives each field, and
 * what stands in for the rest.
 *
 * Every value that must not reach the agent is made when the test runs, and a check on one
 * compares to a boolean, so a failure prints the message and never the value.
 */

import { describe, it, expect } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import * as ts from 'typescript';
import * as answerFields from './answer-fields';
import { AnswerUnreadableError, MAX_FIELD_LIST_ANSWER_BYTES } from './answer-fields';
import {
  LABEL_STAND_IN, MAX_LABEL_PATTERNS, UNLABELLED_STAND_IN, filterByLabels, labelFault,
  labelPatternFault, parseLabelMap, type LabelledAnswer, type LabelMap,
} from './answer-labels';
import { armChannelSpies } from './audit-record.test-support';

/** A value no other test value equals. */
const fresh = () => `v-${crypto.randomBytes(12).toString('hex')}`;

/** A value shaped like a person's contact, made for one test. */
const contact = () => `${fresh()}.${fresh()}@mail.example`;

type Filter = typeof filterByLabels;

/** The map of the fixture: it labels most fields of an orders answer, and not `shipping`. */
const PATTERNS = [
  { path: 'items[].id', label: 'public' },
  { path: 'items[].status', label: 'public' },
  { path: 'items[].tags[]', label: 'public' },
  { path: 'items[].customer.*', label: 'contact' },
  { path: 'items[].customer.phones[]', label: 'contact' },
  { path: 'items[].customer.tier', label: 'public' },
  { path: 'items[].note', label: 'free-text' },
  { path: 'items[].total', label: 'amount' },
  { path: 'page.count', label: 'public' },
  { path: 'page.next', label: 'public' },
];

const mapOf = (patterns: unknown = PATTERNS): LabelMap => parseLabelMap({ version: 1, patterns });

interface Fixture {
  answer: Record<string, any>;
  /** The value of the field the upstream added, which no pattern labels. */
  planted: string;
  /** Every value of the answer the grant does not serve, as text. */
  withheld: string[];
  /** Every value of the answer, as text. */
  all: string[];
}

/** An answer with nested objects and lists, and one new field with a value shaped like a contact. */
function fixture(): Fixture {
  const [name, email, phoneA, phoneB, note] = [fresh(), contact(), fresh(), fresh(), fresh()];
  const planted = contact();
  const total = 100_000 + crypto.randomInt(900_000) + 0.25;
  const [tagA, tagB] = [fresh(), fresh()];
  const answer = {
    items: [
      {
        id: 101,
        status: 'open',
        tags: [tagA, tagB],
        customer: { name, email, phones: [phoneA, phoneB], tier: 'gold' },
        note,
        total,
        // The field the upstream added after the map was written.
        shipping: { contactEmail: planted },
      },
      {
        id: 102,
        status: 'paid',
        tags: [],
        customer: { name, email, phones: [phoneA], tier: 'basic' },
        note: null,
        total: total + 1,
      },
    ],
    page: { count: 2, next: null },
  };
  return {
    answer,
    planted,
    withheld: [name, email, phoneA, phoneB, note, planted],
    all: [name, email, phoneA, phoneB, note, planted, tagA, tagB, String(total), String(total + 1)],
  };
}

/** The labels the fixture's grant names. */
const GRANT_LABELS = ['public', 'amount'];

/**
 * The proof of default deny, run against one filter: what is wrong with how it read the fixture,
 * as a list that is empty when nothing is. The text of a fault names no value.
 */
function defaultDenyFaults(filter: Filter): string[] {
  const f = fixture();
  const spies = armChannelSpies();
  let read: LabelledAnswer;
  let written: string;
  try {
    read = filter(f.answer, mapOf(), GRANT_LABELS);
    written = spies.text();
  } finally {
    spies.restore();
  }
  const body = read.body as typeof f.answer;
  const faults: string[] = [];
  if (body.items[0].shipping.contactEmail !== UNLABELLED_STAND_IN) {
    faults.push('the planted field did not come back as the stand-in of an unlabelled value');
  }
  if (read.unlabelled !== 1) faults.push('the planted field was not counted as unlabelled');
  // The record of a read is made of these counts and nothing else of the answer.
  const record = JSON.stringify({ labelCounts: read.labelCounts, unlabelled: read.unlabelled });
  if (JSON.stringify(read.body).includes(f.planted)) faults.push('the planted value is in the answer');
  if (record.includes(f.planted)) faults.push('the planted value is in the counts');
  if (written.includes(f.planted)) faults.push('the planted value was written to a log');
  return faults;
}

/**
 * The filter, compiled from a copy of its source in which `change` was made. The copy loads the
 * real ./answer-fields and the real crypto, and nothing else.
 */
function filterFromCopy(change: (source: string) => string): Filter {
  const source = fs.readFileSync(path.join(__dirname, 'answer-labels.ts'), 'utf-8');
  const js = ts.transpileModule(change(source), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const module = { exports: {} as Record<string, unknown> };
  const load = (name: string): unknown => {
    if (name === 'crypto') return crypto;
    if (name === './answer-fields') return answerFields;
    throw new Error(`the copy asked for ${name}`);
  };
  // eslint-disable-next-line @typescript-eslint/no-implied-eval
  new Function('require', 'module', 'exports', js)(load, module, module.exports);
  return module.exports.filterByLabels as Filter;
}

/** The statement that withholds a value with no label, and the planted fault that serves it. */
const DENY = 'if (label === undefined) return withholdUnlabelled();';
const ALLOW = 'if (label === undefined) return value;';

describe('labelFault and labelPatternFault: the grammar of a label map', () => {
  it('accepts a lowercase word as a label, and refuses every other shape and the reserved words', () => {
    for (const label of ['public', 'contact', 'free-text', 'pii2', 'a']) {
      expect(labelFault(label), label).toBeUndefined();
    }
    for (const label of ['', 'Public', '2fa', '-x', 'free text', 'a_b', 'x'.repeat(33), 'unlabelled', 'string', 'number', 'boolean', 'null', 7, null, undefined, ['public']]) {
      expect(typeof labelFault(label), String(label)).toBe('string');
    }
  });

  it('accepts a field list\'s paths, and * in place of a member name', () => {
    for (const pattern of ['id', 'customer.name', 'items[].id', 'items[].tags[]', '[].id', '[]', 'customer.*', '*', 'items[].*.id', '*[].id', '*.*']) {
      expect(labelPatternFault(pattern), pattern).toBeUndefined();
    }
  });

  it('refuses every other shape, with text that quotes nothing', () => {
    for (const pattern of ['', '.', 'a.', '.a', 'a..b', 'a[0]', 'a[', '[]a', 'a.[]', 'a*', '*a', '**', 'a.**', 'a[*]', 7, null, undefined, ['id'], {}]) {
      const fault = labelPatternFault(pattern);
      expect(typeof fault, String(pattern)).toBe('string');
      if (typeof pattern === 'string' && pattern.length > 2) expect(fault!.includes(pattern)).toBe(false);
    }
  });
});

describe('parseLabelMap: a map is accepted whole or refused whole', () => {
  const refusal = (raw: unknown): string => {
    try {
      parseLabelMap(raw);
    } catch (err) {
      return (err as Error).message;
    }
    return '';
  };

  it('holds the labels its patterns give and how many patterns it has', () => {
    const map = mapOf();
    expect([...map.labels].sort()).toEqual(['amount', 'contact', 'free-text', 'public']);
    expect(map.patternCount).toBe(PATTERNS.length);
    expect(Object.isFrozen(map)).toBe(true);
  });

  it('accepts a map with no version, and one with no pattern, which labels nothing', () => {
    expect(parseLabelMap({ patterns: [{ path: 'id', label: 'public' }] }).patternCount).toBe(1);
    const empty = parseLabelMap({ patterns: [] });
    expect(empty.labels.size).toBe(0);
    expect(filterByLabels({ id: 1 }, empty, ['public'])).toEqual({
      body: { id: UNLABELLED_STAND_IN }, labelCounts: {}, unlabelled: 1,
    });
  });

  it('refuses a shape that is not a map, a key it does not read, and another version', () => {
    expect(refusal([])).toContain('it must be a JSON object with a "patterns" list, not an array');
    expect(refusal({ patterns: PATTERNS, upstream: 'orders' })).toContain('it has an unknown key "upstream"');
    expect(refusal({ version: 2, patterns: PATTERNS })).toContain('version must be 1 or absent, not 2');
    expect(refusal({ version: 1 })).toContain('patterns must be an array');
    expect(refusal({ patterns: { id: 'public' } })).toContain('patterns must be an array');
  });

  it('refuses the whole map for one pattern it cannot read, naming that pattern', () => {
    const withBad = (bad: unknown) => refusal({ patterns: [...PATTERNS, bad] });
    const at = `patterns[${PATTERNS.length}]`;
    expect(withBad({ path: 'items[0].id', label: 'public' }))
      .toContain(`${at}: path is "items[0].id", which is not a path this build reads`);
    expect(withBad({ path: 'items[].sku', label: 'Public' })).toContain(`${at}: label is "Public", which is not a label`);
    expect(withBad({ path: 'items[].sku', label: 'unlabelled' })).toContain('a stand-in uses this word itself');
    expect(withBad({ path: 'items[].sku' })).toContain(`${at}: label is undefined, which is not a label`);
    expect(withBad({ path: 'items[].sku', label: 'public', note: 'x' })).toContain(`${at}: unknown key "note"`);
    expect(withBad('items[].sku')).toContain(`${at} must be an object with path and label`);
    expect(withBad({ path: 'items[].id', label: 'contact' })).toContain('the path "items[].id" is written twice');
    // eslint-disable-next-line no-sparse-arrays
    expect(refusal({ patterns: [, { path: 'id', label: 'public' }] })).toContain('patterns[0] must be an object');
  });

  it('refuses a map with more patterns than the bound', () => {
    const many = Array.from({ length: MAX_LABEL_PATTERNS + 1 }, (_, i) => ({ path: `f${i}`, label: 'public' }));
    expect(refusal({ patterns: many })).toContain(`it may hold at most ${MAX_LABEL_PATTERNS}`);
    expect(parseLabelMap({ patterns: many.slice(1) }).patternCount).toBe(MAX_LABEL_PATTERNS);
  });
});

describe('filterByLabels: an answer read by label', () => {
  it('serves a value whose label the grant names, and puts the label in place of any other', () => {
    const f = fixture();
    const read = filterByLabels(f.answer, mapOf(), GRANT_LABELS);
    const body = read.body as typeof f.answer;

    expect(body.items.map((i: any) => [i.id, i.status, i.customer.tier])).toEqual([
      [101, 'open', 'gold'],
      [102, 'paid', 'basic'],
    ]);
    expect(body.items[0].tags).toEqual(f.answer.items[0].tags);
    expect(body.items[0].total === f.answer.items[0].total, 'an amount was not served').toBe(true);
    expect(body.page).toEqual({ count: 2, next: null });

    expect(body.items[0].customer).toEqual({
      name: 'stand-in:contact',
      email: 'stand-in:contact',
      phones: ['stand-in:contact', 'stand-in:contact'],
      tier: 'gold',
    });
    expect(body.items[0].note).toBe('stand-in:free-text');
    expect(body.items[1].note).toBe('stand-in:free-text');
    expect(body.items[0].shipping).toEqual({ contactEmail: UNLABELLED_STAND_IN });
  });

  it('keeps the shape of the answer: the same member names in the same order, and each list its length', () => {
    const f = fixture();
    const body = filterByLabels(f.answer, mapOf(), ['public']).body;
    const shape = (value: unknown): unknown => {
      if (Array.isArray(value)) return value.map(shape);
      if (value !== null && typeof value === 'object') {
        return Object.entries(value).map(([name, inner]) => [name, shape(inner)]);
      }
      return 'value';
    };
    expect(shape(body)).toEqual(shape(f.answer));
  });

  it('counts per label the values served and withheld, and the values with no label', () => {
    const f = fixture();
    const read = filterByLabels(f.answer, mapOf(), GRANT_LABELS);
    expect(read.labelCounts).toEqual({
      amount: { served: 2, withheld: 0 },
      // Two names, two addresses and three telephone numbers.
      contact: { served: 0, withheld: 7 },
      'free-text': { served: 0, withheld: 2 },
      // Two ids, two statuses, two tags, two tiers, and the two members of page.
      public: { served: 10, withheld: 0 },
    });
    expect(Object.keys(read.labelCounts)).toEqual(['amount', 'contact', 'free-text', 'public']);
    expect(read.unlabelled).toBe(1);
    const counts = JSON.stringify({ labelCounts: read.labelCounts, unlabelled: read.unlabelled });
    for (const value of f.all) {
      expect(counts.includes(value), 'a value of the answer is in the counts').toBe(false);
    }
  });

  it('withholds a field no pattern labels: the planted field is a stand-in, is counted, and its value is nowhere', () => {
    expect(defaultDenyFaults(filterByLabels)).toEqual([]);
  });

  it('planted fault: with the default flipped to allow in a copy of the filter, the same proof fails', () => {
    const source = fs.readFileSync(path.join(__dirname, 'answer-labels.ts'), 'utf-8');
    expect(source.split(DENY).length - 1, 'the statement the fault replaces is not in the source once').toBe(1);

    // The copy as it is passes, so what fails below is the fault and not the copying.
    expect(defaultDenyFaults(filterFromCopy((s) => s))).toEqual([]);

    const flipped = filterFromCopy((s) => s.replace(DENY, ALLOW));
    expect(defaultDenyFaults(flipped)).toEqual([
      'the planted field did not come back as the stand-in of an unlabelled value',
      'the planted field was not counted as unlabelled',
      'the planted value is in the answer',
    ]);
  });

  it('withholds an unlabelled value at every depth, in every element of a list, whatever the grant names', () => {
    const values = Array.from({ length: 6 }, fresh);
    const answer = {
      a: values[0],
      deep: { deeper: { deepest: [{ b: values[1] }, { b: values[2], c: [values[3], [values[4]]] }] } },
      list: [values[5], 7, true, null],
    };
    const map = mapOf([{ path: 'known', label: 'public' }]);
    const read = filterByLabels(answer, map, ['public']);
    expect(read.body).toEqual({
      a: UNLABELLED_STAND_IN,
      deep: { deeper: { deepest: [{ b: UNLABELLED_STAND_IN }, { b: UNLABELLED_STAND_IN, c: [UNLABELLED_STAND_IN, [UNLABELLED_STAND_IN]] }] } },
      list: [UNLABELLED_STAND_IN, UNLABELLED_STAND_IN, UNLABELLED_STAND_IN, UNLABELLED_STAND_IN],
    });
    expect(read.unlabelled).toBe(9);
    expect(read.labelCounts).toEqual({});
  });

  it('labels values, not subtrees: an object or a list at a labelled path is not served whole', () => {
    const [inside, element] = [fresh(), fresh()];
    const map = mapOf([{ path: 'customer', label: 'public' }, { path: 'tags', label: 'public' }]);
    const read = filterByLabels({ customer: { name: inside }, tags: [element], empty: {}, none: [] }, map, ['public']);
    expect(read.body).toEqual({
      customer: { name: UNLABELLED_STAND_IN },
      tags: [UNLABELLED_STAND_IN],
      empty: {},
      none: [],
    });
    expect(read.unlabelled).toBe(2);
  });

  it('follows the pattern that names a member before the one that wrote *', () => {
    const map = mapOf([
      { path: 'customer.*', label: 'contact' },
      { path: 'customer.tier', label: 'public' },
      { path: '*.id', label: 'public' },
      { path: '*.secret', label: 'credential' },
      { path: 'vault.id', label: 'credential' },
    ]);
    const read = filterByLabels(
      { customer: { tier: 'gold', name: 'n', id: 1, secret: 's' }, vault: { id: 2 }, other: { id: 3, name: 'm' } },
      map,
      ['public'],
    );
    expect(read.body).toEqual({
      // Under `customer`, `customer.*` is followed before `*.id` and `*.secret`.
      customer: { tier: 'gold', name: 'stand-in:contact', id: 'stand-in:contact', secret: 'stand-in:contact' },
      vault: { id: 'stand-in:credential' },
      other: { id: 3, name: UNLABELLED_STAND_IN },
    });
  });

  it('reads an answer that is a list at the top, and member names the prototype also has', () => {
    const map = mapOf([{ path: '[].id', label: 'public' }, { path: 'constructor', label: 'public' }]);
    const top: unknown = JSON.parse('[{"id": 1, "toString": "x"}, {"id": 2}]');
    expect(JSON.stringify(filterByLabels(top, map, ['public']).body))
      .toBe(`[{"id":1,"toString":"${UNLABELLED_STAND_IN}"},{"id":2}]`);
    const proto = filterByLabels(JSON.parse('{"__proto__": "x", "constructor": "y", "valueOf": "z"}'), map, ['public']);
    expect(Object.entries(proto.body as object)).toEqual([
      ['__proto__', UNLABELLED_STAND_IN],
      ['constructor', 'y'],
      ['valueOf', UNLABELLED_STAND_IN],
    ]);
  });

  describe('the stand-in', () => {
    it('carries the label and nothing of the value: values of every type and length get the same one', () => {
      const map = mapOf([{ path: 'v[]', label: 'contact' }]);
      const read = filterByLabels({ v: [fresh(), 'x'.repeat(5000), '', 7, 0.5, true, false, null] }, map, ['public']);
      expect((read.body as { v: string[] }).v).toEqual(Array.from({ length: 8 }, () => 'stand-in:contact'));
      expect(LABEL_STAND_IN.test('stand-in:contact')).toBe(true);
      expect(LABEL_STAND_IN.test(UNLABELLED_STAND_IN)).toBe(true);
      // Not the form of a field list's stand-in, which names a type.
      expect(answerFields.STAND_IN.test('stand-in:contact')).toBe(false);
    });

    it('with a keyed token, is the same for equal values with one label in one answer, and different in the next', () => {
      const f = fixture();
      const first = filterByLabels(f.answer, mapOf(), GRANT_LABELS, { token: true }).body as typeof f.answer;
      const second = filterByLabels(f.answer, mapOf(), GRANT_LABELS, { token: true }).body as typeof f.answer;

      const token = /^stand-in:contact:[0-9a-f]{32}$/;
      expect(first.items[0].customer.name).toMatch(token);
      expect(LABEL_STAND_IN.test(first.items[0].customer.name)).toBe(true);
      expect(first.items[0].customer.name === first.items[1].customer.name, 'one name, two tokens').toBe(true);
      expect(first.items[0].customer.phones[0] === first.items[1].customer.phones[0], 'one number, two tokens').toBe(true);
      expect(first.items[0].customer.name === first.items[0].customer.email, 'two values, one token').toBe(false);
      expect(first.items[0].note).toMatch(/^stand-in:free-text:[0-9a-f]{32}$/);
      expect(first.items[0].customer.name === second.items[0].customer.name, 'a token was carried to the next answer').toBe(false);

      // A served value is served as it is, and the counts are those of a read without tokens.
      expect(first.items[0].id).toBe(101);
      expect(filterByLabels(f.answer, mapOf(), GRANT_LABELS, { token: true }).labelCounts)
        .toEqual(filterByLabels(f.answer, mapOf(), GRANT_LABELS).labelCounts);
    });

    it('never gives an unlabelled value a token, and tells equal values with different labels apart', () => {
      const same = fresh();
      const map = mapOf([{ path: 'a', label: 'contact' }, { path: 'b', label: 'free-text' }, { path: 'c', label: 'contact' }]);
      const body = filterByLabels({ a: same, b: same, c: same, d: same }, map, ['public'], { token: true }).body as Record<string, string>;
      expect(body.d).toBe(UNLABELLED_STAND_IN);
      expect(body.a).toBe(body.c);
      expect(body.a.slice(-32) === body.b.slice(-32), 'two labels, one token').toBe(false);
      expect(JSON.stringify(body).includes(same), 'a withheld value is in the answer').toBe(false);
    });
  });

  describe('an answer it refuses', () => {
    const refused = (body: unknown): boolean => {
      try {
        filterByLabels(body, mapOf(), GRANT_LABELS);
      } catch (err) {
        return err instanceof AnswerUnreadableError;
      }
      return false;
    };

    it('refuses text, a bare JSON string, a value outside JSON, and an answer past the size or depth bound', () => {
      let deep: unknown = 1;
      for (let i = 0; i < 200; i += 1) deep = [deep];
      const cyclic: Record<string, unknown> = {};
      cyclic.self = cyclic;
      for (const body of ['id,customer\n1,x', 'text', Number.NaN, 7n, () => 1, new Date(), deep, cyclic, { pad: 'x'.repeat(MAX_FIELD_LIST_ANSWER_BYTES) }]) {
        expect(refused(body), typeof body).toBe(true);
      }
    });

    it('passes an answer with no body as it is, with nothing counted', () => {
      for (const body of [undefined, '']) {
        expect(filterByLabels(body, mapOf(), GRANT_LABELS)).toEqual({ body, labelCounts: {}, unlabelled: 0 });
      }
    });

    it('says nothing of the answer in what it throws', () => {
      const marker = fresh();
      let message = '';
      try {
        filterByLabels({ items: [{ note: marker, when: new Date() }] }, mapOf(), GRANT_LABELS);
      } catch (err) {
        message = String((err as Error).message) + String((err as Error).stack);
      }
      expect(message).toContain('the answer is not JSON the broker can read');
      expect(message.includes(marker), 'part of the refused answer is in the error').toBe(false);
    });
  });
});
