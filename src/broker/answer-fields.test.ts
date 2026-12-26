/**
 * The field list of a grant: which values of a JSON answer an agent reads, and what stands in
 * for the rest.
 *
 * Every value that must not reach the agent is made when the test runs, and a check on one
 * compares to a boolean, so a failure prints the message and never the value.
 */

import { describe, it, expect } from 'vitest';
import * as crypto from 'crypto';
import {
  AnswerUnreadableError, MAX_FIELD_LIST_ANSWER_BYTES, STAND_IN, fieldPathFault, filterAnswer,
} from './answer-fields';

/** A value no other test value equals. */
const fresh = () => `v-${crypto.randomBytes(12).toString('hex')}`;

function refused(body: unknown, paths: string[] = ['id']): boolean {
  try {
    filterAnswer(body, paths);
  } catch (err) {
    return err instanceof AnswerUnreadableError;
  }
  return false;
}

describe('fieldPathFault: the path grammar', () => {
  it('accepts member names joined by dots, with [] after an array, and [] first for a top-level array', () => {
    for (const path of ['id', 'customer.name', 'items[].id', 'items[].tags[]', 'grid[][]', '[].id', '[]', 'a-b.c_d.$e', 'été[].naïve']) {
      expect(fieldPathFault(path), path).toBeUndefined();
    }
  });

  it('refuses every other shape, with text that quotes nothing', () => {
    for (const path of ['', '.', 'a.', '.a', 'a..b', 'a[0]', 'a[', 'a]', '[]a', 'a.[]', 'a[].', 'items[].*', '*', 'a[]b', 7, null, undefined, ['id'], {}]) {
      const fault = fieldPathFault(path);
      expect(typeof fault, String(path)).toBe('string');
      if (typeof path === 'string' && path.length > 2) expect(fault!.includes(path)).toBe(false);
    }
  });
});

describe('filterAnswer: a listed value is kept, every other is a stand-in', () => {
  it('keeps the structure and the listed values, and replaces the rest by type', () => {
    const [name, note] = [fresh(), fresh()];
    const answer = {
      items: [
        { id: 1, status: 'open', customer: { name, vip: true }, total: 42.5, note, closed: null },
        { id: 2, status: 'paid', customer: { name, vip: false }, total: 7, note: fresh(), closed: null },
      ],
      next: null,
    };

    const { body, replaced } = filterAnswer(answer, ['items[].id', 'items[].status']);
    const got = body as typeof answer;

    expect(got.items.map((i) => [i.id, i.status])).toEqual([[1, 'open'], [2, 'paid']]);
    expect(Object.keys(got)).toEqual(['items', 'next']);
    expect(Object.keys(got.items[0])).toEqual(['id', 'status', 'customer', 'total', 'note', 'closed']);
    expect(Object.keys(got.items[0].customer)).toEqual(['name', 'vip']);
    expect(got.items[0].customer.name).toMatch(/^stand-in:string:[0-9a-f]{32}$/);
    expect(got.items[0].customer.vip).toMatch(/^stand-in:boolean:[0-9a-f]{32}$/);
    expect(got.items[0].total).toMatch(/^stand-in:number:[0-9a-f]{32}$/);
    expect(got.items[0].closed).toMatch(/^stand-in:null:[0-9a-f]{32}$/);
    expect(got.next).toMatch(/^stand-in:null:[0-9a-f]{32}$/);
    // Two names, two flags, two totals, two notes, two closed, and next.
    expect(replaced).toBe(11);
    const text = JSON.stringify(body);
    expect(text.includes(name), 'an unlisted value is in the answer').toBe(false);
    expect(text.includes(note), 'an unlisted value is in the answer').toBe(false);
    expect(text.includes('42.5'), 'an unlisted number is in the answer').toBe(false);
  });

  it('gives equal values one stand-in within an answer, and unequal values different ones', () => {
    const name = fresh();
    const { body } = filterAnswer(
      { a: name, b: name, c: fresh(), n: 1, s: '1', t: true, f: false, z: null, e: '' },
      ['id'],
    );
    const got = body as Record<string, string>;
    expect(got.a === got.b, 'equal values got different stand-ins').toBe(true);
    expect(new Set(Object.values(got)).size).toBe(8);
    for (const value of Object.values(got)) expect(STAND_IN.test(value)).toBe(true);
    // A stand-in's length says nothing of the value's.
    expect(new Set(Object.values(got).filter((v) => v.startsWith('stand-in:string:')).map((v) => v.length)).size).toBe(1);
  });

  it('gives the same value a different stand-in in another answer', () => {
    const answer = { name: fresh(), flag: true, nothing: null };
    const first = filterAnswer(answer, ['id']).body as Record<string, string>;
    const second = filterAnswer(answer, ['id']).body as Record<string, string>;
    for (const member of Object.keys(answer)) {
      expect(first[member] === second[member], `${member} has one stand-in in two answers`).toBe(false);
    }
  });

  it('a path names values, not subtrees: an object or array at a listed path is not released whole', () => {
    const [name, tag] = [fresh(), fresh()];
    const { body, replaced } = filterAnswer(
      { customer: { name }, tags: [tag], id: 9 },
      ['customer', 'tags', 'id'],
    );
    const text = JSON.stringify(body);
    expect(text.includes(name) || text.includes(tag), 'a subtree was released whole').toBe(false);
    expect((body as { id: number }).id).toBe(9);
    expect(replaced).toBe(2);

    const named = filterAnswer({ customer: { name }, tags: [tag] }, ['customer.name', 'tags[]']);
    expect(named.body).toEqual({ customer: { name }, tags: [tag] });
    expect(named.replaced).toBe(0);
  });

  it('reads a top-level array, nested arrays, and a path only where the shape matches it', () => {
    expect(filterAnswer([{ id: 1 }, { id: 2 }], ['[].id'])).toEqual({ body: [{ id: 1 }, { id: 2 }], replaced: 0 });
    expect(filterAnswer([[1, 2], [3]], ['[][]'])).toEqual({ body: [[1, 2], [3]], replaced: 0 });
    // `items.id` names a member of an object; `items` is an array here, so nothing is named.
    expect(filterAnswer({ items: [{ id: 1 }] }, ['items.id']).replaced).toBe(1);
    // `items[].id` names the elements of an array; `items` is an object here.
    expect(filterAnswer({ items: { id: 1 } }, ['items[].id']).replaced).toBe(1);
    // A scalar at the top is named by no path.
    expect(filterAnswer(7, ['id']).body).toMatch(/^stand-in:number:[0-9a-f]{32}$/);
  });

  it('matches member names as written, so a name on Object.prototype finds no path', () => {
    const answer = JSON.parse('{"__proto__":{"id":"x"},"constructor":"c","id":"kept"}');
    const { body, replaced } = filterAnswer(answer, ['id']);
    const got = body as Record<string, unknown>;
    expect(Object.keys(got)).toEqual(['__proto__', 'constructor', 'id']);
    expect(got.id).toBe('kept');
    expect(replaced).toBe(2);
    expect(Object.getPrototypeOf(got)).toBe(Object.prototype);
  });

  it('returns an answer with no body as it is', () => {
    expect(filterAnswer('', ['id'])).toEqual({ body: '', replaced: 0 });
    expect(filterAnswer(undefined, ['id'])).toEqual({ body: undefined, replaced: 0 });
  });
});

describe('filterAnswer: an answer it cannot read field by field is refused whole', () => {
  it('refuses text, and a bare JSON string, which the worker cannot tell from text', () => {
    expect(refused('plain text answer')).toBe(true);
    expect(refused('<html>id</html>')).toBe(true);
    expect(refused(' ')).toBe(true);
  });

  it('refuses a value outside the JSON value space', () => {
    for (const body of [
      { when: new Date(0) }, { n: Number.NaN }, { n: Infinity }, { f: () => 1 }, { b: 1n },
      { u: undefined }, new Map([['id', 1]]), [1, , 3], Buffer.from('id'), Symbol('id'),
    ]) {
      expect(refused(body)).toBe(true);
    }
    const cycle: Record<string, unknown> = { id: 1 };
    cycle.self = cycle;
    expect(refused(cycle)).toBe(true);
  });

  it('refuses an answer past the size bound or the depth bound, and reads one just inside', () => {
    const big = { id: 1, pad: 'x'.repeat(MAX_FIELD_LIST_ANSWER_BYTES) };
    expect(refused(big)).toBe(true);
    const fits = { id: 1, pad: 'x'.repeat(MAX_FIELD_LIST_ANSWER_BYTES - 64) };
    expect(filterAnswer(fits, ['id']).replaced).toBe(1);

    let deep: unknown = 1;
    for (let i = 0; i < 200; i += 1) deep = [deep];
    expect(refused(deep)).toBe(true);
  });

  it('says nothing of the answer in what it throws', () => {
    const marker = fresh();
    let message = '';
    try {
      filterAnswer(`not JSON ${marker}`, ['id']);
    } catch (err) {
      message = String((err as Error).message) + String((err as Error).stack);
    }
    expect(message).not.toBe('');
    expect(message.includes(marker), 'the refusal quotes the answer').toBe(false);
  });
});
