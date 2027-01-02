/**
 * The second guard on the broker's path (./proxy-guard): the seam, the two guard forms, and
 * the guard on a broker an operator starts.
 *
 * Every value that stands for a secret is made when the test runs, from pieces and random
 * bytes, and no file holds one whole. None has the shape of a provider's token: the planted
 * value is a made-up variable name with `TOKEN` in it, an equals sign and random hex, which the
 * built-in guard matches with its `secret-assignment` class, or a made-up prefix and random hex,
 * which only a pattern built in this file matches. A private key block is its first and last
 * line, joined from pieces, around lines of random bytes that no program reads as a key. A check
 * on one compares to a boolean, so a failure prints the message and never the value.
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import * as zlib from 'zlib';

import { startDaemon, type DaemonOptions } from './daemon';
import { startListening } from './start-listening.test-support';
import type { BrokerServer } from './server';
import { verifyAuditLog } from './audit';
import { GrantPolicy } from './grant-policy';
import { loadGrantConfig } from './grant-config';
import { CREDENTIAL_PATTERNS, TRANSCRIPT_LOCAL_PATTERNS } from '../patterns';
import { armChannelSpies, type ChannelSpies } from './audit-record.test-support';
import { resolveDownstreamUrl } from './worker';
import { PROXY_METHODS } from './proxy';
import {
  GUARD_STAND_IN,
  commandGuard,
  credentialPatternsGuard,
  decodedPathForms,
  queryMembersAsSent,
  guardStandIn,
  guardValues,
  patternsGuard,
  type Guard,
} from './proxy-guard';
import type { Atx } from '@opena2a/atx-verify' with { 'resolution-mode': 'import' };

// @opena2a/atx-verify is ESM-only and this file compiles as CommonJS, so its values load
// through require(esm), as in proxy.test.ts.
const { canonicalPayloadV11 } = require('@opena2a/atx-verify') as typeof import(
  '@opena2a/atx-verify',
  { with: { 'resolution-mode': 'import' } }
);

const join = (...parts: string[]): string => parts.join('');

/** The prefix of a fixture key: made up, and no provider's. */
const FIXTURE_PREFIX = join('zq', 'x', '_');
/** The expression only this file's guards hold: the fixture prefix and 24 hex characters. */
const FIXTURE_PATTERN = { id: 'fixture-key', regex: new RegExp(join(FIXTURE_PREFIX, '[0-9a-f]', '{24}')) };
/** A fixture key, new on every call. */
const fixtureKey = (): string => join(FIXTURE_PREFIX, crypto.randomBytes(12).toString('hex'));
/** The random part of a value, which is what must not be found anywhere. */
const randomPart = (): string => crypto.randomBytes(16).toString('hex');
/** A secret-named variable assignment around `random`: what the built-in guard matches. */
const assignment = (random: string): string => join('SERVICE_', 'TOK', 'EN', '=', random);
/** The same assignment written with `gap` inside the variable's name. */
const brokenAssignment = (random: string, gap: string): string => join('SERVICE_', 'TOK', gap, 'EN', '=', random);
/** The variable's name alone, as a query parameter's name carries it. */
const ASSIGNED_NAME = join('SERVICE_', 'TOK', 'EN');

const has = (haystack: string, needle: string): boolean => haystack.includes(needle);

/** More characters than `secret-assignment` reads of one value (512): 600 of random hex. */
const pastTheBound = (): string => crypto.randomBytes(300).toString('hex');
/** What a value may go on with past the letters, digits, `_` and `-` of a key: one of these, then more. */
const VALUE_MARKS = ['', '/', '+', '=', '.', ':', ','];

/** The first or the last line of a private key block, made of pieces: no file holds one whole. */
const keyLine = (edge: 'BEGIN' | 'END', kind = ''): string => join('-----', edge, ' ', kind, 'PRIV', 'ATE', ' ', 'KEY', '-----');
/** Three lines of random bytes in base64, as the lines between hold a key. No program reads them as one. */
const keyBody = (): string[] => [0, 1, 2].map(() => crypto.randomBytes(48).toString('base64'));
/** A private key block: its first line, `body` and its last line, with `lineBreak` between the lines. */
const keyBlock = (body: readonly string[], lineBreak = '\n', kind = ''): string =>
  [keyLine('BEGIN', kind), ...body, keyLine('END', kind)].join(lineBreak);
/** Whether `text` holds a line of `body`, or the words a first and a last line of a key block end with. */
const hasKeyText = (text: string, body: readonly string[]): boolean =>
  body.some((line) => has(text, line)) || has(text, keyLine('END').slice(-16));

describe('guardValues: the seam', () => {
  const guard = patternsGuard([FIXTURE_PATTERN]);

  it('replaces a match inside free text by a stand-in that names its class, and counts it', async () => {
    const key = fixtureKey();
    const read = await guardValues(guard, 'inbound', [{ rows: [{ id: 7, note: `ask for ${key} at the desk` }] }]);

    expect(read.ok).toBe(true);
    if (!read.ok) return;
    expect(read.values[0]).toEqual({ rows: [{ id: 7, note: 'ask for stand-in:guard:fixture-key at the desk' }] });
    expect(read.matches).toEqual({ 'fixture-key': 1 });
    expect(read.changed).toEqual([true]);
    expect(has(JSON.stringify(read), key), 'the reading holds the planted value').toBe(false);
    expect(GUARD_STAND_IN.test(guardStandIn('fixture-key'))).toBe(true);
  });

  it('reads text, member names, every element of a list, and each value it is handed', async () => {
    const [a, b, c, d] = [fixtureKey(), fixtureKey(), fixtureKey(), fixtureKey()];
    const read = await guardValues(guard, 'outbound', [`/orders/${a}`, { [b]: 'x' }, [c, `${d} ${d}`], undefined]);

    expect(read.ok).toBe(true);
    if (!read.ok) return;
    expect(read.values).toEqual([
      '/orders/stand-in:guard:fixture-key',
      { 'stand-in:guard:fixture-key': 'x' },
      ['stand-in:guard:fixture-key', 'stand-in:guard:fixture-key stand-in:guard:fixture-key'],
      undefined,
    ]);
    expect(read.matches).toEqual({ 'fixture-key': 5 });
    expect(read.changed).toEqual([true, true, true, false]);
  });

  it('leaves a value with no match as it is, and hands nothing to the guard when there is no text', async () => {
    const body = { id: 1, ok: true, none: null, list: ['plain'] };
    const read = await guardValues(guard, 'inbound', [body]);
    expect(read).toEqual({ ok: true, values: [body], changed: [false], matches: {} });

    let called = 0;
    const counting: Guard = { timeoutMs: 100, read: () => { called += 1; return []; } };
    expect(await guardValues(counting, 'inbound', [undefined, null, true])).toMatchObject({ ok: true, matches: {} });
    expect(called).toBe(0);
  });

  it('an empty text is no text: values that hold no other start no reading, and the guard is handed none', async () => {
    const handed: string[][] = [];
    const counting: Guard = {
      timeoutMs: 1000,
      read: (texts) => {
        handed.push([...texts]);
        return guard.read(texts, 'inbound', new AbortController().signal);
      },
    };
    // An empty answer, and answers whose every string and member name is empty.
    for (const value of ['', [''], { '': '' }, { '': ['', null, true] }]) {
      expect(await guardValues(counting, 'inbound', [value]), JSON.stringify(value)).toEqual(
        { ok: true, values: [value], changed: [false], matches: {} },
      );
    }
    expect(await guardValues(counting, 'inbound', ['', undefined, { '': '' }])).toMatchObject({ ok: true, matches: {} });
    expect(handed, 'the guard was asked to read').toEqual([]);
    // A guard that would fail on any reading is not reached either.
    const failing: Guard = { timeoutMs: 1000, read: () => { throw new Error('read'); } };
    expect(await guardValues(failing, 'inbound', [''])).toEqual({ ok: true, values: [''], changed: [false], matches: {} });

    // Beside other text an empty one is kept where it is, and a finding lands in the text it names.
    const key = fixtureKey();
    const read = await guardValues(counting, 'inbound', [{ '': '', a: '', note: `was ${key}` }, '', ['', key]]);
    expect(read).toEqual({
      ok: true,
      values: [{ '': '', a: '', note: 'was stand-in:guard:fixture-key' }, '', ['', 'stand-in:guard:fixture-key']],
      changed: [true, false, true],
      matches: { 'fixture-key': 2 },
    });
    expect(handed).toHaveLength(1);
    expect(handed[0].map((text) => (has(text, key) ? 'key' : text))).toEqual(['a', 'note', 'key', 'key']);
  });

  it('replaces a number whole when a rule matches its text', async () => {
    const digits: Guard = {
      timeoutMs: 100,
      read: (texts) => texts.flatMap((text, index) => (/^\d{8}$/.test(text) ? [{ text: index, start: 2, end: 6, class: 'long-number' }] : [])),
    };
    const read = await guardValues(digits, 'inbound', [{ n: 12345678, m: 12 }]);
    expect(read).toMatchObject({ ok: true, values: [{ n: 'stand-in:guard:long-number', m: 12 }], matches: { 'long-number': 1 } });
  });

  it('a guard that throws is a fault, not a pass, and nothing it threw is in the fault', async () => {
    const key = fixtureKey();
    const throwing: Guard = { timeoutMs: 100, read: () => { throw new Error(`could not read ${key}`); } };
    const rejecting: Guard = { timeoutMs: 100, read: () => Promise.reject(new Error(key)) };
    for (const broken of [throwing, rejecting]) {
      const read = await guardValues(broken, 'inbound', [{ note: key }]);
      expect(read).toEqual({ ok: false, fault: 'failed' });
    }
  });

  it('a guard that exceeds its time bound is a fault: one that never answers, and one that held the thread', async () => {
    const never: Guard = { timeoutMs: 60, read: () => new Promise(() => undefined) };
    expect(await guardValues(never, 'inbound', [{ note: fixtureKey() }])).toEqual({ ok: false, fault: 'timed-out' });

    const busy: Guard = {
      timeoutMs: 20,
      read: () => {
        const until = performance.now() + 60;
        while (performance.now() < until) { /* hold the thread past the bound */ }
        return [];
      },
    };
    expect(await guardValues(busy, 'inbound', [{ note: fixtureKey() }])).toEqual({ ok: false, fault: 'timed-out' });
  });

  it('a guard told its bound has passed is told through the signal', async () => {
    let aborted = false;
    const listening: Guard = {
      timeoutMs: 40,
      read: (_texts, _direction, signal) => new Promise(() => { signal.addEventListener('abort', () => { aborted = true; }); }),
    };
    await guardValues(listening, 'outbound', ['text']);
    expect(aborted).toBe(true);
  });

  it('an answer that is not a list of findings inside the texts is a fault', async () => {
    const answers: unknown[] = [
      undefined,
      'no',
      [{ text: 5, start: 0, end: 1, class: 'x' }],
      [{ text: 0, start: 0, end: 999, class: 'x' }],
      [{ text: 0, start: 2, end: 2, class: 'x' }],
      [{ text: 0, start: 0, end: 1, class: 'Not A Class' }],
      [{ text: 0, start: 0, end: 1 }],
      [null],
    ];
    for (const answer of answers) {
      const odd: Guard = { timeoutMs: 100, read: () => answer as never };
      expect(await guardValues(odd, 'inbound', ['text']), JSON.stringify(answer)).toEqual({ ok: false, fault: 'failed' });
    }
  });

  it('a value it cannot read whole is a fault: outside JSON, too deep, too large, or names that collide', async () => {
    let deep: unknown = 'x';
    for (let i = 0; i < 200; i += 1) deep = [deep];
    const key = fixtureKey();
    const unreadable: unknown[] = [
      { when: new Date() },
      { n: Number.NaN },
      deep,
      { big: 'a'.repeat(1024 * 1024 + 1) },
      // Two names that are the same once the key in each is replaced.
      { [key]: 1, [fixtureKey()]: 2 },
    ];
    for (const value of unreadable) {
      expect(await guardValues(guard, 'inbound', [value])).toEqual({ ok: false, fault: 'unreadable' });
    }
  });

  it('asked to replace whole, a string that holds a match is one stand-in, counted once, and others are kept', async () => {
    const [a, b] = [fixtureKey(), fixtureKey()];
    const read = await guardValues(guard, 'outbound', [`name=${a} and ${b}`, 'name=plain'], true);
    expect(read).toEqual({
      ok: true,
      values: ['stand-in:guard:fixture-key', 'name=plain'],
      changed: [true, false],
      matches: { 'fixture-key': 1 },
    });
  });

  it('a pattern that names what ends its value is replaced through that end, and to the end of the text where none follows', async () => {
    const closed = patternsGuard([{ ...FIXTURE_PATTERN, through: /;end/ }]);
    const [first, second, after, open] = [randomPart(), randomPart(), randomPart(), randomPart()];
    const read = await guardValues(closed, 'inbound', [
      join('ask for ', fixtureKey(), ' ', first, '\n+/', second, ';end at the desk;end ', after),
      join('ask for ', fixtureKey(), ' ', open, '\nat the desk'),
      join(fixtureKey(), ';end and ', fixtureKey(), first, ';en'),
    ]);

    expect(read.ok).toBe(true);
    if (!read.ok) return;
    expect(read.values[0] === `ask for stand-in:guard:fixture-key at the desk;end ${after}`, 'a value that states its end').toBe(true);
    expect(read.values[1] === 'ask for stand-in:guard:fixture-key', 'a value that states no end').toBe(true);
    expect(read.values[2] === 'stand-in:guard:fixture-key and stand-in:guard:fixture-key', 'two values, the second with no end').toBe(true);
    expect(read.matches).toEqual({ 'fixture-key': 4 });
  });

  it('overlapping findings are one replacement, under the class of the first', async () => {
    const overlapping: Guard = {
      timeoutMs: 100,
      read: () => [
        { text: 0, start: 2, end: 6, class: 'first' },
        { text: 0, start: 4, end: 9, class: 'second' },
      ],
    };
    const read = await guardValues(overlapping, 'inbound', ['0123456789']);
    expect(read).toMatchObject({ ok: true, values: ['01stand-in:guard:first9'], matches: { first: 1 } });
  });
});

describe('decodedPathForms: a path as the upstream reads it', () => {
  /** The audience of the binding the path is sent under. */
  const AUDIENCE = 'https://api.example.test';
  const forms = (written: unknown, audience = AUDIENCE): string[] | undefined => decodedPathForms(written, audience);

  it('a path with nothing encoded has no other form', () => {
    expect(forms('/orders/41')).toEqual([]);
    expect(forms('/orders?status=open')).toEqual([]);
  });

  it('a percent-encoded path is also read decoded, once', () => {
    expect(forms('/orders/a%3Db')).toEqual(['/orders/a=b']);
    expect(forms('/orders/caf%C3%A9')).toEqual(['/orders/caf\u00e9']);
    // Encoded twice: the upstream decodes once and reads `a%3Db`.
    expect(forms('/orders/a%253Db')).toEqual(['/orders/a%3Db']);
  });

  it('a query the path carries is also read as a form, with + as a space', () => {
    expect(forms('/orders?note=a+b%3Dc')).toEqual(['/orders?note=a+b=c', 'note=a b=c']);
    expect(forms('/a+b/orders')).toEqual([]);
  });

  it('a path the worker sends otherwise than written is also read as it is sent, and that decoded', () => {
    // A tab or a line break inside a path is removed when the path is resolved as a URL.
    expect(forms('/orders/a\nb')).toEqual(['/orders/ab']);
    expect(forms('/orders/a\r\nb\tc')).toEqual(['/orders/abc']);
    expect(forms('/orders/a\tb%3Dc')).toEqual(['/orders/a\tb=c', '/orders/ab%3Dc', '/orders/ab=c']);
    expect(forms('/orders?no\nte=a+b')).toEqual(['no\nte=a b', '/orders?note=a+b', 'note=a b']);
    // A backslash is sent as a slash, and a space percent-encoded.
    expect(forms('/orders\\41')).toEqual(['/orders/41']);
    expect(forms('/orders/a b')).toEqual(['/orders/a%20b']);
    // Every one of them is what the worker's own resolving makes of the path.
    for (const written of ['/orders/a\nb', '/orders/a\r\nb\tc', '/orders\\41', '/orders/a b']) {
      const url = resolveDownstreamUrl(AUDIENCE, written);
      expect(forms(written)![0], JSON.stringify(written)).toBe(url.pathname + url.search);
    }
  });

  it('a path that names the audience\'s own host is read as the worker sends it, without the host', () => {
    // A backslash after the first slash, or a tab or a line break between two slashes, makes
    // the path name a host. The worker sends the one that names the audience's own.
    const named = ['/\\api.example.test', '/\t/api.example.test', '/\n\\api.example.test', '/\\API.example.test:443'];
    for (const prefix of named) {
      expect(forms(`${prefix}/orders/41`), JSON.stringify(prefix)).toEqual(['/orders/41']);
      expect(forms(`${prefix}/orders/a\tb%3Dc`), JSON.stringify(prefix)).toEqual(
        [`${prefix}/orders/a\tb=c`, '/orders/ab%3Dc', '/orders/ab=c'],
      );
      const url = resolveDownstreamUrl(AUDIENCE, `${prefix}/orders/a\nb`);
      expect(forms(`${prefix}/orders/a\nb`), JSON.stringify(prefix)).toEqual([url.pathname + url.search]);
    }
    // The host is the audience's, whatever it is: a port is part of it.
    expect(forms('/\\127.0.0.1:8443/orders/a\nb', 'http://127.0.0.1:8443')).toEqual(['/orders/ab']);
  });

  it('a path the worker refuses has no forms to read, which is not the same as none', () => {
    const refused = [
      '//other.example.test/a\nb',
      '/\\other.example.test/orders',
      '/\t/other.example.test/orders',
      '/\\api.example.test:8443/orders',
      'orders',
      '',
      'https://api.example.test/orders',
    ];
    for (const written of refused) {
      expect(() => resolveDownstreamUrl(AUDIENCE, written), JSON.stringify(written)).toThrow();
      expect(forms(written), JSON.stringify(written)).toBeUndefined();
    }
    // The same path is another host's under another audience.
    expect(forms('/\\127.0.0.1:8443/orders', 'http://127.0.0.1:9443')).toBeUndefined();
    // A path that is not text is not sent either, and neither is any path to no audience.
    for (const written of [undefined, null, 41, ['/orders'], { path: '/orders' }]) {
      expect(forms(written), JSON.stringify(written)).toBeUndefined();
    }
    expect(forms('/orders', 'not a url')).toBeUndefined();
  });

  it('a path that does not decode has no forms to read, which is not the same as none', () => {
    for (const path of ['/orders/%', '/orders/%Z1', '/orders/%4', '/orders/%FF', '/orders/%C3%28', '/orders?q=%E0%A4']) {
      expect(forms(path), path).toBeUndefined();
    }
  });
});

describe('queryMembersAsSent: a query as the worker sends it', () => {
  it('is each member by its name and the text of its value, as the worker writes them', () => {
    expect(queryMembersAsSent(undefined)).toEqual([]);
    expect(queryMembersAsSent({ status: 'open', page: 2, tags: ['a', 'b'] })).toEqual([
      ['status', 'open'], ['page', '2'], ['tags', 'a,b'],
    ]);
    // The worker's own writing of the same query.
    const url = new URL('https://api.example.test/orders');
    for (const [k, v] of Object.entries({ status: 'open', page: 2, tags: ['a', 'b'] })) url.searchParams.set(k, v as string);
    expect([...url.searchParams]).toEqual(queryMembersAsSent({ status: 'open', page: 2, tags: ['a', 'b'] }));
  });

  it('a value with no text to send has no members to read, which is not the same as none', () => {
    expect(queryMembersAsSent({ q: { toString: 1 } })).toBeUndefined();
  });
});

describe('patternsGuard and the built-in credential-patterns guard', () => {
  it('refuses a list it cannot apply whole', () => {
    expect(() => patternsGuard([])).toThrow('at least one pattern');
    expect(() => patternsGuard([{ id: 'Not A Class', regex: /x/ }])).toThrow('is not a class');
  });

  it('the built-in guard is the shared catalog and the two transcript patterns, each under its id', async () => {
    const guard = await credentialPatternsGuard();
    expect(guard.timeoutMs).toBe(2000);
    // Every id of the catalog is a class, or the guard would not have been built.
    expect(CREDENTIAL_PATTERNS.length).toBeGreaterThan(0);
    expect(TRANSCRIPT_LOCAL_PATTERNS.map((p) => p.id)).toContain('secret-assignment');

    const random = randomPart();
    const read = await guardValues(guard, 'inbound', [{ note: `set ${assignment(random)} and retry` }]);
    expect(read).toMatchObject({
      ok: true,
      values: [{ note: 'set stand-in:guard:secret-assignment and retry' }],
      matches: { 'secret-assignment': 1 },
    });
    expect(has(JSON.stringify(read), random)).toBe(false);
  });

  it('a value longer than its pattern matches is replaced to its end, and counted once', async () => {
    const guard = patternsGuard([FIXTURE_PATTERN]);
    // The fixture pattern matches 24 characters after the prefix. The value goes on past them.
    for (const mark of VALUE_MARKS) {
      const tail = randomPart();
      const read = await guardValues(guard, 'inbound', [`ask for ${fixtureKey()}${mark}${tail} at the desk`]);
      expect(read, `the value goes on with ${JSON.stringify(mark)}`).toMatchObject({
        ok: true,
        values: ['ask for stand-in:guard:fixture-key at the desk'],
        matches: { 'fixture-key': 1 },
      });
      expect(has(JSON.stringify(read), tail), 'the end of the value is in the reading').toBe(false);
    }
  });

  it('a match ends at white space, a quote or a backtick, and what follows is kept', async () => {
    const guard = patternsGuard([FIXTURE_PATTERN]);
    for (const end of [' ', '\n', '\t', '"', "'", '`']) {
      const read = await guardValues(guard, 'inbound', [`${fixtureKey()}${end}kept`]);
      expect(read, `the value ends at ${JSON.stringify(end)}`).toMatchObject({
        ok: true,
        values: [`stand-in:guard:fixture-key${end}kept`],
        matches: { 'fixture-key': 1 },
      });
    }
  });

  it('two values with no such character between them are one replacement, counted once', async () => {
    const guard = patternsGuard([FIXTURE_PATTERN]);
    const read = await guardValues(guard, 'inbound', [`keys ${fixtureKey()},${fixtureKey()} and ${fixtureKey()}`]);
    expect(read).toMatchObject({
      ok: true,
      values: ['keys stand-in:guard:fixture-key and stand-in:guard:fixture-key'],
      matches: { 'fixture-key': 2 },
    });
  });

  it('the built-in guard replaces an assigned value longer than its pattern reads, to its end', async () => {
    const guard = await credentialPatternsGuard();
    for (const mark of VALUE_MARKS) {
      const tail = randomPart();
      const text = `set ${assignment(join(pastTheBound(), mark, tail))} and retry`;
      const read = await guardValues(guard, 'inbound', [{ note: text }]);
      expect(read, `the value goes on with ${JSON.stringify(mark)}`).toMatchObject({
        ok: true,
        values: [{ note: 'set stand-in:guard:secret-assignment and retry' }],
        matches: { 'secret-assignment': 1 },
      });
      expect(has(JSON.stringify(read), tail), 'the end of the value is in the reading').toBe(false);
    }
  });
});

describe('the built-in credential-patterns guard and a private key block', () => {
  it('a private key block is replaced from its first line through its last, and counted once', async () => {
    const guard = await credentialPatternsGuard();
    expect(CREDENTIAL_PATTERNS.map((p) => p.id)).toContain('pem-private-key');

    for (const kind of ['', 'RSA ', 'EC ', 'DSA ', 'OPENSSH ']) {
      // A line break, the two of a file written on another system, one written out as the two
      // characters a quoted text holds, and a space.
      for (const lineBreak of ['\n', '\r\n', '\\n', ' ']) {
        const body = keyBody();
        const read = await guardValues(guard, 'inbound', [{ note: join('the key is\n', keyBlock(body, lineBreak, kind), '\nkeep it safe') }]);

        const where = `a ${kind}key whose lines are joined by ${JSON.stringify(lineBreak)}`;
        expect(read.ok, where).toBe(true);
        if (!read.ok) return;
        const note = (read.values[0] as { note: string }).note;
        expect(hasKeyText(note, body), `${where}: lines of the key were left in the text`).toBe(false);
        expect(note === 'the key is\nstand-in:guard:pem-private-key\nkeep it safe', where).toBe(true);
        expect(read.matches, where).toEqual({ 'pem-private-key': 1 });
      }
    }
  });

  it('a private key block with no last line is replaced to the end of the text', async () => {
    const guard = await credentialPatternsGuard();
    const body = keyBody();
    const cut = [keyLine('BEGIN'), ...body].join('\n');
    const read = await guardValues(guard, 'inbound', [join('the key is\n', cut), join(cut, '\nkeep it safe')]);

    expect(read.ok).toBe(true);
    if (!read.ok) return;
    expect(hasKeyText(JSON.stringify(read.values), body), 'lines of the key were left in the text').toBe(false);
    expect(read.values[0] === 'the key is\nstand-in:guard:pem-private-key').toBe(true);
    expect(read.values[1] === 'stand-in:guard:pem-private-key').toBe(true);
    expect(read.matches).toEqual({ 'pem-private-key': 2 });
  });

  it('a last line in another text does not end a block: each text is read alone', async () => {
    const guard = await credentialPatternsGuard();
    const body = keyBody();
    const read = await guardValues(guard, 'inbound', [
      { first: [keyLine('BEGIN'), ...body.slice(0, 2)].join('\n'), second: join(body[2], '\n', keyLine('END'), '\nkept') },
    ]);

    expect(read.ok).toBe(true);
    if (!read.ok) return;
    const { first, second } = read.values[0] as { first: string; second: string };
    expect(first === 'stand-in:guard:pem-private-key', 'the cut block is replaced to the end of its text').toBe(true);
    expect(has(first, body[0]) || has(first, body[1]), 'lines of the key were left in the text').toBe(false);
    // No first line is in the second text, so no rule describes it: it is kept as written.
    expect(second === join(body[2], '\n', keyLine('END'), '\nkept')).toBe(true);
    expect(read.matches).toEqual({ 'pem-private-key': 1 });
  });

  it('many first lines of a key block before one last line are one finding of the guard\'s own read', async () => {
    const guard = await credentialPatternsGuard();
    // The guard's own `read`, not `guardValues`: that answers `timed-out` past the guard's
    // bound, so a reading through it is bound by the clock of the machine the test runs on.
    // What holds the reading to one search for the last line is that the block is one finding,
    // from the first of its first lines through its last line.
    const block = join(join(keyLine('BEGIN'), '\n').repeat(30_000), keyLine('END'));
    const findings = await guard.read([join(block, ' kept')], 'inbound', new AbortController().signal);

    expect(findings).toEqual([{ text: 0, start: 0, end: block.length, class: 'pem-private-key' }]);
  });

  it('two private key blocks in one text are replaced whole, and the text between and after them is kept', async () => {
    const guard = await credentialPatternsGuard();
    const [first, second] = [keyBody(), keyBody()];
    const read = await guardValues(guard, 'inbound', [
      join(keyBlock(first), '\nand\n', keyBlock(second, '\n', 'RSA '), '\nkeep them safe'),
      // The second block starts where the first ends, with no line break between them: with no
      // white space between two matches they are one stand-in, counted once.
      join(keyBlock(first), keyBlock(second), ' kept'),
      // The last line of the first block and the first line of the second share their hyphens.
      join(keyBlock(first).slice(0, -5), keyBlock(second), ' kept'),
    ]);

    expect(read.ok).toBe(true);
    if (!read.ok) return;
    expect(hasKeyText(JSON.stringify(read.values), [...first, ...second]), 'lines of a key were left in the text').toBe(false);
    expect(read.values[0] === 'stand-in:guard:pem-private-key\nand\nstand-in:guard:pem-private-key\nkeep them safe').toBe(true);
    expect(read.values[1] === 'stand-in:guard:pem-private-key kept').toBe(true);
    expect(read.values[2] === 'stand-in:guard:pem-private-key kept').toBe(true);
    expect(read.matches).toEqual({ 'pem-private-key': 4 });
  });
});

/** The program a command guard runs in these tests, written to a temporary folder at run time. */
function writeGuardScript(dir: string): string {
  const file = path.join(dir, 'guard-command.js');
  // argv: the mode, then the source of the expression to match.
  fs.writeFileSync(file, [
    "const [mode, source] = process.argv.slice(2);",
    "let input = '';",
    "process.stdin.on('data', (c) => { input += c; });",
    "process.stdin.on('end', () => {",
    "  const { direction, texts } = JSON.parse(input);",
    "  if (mode === `throw-${direction}`) throw new Error('planted fault: ' + texts.join(' '));",
    "  if (mode === `slow-${direction}`) { setTimeout(() => undefined, 60000); return; }",
    "  if (mode === `garbage-${direction}`) { process.stdout.write(texts.join(' ')); return; }",
    "  const findings = [];",
    "  texts.forEach((text, index) => {",
    "    for (const m of text.matchAll(new RegExp(source, 'g'))) {",
    "      findings.push({ text: index, start: m.index, end: m.index + m[0].length, class: 'fixture-key' });",
    "    }",
    "  });",
    "  process.stdout.write(JSON.stringify({ findings }));",
    "});",
  ].join('\n'));
  return file;
}

describe('commandGuard: a local command as the guard', () => {
  let dir: string;
  let script: string;
  const guardIn = (mode: string, timeoutMs = 5000): Guard =>
    commandGuard([process.execPath, script, mode, FIXTURE_PATTERN.regex.source], timeoutMs);

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-command-'));
    script = writeGuardScript(dir);
  });
  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('hands the texts to the command and replaces what it finds', async () => {
    const key = fixtureKey();
    const read = await guardValues(guardIn('match'), 'inbound', [{ note: `the key ${key} was pasted` }]);
    expect(read).toMatchObject({
      ok: true,
      values: [{ note: 'the key stand-in:guard:fixture-key was pasted' }],
      matches: { 'fixture-key': 1 },
    });
  });

  it('a command that throws, prints something else, or does not exist is a fault', async () => {
    const key = fixtureKey();
    expect(await guardValues(guardIn('throw-inbound'), 'inbound', [key])).toEqual({ ok: false, fault: 'failed' });
    expect(await guardValues(guardIn('garbage-inbound'), 'inbound', [key])).toEqual({ ok: false, fault: 'failed' });
    const absent = commandGuard([path.join(dir, 'no-such-program')], 5000);
    expect(await guardValues(absent, 'inbound', [key])).toEqual({ ok: false, fault: 'failed' });
  });

  it('an answer that holds no text starts no command', async () => {
    // Each of these fails, or leaves a file, once it is started.
    const marker = path.join(dir, 'started');
    const marking = path.join(dir, 'marking.js');
    fs.writeFileSync(marking, [
      `require('fs').writeFileSync(${JSON.stringify(marker)}, '');`,
      "process.stdout.write(JSON.stringify({ findings: [] }));",
    ].join('\n'));
    const guards = [
      commandGuard([process.execPath, marking], 5000),
      guardIn('throw-inbound'),
      commandGuard([path.join(dir, 'no-such-program')], 5000),
    ];
    for (const value of ['', [[], {}], { '': [''] }, null, undefined]) {
      for (const command of guards) {
        expect(await guardValues(command, 'inbound', [value]), JSON.stringify(value)).toEqual(
          { ok: true, values: [value], changed: [false], matches: {} },
        );
      }
    }
    expect(fs.existsSync(marker), 'the command was started').toBe(false);
    // The same command is started by an answer with text in it.
    expect(await guardValues(guards[0], 'inbound', ['text'])).toMatchObject({ ok: true });
    expect(fs.existsSync(marker)).toBe(true);
  });

  it('a command that exceeds its time bound is a fault, and is ended', async () => {
    const started = Date.now();
    expect(await guardValues(guardIn('slow-inbound', 300), 'inbound', [fixtureKey()])).toEqual({ ok: false, fault: 'timed-out' });
    expect(Date.now() - started).toBeLessThan(5000);
  });
});

describe('a binding names its guard', () => {
  const guards = new Map<string, Guard>([['fixture', patternsGuard([FIXTURE_PATTERN])]]);
  const binding = (guard: unknown): unknown => ({
    grant: 'grant://orders-db',
    match: { trustClass: 'orders:read' },
    resolve: { mode: 'exchange', providerId: 'orders-idp', scope: 'orders.read', audience: 'https://orders.example.test', ttlSeconds: 300 },
    ...(guard === undefined ? {} : { guard }),
  });
  const refusal = (guard: unknown): string => {
    try {
      new GrantPolicy([binding(guard)], { guards });
    } catch (err) {
      return (err as Error).message;
    }
    return 'accepted';
  };

  it('a binding with a guard that was loaded is accepted, and one with none has none', () => {
    const policy = new GrantPolicy([binding({ name: 'fixture', outbound: 'refuse' })], { guards });
    expect(policy.guardFor('grant://orders-db')).toBe(guards.get('fixture'));
    expect(policy.bindingsFor('orders-idp')[0].guard).toEqual({ name: 'fixture', outbound: 'refuse' });

    const plain = new GrantPolicy([binding(undefined)], { guards });
    expect(plain.guardFor('grant://orders-db')).toBeUndefined();
    expect('guard' in plain.bindingsFor('orders-idp')[0]).toBe(false);
  });

  it('every other shape is refused, and none is read as no guard', () => {
    expect(refusal('fixture')).toContain('guard must be an object');
    expect(refusal({ name: 'fixture' })).toContain('guard.outbound must be "replace" or "refuse"');
    expect(refusal({ name: 'fixture', outbound: 'pass' })).toContain('guard.outbound must be "replace" or "refuse"');
    expect(refusal({ name: 'absent', outbound: 'refuse' })).toContain('is not a guard that was loaded');
    expect(refusal({ outbound: 'refuse' })).toContain('guard.name must be the name of a guard');
    expect(refusal({ name: 'fixture', outbound: 'refuse', inbound: 'pass' })).toContain('unknown field "inbound"');
  });
});

const ISSUER = 'did:opena2a:authority:issuer.test';

interface IssuerKey {
  privateKey: crypto.KeyObject;
  pubHex: string;
}

function makeIssuerKey(): IssuerKey {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
  return { privateKey, pubHex: Buffer.from(jwk.x, 'base64url').toString('hex') };
}

function isoSeconds(offsetMs: number): string {
  return new Date(Date.now() + offsetMs).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function signedAtx(key: IssuerKey): Atx {
  const atx: Atx = {
    atcVersion: '1.1',
    agentId: 'aim_orders_reader',
    agentDid: 'did:opena2a:agent:acme/orders-reader',
    version: '1.0.0',
    contentHash: 'sha256:abc123',
    buildAttestation: 'sha256:def456',
    issuerDid: ISSUER,
    issuerChain: [ISSUER],
    trustLevel: 4,
    trustScore: 0.95,
    issuedAt: isoSeconds(-3_600_000),
    expiresAt: isoSeconds(3_600_000),
    capabilities: ['orders:read'],
    scanSummary: { oasbLevel: 'L2' },
    signatures: [],
  };
  const sig = crypto.sign(null, canonicalPayloadV11(atx), key.privateKey);
  atx.signatures = [{ keyId: 'test#ed25519', algorithm: 'Ed25519', value: sig.toString('base64') }];
  return atx;
}

type Handler = (req: http.IncomingMessage, body: Buffer, res: http.ServerResponse) => void;

async function listen(handler: Handler): Promise<{ server: http.Server; origin: string }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => handler(req, Buffer.concat(chunks), res));
  });
  const { port } = await startListening(server);
  return { server, origin: `http://127.0.0.1:${port}` };
}

interface Answer {
  status: number;
  text: string;
  json: any;
}

describe('the guard on a broker started by startDaemon', () => {
  let dir: string;
  let issuerKey: IssuerKey;
  let idp: { server: http.Server; origin: string };
  let api: { server: http.Server; origin: string };
  let tokenRequests: number;
  /** The bodies the API received, as text. */
  let apiBodies: string[];
  let apiUrls: string[];
  /** What the API answers with: set by a test. */
  let apiAnswer: (res: http.ServerResponse) => void;
  let server: BrokerServer | undefined;
  let spies: ChannelSpies | undefined;

  const socketPath = () => path.join(dir, 'broker.sock');
  const auditFile = () => path.join(dir, 'audit.log');

  function writeGrantFile(): string {
    const script = writeGuardScript(dir);
    const command = (mode: string) => [process.execPath, script, mode, FIXTURE_PATTERN.regex.source];
    const base = {
      match: { trustClass: 'orders:read', minTrustLevel: 3, oasbLevel: '>=L2' },
      resolve: { mode: 'exchange', providerId: 'orders-idp', scope: 'orders.read', audience: api.origin, ttlSeconds: 300 },
    };
    const guarded = (name: string, guard: string, outbound: string, extra: object = {}) => ({
      grant: `grant://${name}`,
      ...base,
      guard: { name: guard, outbound },
      ...extra,
    });
    const file = path.join(dir, 'grants.json');
    fs.writeFileSync(file, JSON.stringify({
      version: 1,
      trust: { trustedIssuers: [ISSUER], publicKeys: [{ algorithm: 'Ed25519', publicKeyHex: issuerKey.pubHex }] },
      assertion: { issuer: 'https://broker.example.test', keyId: 'broker-key-1', keyFile: path.join(dir, 'assertion.key') },
      providers: { 'orders-idp': { mode: 'exchange', tokenEndpoint: `${idp.origin}/oauth2/v1/token` } },
      guards: {
        'fixture': { command: command('match'), timeoutMs: 5000 },
        'throws-inbound': { command: command('throw-inbound'), timeoutMs: 5000 },
        'throws-outbound': { command: command('throw-outbound'), timeoutMs: 5000 },
        'slow-inbound': { command: command('slow-inbound'), timeoutMs: 300 },
        'slow-outbound': { command: command('slow-outbound'), timeoutMs: 300 },
        // A program that is not there: the load reads how a guard is written and starts nothing.
        'absent': { command: [path.join(dir, 'no-such-program')] },
      },
      bindings: [
        { grant: 'grant://orders-db', ...base },
        guarded('orders-replacing', 'credential-patterns', 'replace'),
        guarded('orders-refusing', 'credential-patterns', 'refuse'),
        guarded('orders-listed', 'credential-patterns', 'replace', { fields: ['rows[].note'] }),
        guarded('orders-command', 'fixture', 'refuse'),
        guarded('orders-throws-inbound', 'throws-inbound', 'replace'),
        guarded('orders-throws-outbound', 'throws-outbound', 'replace'),
        guarded('orders-slow-inbound', 'slow-inbound', 'replace'),
        guarded('orders-slow-outbound', 'slow-outbound', 'replace'),
        guarded('orders-absent', 'absent', 'replace'),
      ],
    }, null, 2));
    return file;
  }

  async function startProxy(): Promise<void> {
    const atxFile = path.join(dir, 'agent.atx.json');
    fs.writeFileSync(atxFile, JSON.stringify(signedAtx(issuerKey)), { mode: 0o600 });
    fs.chmodSync(atxFile, 0o600);
    const options: DaemonOptions = {
      httpPort: 0,
      socketPath: socketPath(),
      noResolve: true,
      auditLog: auditFile(),
      pidFile: path.join(dir, 'broker.pid'),
      tokenFile: path.join(dir, 'broker.token'),
      grantFile: writeGrantFile(),
      agentAtxFile: atxFile,
    };
    server = await startDaemon(options);
  }

  /** A proxied call. `body` is sent with a Content-Length; `chunks` are sent chunked, one write each. */
  function proxied(
    method: string,
    urlPath: string,
    opts: { headers?: Record<string, string>; body?: string | Buffer; chunks?: string[] } = {},
  ): Promise<Answer> {
    return new Promise((resolve, reject) => {
      const token = fs.readFileSync(path.join(dir, 'broker.token'), 'utf-8');
      const headers: Record<string, string> = { Authorization: `Bearer ${token}`, ...opts.headers };
      if (opts.body !== undefined) headers['Content-Length'] = String(Buffer.byteLength(opts.body));
      const req = http.request({ socketPath: socketPath(), path: urlPath, method, agent: false, headers }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf-8');
          let json: unknown;
          try {
            json = JSON.parse(text);
          } catch {
            json = undefined;
          }
          resolve({ status: res.statusCode ?? 0, text, json });
        });
      });
      req.on('error', reject);
      if (opts.chunks !== undefined) {
        const [first, ...rest] = opts.chunks;
        req.write(first);
        // Each later piece in its own turn, so each is a chunk of its own on the wire.
        const send = (): void => {
          const piece = rest.shift();
          if (piece === undefined) req.end();
          else req.write(piece, () => setTimeout(send, 20));
        };
        setTimeout(send, 20);
      } else {
        req.end(opts.body);
      }
    });
  }

  const JSON_BODY = { 'Content-Type': 'application/json' };

  /** A call to `POST /grant` with the agent's credential: the operation exactly as given. */
  function granted(grant: string, operation: Record<string, unknown>): Promise<Answer> {
    const atx = JSON.parse(fs.readFileSync(path.join(dir, 'agent.atx.json'), 'utf-8')) as Atx;
    const body = JSON.stringify({ agentId: atx.agentId, grant: `grant://${grant}`, atx, operation });
    return proxied('POST', '/grant', { headers: JSON_BODY, body });
  }

  function grantRecords(): Array<Record<string, any>> {
    return fs.readFileSync(auditFile(), 'utf-8').split('\n').filter((line) => line.trim() !== '')
      .map((line) => JSON.parse(line) as Record<string, any>)
      .filter((e) => e.eventType === 'grant');
  }

  /** The value is in no record and in nothing the broker printed. */
  function expectWrittenNowhere(random: string): void {
    expect(has(fs.readFileSync(auditFile(), 'utf-8'), random), 'the audit log holds the planted value').toBe(false);
    expect(has(spies!.text(), random), 'the broker printed the planted value').toBe(false);
    expect(verifyAuditLog(auditFile(), fs.readFileSync(`${auditFile()}.pub`, 'utf-8'))).toMatchObject({ valid: true });
  }

  const answerJson = (body: unknown) => (res: http.ServerResponse): void => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  };

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-guard-'));
    issuerKey = makeIssuerKey();
    const scopedToken = crypto.randomBytes(24).toString('hex');
    tokenRequests = 0;
    apiBodies = [];
    apiUrls = [];
    server = undefined;
    apiAnswer = answerJson({ rows: [] });
    idp = await listen((_req, _body, res) => {
      tokenRequests += 1;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ access_token: scopedToken, token_type: 'Bearer', expires_in: 300 }));
    });
    api = await listen((req, body, res) => {
      apiBodies.push(body.toString('utf-8'));
      apiUrls.push(req.url ?? '');
      apiAnswer(res);
    });
    spies = armChannelSpies({ swallow: true });
  });

  afterEach(async () => {
    spies?.restore();
    if (server) await server.stop();
    for (const s of [idp.server, api.server]) {
      await new Promise<void>((resolve) => { s.close(() => resolve()); });
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  describe('inbound: the answer', () => {
    it('a planted value in free text passes with no guard, and arrives as a stand-in and is counted with one', async () => {
      const random = randomPart();
      apiAnswer = answerJson({ rows: [{ id: 1, note: `customer wrote ${assignment(random)} in the ticket` }] });
      await startProxy();

      const open = await proxied('GET', '/g/orders-db/orders');
      expect(open.status).toBe(200);
      expect(has(open.text, random), 'with no guard the value passes: the guard is what replaces it').toBe(true);
      expect('guardInbound' in grantRecords()[0]).toBe(false);
      expect('guardOutbound' in grantRecords()[0]).toBe(false);

      const res = await proxied('GET', '/g/orders-replacing/orders');
      expect(res.status).toBe(200);
      expect(res.json).toEqual({ rows: [{ id: 1, note: 'customer wrote stand-in:guard:secret-assignment in the ticket' }] });
      expect(has(res.text, random)).toBe(false);

      const record = grantRecords()[1];
      expect(record).toMatchObject({
        result: 'allowed',
        credentialName: 'grant://orders-replacing',
        guardOutbound: { replaced: {}, refused: {}, faults: 0 },
        guardInbound: { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 },
      });
      // The first call returned the value to the agent; the record of neither call holds it.
      expectWrittenNowhere(random);
    });

    it('a planted value in an answer asked for through POST /grant arrives as a stand-in', async () => {
      const random = randomPart();
      apiAnswer = answerJson({ rows: [{ id: 1, note: `customer wrote ${assignment(random)} in the ticket` }] });
      await startProxy();

      const open = await granted('orders-db', { method: 'GET', path: '/orders' });
      expect(open.status).toBe(200);
      expect(has(open.text, random), 'with no guard the value passes: the guard is what replaces it').toBe(true);

      const res = await granted('orders-replacing', { method: 'GET', path: '/orders' });
      expect(res.status).toBe(200);
      expect(res.json).toEqual({
        result: {
          status: 200,
          body: { rows: [{ id: 1, note: 'customer wrote stand-in:guard:secret-assignment in the ticket' }] },
        },
      });
      expect(has(res.text, random)).toBe(false);
      expect(grantRecords()[1]).toMatchObject({
        result: 'allowed',
        credentialName: 'grant://orders-replacing',
        guardInbound: { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 },
      });
      expectWrittenNowhere(random);
    });

    it('a planted value longer than its pattern reads arrives as one stand-in, with nothing of its end after it', async () => {
      const tail = randomPart();
      const long = join(pastTheBound(), '/', tail);
      apiAnswer = answerJson({ rows: [{ id: 1, note: `customer wrote ${assignment(long)} in the ticket` }] });
      await startProxy();

      const open = await proxied('GET', '/g/orders-db/orders');
      expect(has(open.text, tail), 'with no guard the whole value passes').toBe(true);

      const res = await proxied('GET', '/g/orders-replacing/orders');
      expect(res.status).toBe(200);
      expect(res.json).toEqual({ rows: [{ id: 1, note: 'customer wrote stand-in:guard:secret-assignment in the ticket' }] });
      expect(has(res.text, tail), 'the end of the value reached the agent').toBe(false);
      expect(grantRecords()[1]).toMatchObject({
        result: 'allowed',
        guardInbound: { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 },
      });
      expectWrittenNowhere(tail);
    });

    it('a private key block passes with no guard, and none of its lines is delivered with one', async () => {
      const body = keyBody();
      apiAnswer = answerJson({ rows: [{ id: 1, note: join('customer pasted\n', keyBlock(body), '\nin the ticket') }] });
      await startProxy();

      const open = await proxied('GET', '/g/orders-db/orders');
      expect(body.every((line) => has(open.text, line)), 'with no guard the key passes: the guard is what replaces it').toBe(true);

      const res = await proxied('GET', '/g/orders-replacing/orders');
      expect(res.status).toBe(200);
      expect(hasKeyText(res.text, body), 'lines of the key were delivered').toBe(false);
      expect(res.json).toEqual({ rows: [{ id: 1, note: 'customer pasted\nstand-in:guard:pem-private-key\nin the ticket' }] });
      expect(grantRecords()[1]).toMatchObject({
        result: 'allowed',
        guardInbound: { replaced: { 'pem-private-key': 1 }, refused: {}, faults: 0 },
      });
      for (const line of body) expectWrittenNowhere(line);
    });

    it('a private key block that is cut short is replaced to the end of its text, and none of its lines is delivered', async () => {
      const body = keyBody();
      const cut = [keyLine('BEGIN'), ...body].join('\n');
      apiAnswer = answerJson({ rows: [{ id: 1, note: join('customer pasted\n', cut), status: 'open' }] });
      await startProxy();

      const res = await proxied('GET', '/g/orders-replacing/orders');
      expect(res.status).toBe(200);
      expect(hasKeyText(res.text, body), 'lines of the key were delivered').toBe(false);
      expect(res.json).toEqual({ rows: [{ id: 1, note: 'customer pasted\nstand-in:guard:pem-private-key', status: 'open' }] });
      expect(grantRecords()[0]).toMatchObject({
        result: 'allowed',
        guardInbound: { replaced: { 'pem-private-key': 1 }, refused: {}, faults: 0 },
      });
      for (const line of body) expectWrittenNowhere(line);
    });

    it('the guard reads after the field rules: a field the grant allows is served, without the planted value', async () => {
      const random = randomPart();
      apiAnswer = answerJson({ rows: [{ id: 1, note: `key: ${assignment(random)}`, email: 'a@example.test' }] });
      await startProxy();

      const res = await proxied('GET', '/g/orders-listed/orders');
      expect(res.status).toBe(200);
      expect(res.json.rows[0].note).toBe('key: stand-in:guard:secret-assignment');
      expect(res.json.rows[0].email).toMatch(/^stand-in:string:[0-9a-f]{32}$/);
      expect(grantRecords()[0]).toMatchObject({
        replacedValues: 2,
        guardInbound: { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 },
      });
      expectWrittenNowhere(random);
    });

    it('a value split across two chunks of the answer is not delivered', async () => {
      const random = randomPart();
      const text = JSON.stringify({ rows: [{ note: `it was ${assignment(random)} then` }] });
      const cut = text.indexOf(random) + 16;
      apiAnswer = (res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.write(text.slice(0, cut));
        setTimeout(() => res.end(text.slice(cut)), 50);
      };
      await startProxy();

      const res = await proxied('GET', '/g/orders-replacing/orders');
      expect(res.status).toBe(200);
      expect(res.json).toEqual({ rows: [{ note: 'it was stand-in:guard:secret-assignment then' }] });
      expect(has(res.text, random.slice(0, 16)) || has(res.text, random.slice(16))).toBe(false);
      expectWrittenNowhere(random);
    });

    it('a value in a text answer is replaced too', async () => {
      const random = randomPart();
      apiAnswer = (res) => {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(`not json: ${assignment(random)}`);
      };
      await startProxy();

      const res = await proxied('GET', '/g/orders-replacing/orders');
      expect(res.status).toBe(200);
      expect(res.text).toBe('not json: stand-in:guard:secret-assignment');
    });

    it('an answer the upstream compressed is refused under a guard, as every denial is answered', async () => {
      const random = randomPart();
      const packed = zlib.gzipSync(JSON.stringify({ rows: [{ note: assignment(random) }] }));
      apiAnswer = (res) => {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' });
        res.end(packed);
      };
      await startProxy();

      const res = await proxied('GET', '/g/orders-replacing/orders');
      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(grantRecords()[0]).toMatchObject({
        result: 'denied',
        reason: 'guard-inbound-unreadable',
        guardInbound: { replaced: {}, refused: {}, faults: 1 },
      });
      expectWrittenNowhere(random);
    });

    it('gzip bytes the upstream states no encoding for are refused under a guard, and pass as before with none', async () => {
      const random = randomPart();
      const packed = zlib.gzipSync(JSON.stringify({ rows: [{ note: assignment(random) }] }));
      apiAnswer = (res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(packed);
      };
      await startProxy();

      // With no guard the answer is what it has always been: the bytes decoded with losses.
      const open = await proxied('GET', '/g/orders-db/orders');
      expect(open.status).toBe(200);
      expect(open.text).toBe(packed.toString('utf-8'));
      expect('guardInbound' in grantRecords()[0]).toBe(false);

      const res = await proxied('GET', '/g/orders-replacing/orders');
      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(grantRecords()[1]).toMatchObject({
        result: 'denied',
        reason: 'guard-inbound-unreadable',
        guardOutbound: { replaced: {}, refused: {}, faults: 0 },
        guardInbound: { replaced: {}, refused: {}, faults: 1 },
      });
      expectWrittenNowhere(random);
    });

    it('an answer whose bytes are not UTF-8 is refused under a guard, whether or not it parses as JSON once decoded', async () => {
      const random = randomPart();
      // A lead byte with no continuation, inside text and inside a JSON string.
      const broken = Buffer.from([0xc3, 0x28]);
      const asText = Buffer.concat([Buffer.from('note '), broken, Buffer.from(` ${assignment(random)}`)]);
      const asJson = Buffer.concat([
        Buffer.from('{"rows":[{"tag":"'), broken, Buffer.from(`","note":${JSON.stringify(assignment(random))}}]}`),
      ]);
      let answer = asText;
      apiAnswer = (res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(answer);
      };
      await startProxy();

      const open = await proxied('GET', '/g/orders-db/orders');
      expect(open.status).toBe(200);
      expect(open.text, 'with no guard the answer is served as before').toBe(asText.toString('utf-8'));

      for (const bytes of [asText, asJson]) {
        answer = bytes;
        const res = await proxied('GET', '/g/orders-replacing/orders');
        expect(res.status).toBe(403);
        expect(res.json).toEqual({ error: 'denied' });
        expect(has(res.text, random)).toBe(false);
      }
      expect(grantRecords().slice(1).map((r) => [r.reason, r.guardInbound])).toEqual([
        ['guard-inbound-unreadable', { replaced: {}, refused: {}, faults: 1 }],
        ['guard-inbound-unreadable', { replaced: {}, refused: {}, faults: 1 }],
      ]);
      expectWrittenNowhere(random);
    });

    it('an answer in UTF-8 past ASCII is read, and what is around the match is kept', async () => {
      const random = randomPart();
      const around = join('caf', '\u00e9', ' ', '\u2713', ' ', '\u{1F600}');
      apiAnswer = answerJson({ rows: [{ note: `${around} ${assignment(random)} ${around}` }] });
      await startProxy();

      const res = await proxied('GET', '/g/orders-replacing/orders');
      expect(res.status).toBe(200);
      expect(res.json).toEqual({ rows: [{ note: `${around} stand-in:guard:secret-assignment ${around}` }] });
      expectWrittenNowhere(random);
    });

    it('an empty answer starts no command: it is returned under a guard whose command fails on every answer', async () => {
      apiAnswer = (res) => {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end();
      };
      await startProxy();

      const res = await proxied('GET', '/g/orders-throws-inbound/orders');
      expect(res.status).toBe(200);
      expect(res.text).toBe('');
      expect(grantRecords()[0]).toMatchObject({
        result: 'allowed',
        guardOutbound: { replaced: {}, refused: {}, faults: 0 },
        guardInbound: { replaced: {}, refused: {}, faults: 0 },
      });

      // The same command is started by an answer with text in it, and fails.
      apiAnswer = answerJson({ rows: [{ note: 'text' }] });
      const read = await proxied('GET', '/g/orders-throws-inbound/orders');
      expect(read.status).toBe(403);
      expect(grantRecords()[1]).toMatchObject({ result: 'denied', reason: 'guard-inbound-failed' });
    });

    it('a guard that throws on the answer is a refusal, counted as a fault and not as a match', async () => {
      const key = fixtureKey();
      apiAnswer = answerJson({ rows: [{ note: `pasted ${key}` }] });
      await startProxy();

      const res = await proxied('GET', '/g/orders-throws-inbound/orders');
      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(has(res.text, key)).toBe(false);
      expect(grantRecords()[0]).toMatchObject({
        result: 'denied',
        reason: 'guard-inbound-failed',
        guardInbound: { replaced: {}, refused: {}, faults: 1 },
      });
      expectWrittenNowhere(key);
    });

    it('a guard that exceeds its time bound on the answer is a refusal', async () => {
      const key = fixtureKey();
      apiAnswer = answerJson({ rows: [{ note: `pasted ${key}` }] });
      await startProxy();

      const res = await proxied('GET', '/g/orders-slow-inbound/orders');
      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(grantRecords()[0]).toMatchObject({
        reason: 'guard-inbound-timed-out',
        guardInbound: { replaced: {}, refused: {}, faults: 1 },
      });
      expectWrittenNowhere(key);
    });
  });

  describe('outbound: the agent\'s request', () => {
    it('a planted value in the body is sent as it is with no guard, and as a stand-in under a grant that replaces', async () => {
      const random = randomPart();
      const body = JSON.stringify({ note: `please use ${assignment(random)} for this` });
      await startProxy();

      await proxied('POST', '/g/orders-db/orders', { headers: JSON_BODY, body });
      expect(has(apiBodies[0], random), 'with no guard the value is sent').toBe(true);

      const res = await proxied('POST', '/g/orders-replacing/orders', { headers: JSON_BODY, body });
      expect(res.status).toBe(200);
      expect(JSON.parse(apiBodies[1])).toEqual({ note: 'please use stand-in:guard:secret-assignment for this' });
      expect(grantRecords()[1]).toMatchObject({
        result: 'allowed',
        guardOutbound: { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 },
        guardInbound: { replaced: {}, refused: {}, faults: 0 },
      });
      expectWrittenNowhere(random);
    });

    it('a planted value longer than its pattern reads is sent as one stand-in under a grant that replaces, with nothing of its end after it', async () => {
      const tail = randomPart();
      const long = join(pastTheBound(), '/', tail);
      const body = JSON.stringify({ note: `please use ${assignment(long)} for this` });
      await startProxy();

      await proxied('POST', '/g/orders-db/orders', { headers: JSON_BODY, body });
      expect(has(apiBodies[0], tail), 'with no guard the whole value is sent').toBe(true);

      const res = await proxied('POST', '/g/orders-replacing/orders', { headers: JSON_BODY, body });
      expect(res.status).toBe(200);
      expect(JSON.parse(apiBodies[1])).toEqual({ note: 'please use stand-in:guard:secret-assignment for this' });
      expect(has(apiBodies[1], tail), 'the end of the value was sent').toBe(false);
      expect(grantRecords()[1]).toMatchObject({
        result: 'allowed',
        guardOutbound: { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 },
      });
      expectWrittenNowhere(tail);
    });

    it('a private key block is sent whole with no guard, and none of its lines is sent under a grant that replaces', async () => {
      const key = keyBody();
      const body = JSON.stringify({ note: join('please use\n', keyBlock(key), '\nfor this') });
      await startProxy();

      await proxied('POST', '/g/orders-db/orders', { headers: JSON_BODY, body });
      expect(key.every((line) => has(apiBodies[0], line)), 'with no guard the key is sent').toBe(true);

      const res = await proxied('POST', '/g/orders-replacing/orders', { headers: JSON_BODY, body });
      expect(res.status).toBe(200);
      expect(hasKeyText(apiBodies[1], key), 'lines of the key were sent').toBe(false);
      expect(JSON.parse(apiBodies[1])).toEqual({ note: 'please use\nstand-in:guard:pem-private-key\nfor this' });
      expect(grantRecords()[1]).toMatchObject({
        result: 'allowed',
        guardOutbound: { replaced: { 'pem-private-key': 1 }, refused: {}, faults: 0 },
      });
      for (const line of key) expectWrittenNowhere(line);
    });

    it('two private key blocks in one request body are both replaced under a grant that replaces, and none of their lines is sent', async () => {
      const [first, second] = [keyBody(), keyBody()];
      const body = JSON.stringify({ note: join('use\n', keyBlock(first), '\nthen\n', keyBlock(second, '\n', 'EC '), '\nfor this') });
      await startProxy();

      const res = await proxied('POST', '/g/orders-replacing/orders', { headers: JSON_BODY, body });
      expect(res.status).toBe(200);
      expect(hasKeyText(apiBodies[0], [...first, ...second]), 'lines of a key were sent').toBe(false);
      expect(JSON.parse(apiBodies[0])).toEqual({
        note: 'use\nstand-in:guard:pem-private-key\nthen\nstand-in:guard:pem-private-key\nfor this',
      });
      expect(grantRecords()[0]).toMatchObject({
        result: 'allowed',
        guardOutbound: { replaced: { 'pem-private-key': 2 }, refused: {}, faults: 0 },
      });
      for (const line of [...first, ...second]) expectWrittenNowhere(line);
    });

    it('POST /grant with a method outside the proxy\'s list is refused before any grant is read', async () => {
      const random = randomPart();
      await startProxy();

      // The caller sends the method as written, and no rule of a binding reads it: another
      // method, a method of the list in another case, and text that is no method at all.
      const methods = ['HEAD', 'OPTIONS', 'TRACE', 'get', 'Post', ' GET', '', `GET /orders?${assignment(random)}`];
      for (const grant of ['orders-db', 'orders-replacing', 'orders-refusing']) {
        for (const method of methods) {
          const res = await granted(grant, { method, path: '/orders' });
          expect(res.status, `${grant} ${JSON.stringify(method)}`).toBe(400);
          expect(has(res.text, random), 'the refusal repeats the method it was sent').toBe(false);
        }
      }
      expect(apiUrls, 'a request was sent to the upstream').toEqual([]);
      expect(tokenRequests, 'a token was asked for').toBe(0);
      expect(grantRecords(), 'a grant record was written').toEqual([]);

      // Each method of the list, written as the list writes it, is read as before.
      for (const method of PROXY_METHODS) {
        const res = await granted('orders-db', { method, path: '/orders' });
        expect(res.status, method).toBe(200);
      }
      expect(apiUrls).toEqual(PROXY_METHODS.map(() => '/orders'));
      expect(grantRecords().map((r) => r.result)).toEqual(PROXY_METHODS.map(() => 'allowed'));
      expectWrittenNowhere(random);
    });

    it('under a grant that refuses, the request is not sent, no credential is asked for, and the record says why', async () => {
      const random = randomPart();
      await startProxy();

      const res = await proxied('POST', '/g/orders-refusing/orders', {
        headers: JSON_BODY,
        body: JSON.stringify({ note: assignment(random) }),
      });
      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(apiBodies).toEqual([]);
      expect(tokenRequests).toBe(0);
      const record = grantRecords()[0];
      expect(record).toMatchObject({
        result: 'denied',
        reason: 'guard-outbound-refused',
        guardOutbound: { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 },
      });
      expect('guardInbound' in record).toBe(false);
      expectWrittenNowhere(random);
    });

    it('a value in the query is replaced, and a value in the path is refused under either choice', async () => {
      const random = randomPart();
      await startProxy();

      const inQuery = await proxied('GET', `/g/orders-replacing/orders?q=${encodeURIComponent(assignment(random))}`);
      expect(inQuery.status).toBe(200);
      expect(apiUrls).toEqual(['/orders?q=stand-in%3Aguard%3Asecret-assignment']);

      const inPath = await proxied('GET', `/g/orders-replacing/orders/${assignment(random)}`);
      expect(inPath.status).toBe(403);
      expect(inPath.json).toEqual({ error: 'denied' });
      expect(apiUrls).toHaveLength(1);
      expect(grantRecords().map((r) => [r.result, r.reason, r.guardOutbound])).toEqual([
        ['allowed', 'resolved-exchange', { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 }],
        ['denied', 'guard-outbound-refused', { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 }],
      ]);
      expectWrittenNowhere(random);
    });

    it('a value percent-encoded in a path segment is sent as written with no guard, and refused under either choice with one', async () => {
      const random = randomPart();
      // `SERVICE_TOKEN%3D<value>`: the assignment as a client encodes it into one path segment.
      const segment = encodeURIComponent(assignment(random));
      expect(has(segment, '%3D') && !has(segment, '=')).toBe(true);
      await startProxy();

      const open = await proxied('GET', `/g/orders-db/orders/${segment}`);
      expect(open.status).toBe(200);
      expect(apiUrls, 'with no guard the path is forwarded as written').toEqual([`/orders/${segment}`]);
      const asked = tokenRequests;

      for (const grant of ['orders-refusing', 'orders-replacing']) {
        const res = await proxied('GET', `/g/${grant}/orders/${segment}`);
        expect(res.status, grant).toBe(403);
        expect(res.json, grant).toEqual({ error: 'denied' });
      }
      expect(apiUrls).toHaveLength(1);
      expect(tokenRequests).toBe(asked);
      const records = grantRecords().slice(1);
      expect(records.map((r) => [r.result, r.reason, r.guardOutbound])).toEqual([
        ['denied', 'guard-outbound-refused', { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 }],
        ['denied', 'guard-outbound-refused', { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 }],
      ]);
      expect(records.some((r) => 'guardInbound' in r)).toBe(false);
      expectWrittenNowhere(random);
    });

    it('a value in a path with an encoded character elsewhere is counted once, not once for each form read', async () => {
      const random = randomPart();
      await startProxy();

      const res = await proxied('GET', `/g/orders-replacing/orders/a%20b/${assignment(random)}`);
      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(apiUrls).toEqual([]);
      expect(grantRecords()[0]).toMatchObject({
        result: 'denied',
        reason: 'guard-outbound-refused',
        guardOutbound: { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 },
      });
      expectWrittenNowhere(random);
    });

    it('a value written with a tab or a line break inside it in the path of an operation is sent joined with no guard, and refused under either choice with one', async () => {
      const random = randomPart();
      const gaps = ['\n', '\t', '\r', '\r\n'];
      await startProxy();

      for (const gap of gaps) {
        const open = await granted('orders-db', { method: 'GET', path: `/orders/${brokenAssignment(random, gap)}` });
        expect(open.status, JSON.stringify(gap)).toBe(200);
      }
      expect(apiUrls, 'with no guard the path is sent with the gap removed').toEqual(
        gaps.map(() => `/orders/${assignment(random)}`),
      );
      const asked = tokenRequests;

      for (const grant of ['orders-refusing', 'orders-replacing']) {
        for (const gap of gaps) {
          const res = await granted(grant, { method: 'GET', path: `/orders/${brokenAssignment(random, gap)}` });
          expect(res.status, `${grant} ${JSON.stringify(gap)}`).toBe(403);
          expect(res.json, `${grant} ${JSON.stringify(gap)}`).toEqual({ error: 'denied' });
        }
      }
      expect(apiUrls).toHaveLength(gaps.length);
      expect(tokenRequests).toBe(asked);
      const records = grantRecords().slice(gaps.length);
      expect(records).toHaveLength(2 * gaps.length);
      for (const record of records) {
        expect([record.result, record.reason, record.guardOutbound]).toEqual(
          ['denied', 'guard-outbound-refused', { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 }],
        );
        expect('guardInbound' in record).toBe(false);
      }
      expectWrittenNowhere(random);
    });

    it('a path with a line break in it and no match is sent under a guard as it is with none', async () => {
      await startProxy();

      const res = await granted('orders-refusing', { method: 'GET', path: '/orders/4\n1' });
      expect(res.status).toBe(200);
      expect(apiUrls).toEqual(['/orders/41']);
      expect(grantRecords()[0]).toMatchObject({
        result: 'allowed',
        guardOutbound: { replaced: {}, refused: {}, faults: 0 },
      });
    });

    it('a path that names the audience\'s own host is read as it is sent: a value only that reading shows is refused, and the same path with no match is sent', async () => {
      const random = randomPart();
      await startProxy();

      // `/\host/...` and `/<tab>/host/...` resolve as `//host/...`. The worker pins the request
      // to the audience's origin, so it accepts the one that names the audience's own host and
      // sends what follows the host.
      const host = new URL(api.origin).host;
      const prefixes = [`/\\${host}`, `/\t/${host}`];
      const planted = prefixes.map((prefix) => `${prefix}/orders/${brokenAssignment(random, '\n')}`);

      for (const path of planted) {
        const open = await granted('orders-db', { method: 'GET', path });
        expect(open.status, JSON.stringify(path.slice(0, 3))).toBe(200);
      }
      expect(apiUrls, 'with no guard the path is sent without the host, the value joined').toEqual(
        planted.map(() => `/orders/${assignment(random)}`),
      );
      const asked = tokenRequests;

      for (const grant of ['orders-refusing', 'orders-replacing']) {
        for (const path of planted) {
          const res = await granted(grant, { method: 'GET', path });
          expect(res.status, `${grant} ${JSON.stringify(path.slice(0, 3))}`).toBe(403);
          expect(res.json, `${grant} ${JSON.stringify(path.slice(0, 3))}`).toEqual({ error: 'denied' });
        }
      }
      expect(apiUrls).toHaveLength(planted.length);
      expect(tokenRequests).toBe(asked);
      const refused = grantRecords().slice(planted.length);
      expect(refused).toHaveLength(2 * planted.length);
      for (const record of refused) {
        expect([record.result, record.reason, record.guardOutbound]).toEqual(
          ['denied', 'guard-outbound-refused', { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 }],
        );
        expect('guardInbound' in record).toBe(false);
      }

      // The same path with nothing to match goes on, as it does with no guard.
      for (const prefix of prefixes) {
        const res = await granted('orders-refusing', { method: 'GET', path: `${prefix}/orders/4\n1` });
        expect(res.status, JSON.stringify(prefix.slice(0, 3))).toBe(200);
      }
      expect(apiUrls.slice(planted.length)).toEqual(prefixes.map(() => '/orders/41'));
      for (const record of grantRecords().slice(3 * planted.length)) {
        expect(record).toMatchObject({
          result: 'allowed',
          guardOutbound: { replaced: {}, refused: {}, faults: 0 },
        });
      }
      expectWrittenNowhere(random);
    });

    it('a path the broker would not send is refused under a guard as unreadable before a token is asked for, and as before with none', async () => {
      await startProxy();

      // A path that resolves to another host, written four ways, and one with no leading slash.
      const unsent = [
        '/\\other.example.test/orders',
        '/\t/other.example.test/orders',
        '/\n\\other.example.test/orders',
        '//other.example.test/orders',
        'orders',
      ];

      for (const path of unsent) {
        const open = await granted('orders-db', { method: 'GET', path });
        expect(open.status, JSON.stringify(path)).toBe(403);
      }
      expect(tokenRequests, 'with no guard a token is asked for before the path is refused').toBe(unsent.length);
      expect(grantRecords().map((r) => r.reason)).toEqual(unsent.map(() => 'operation-path-refused'));

      for (const grant of ['orders-refusing', 'orders-replacing']) {
        for (const path of unsent) {
          const res = await granted(grant, { method: 'GET', path });
          expect(res.status, `${grant} ${JSON.stringify(path)}`).toBe(403);
          expect(res.json, `${grant} ${JSON.stringify(path)}`).toEqual({ error: 'denied' });
        }
      }
      expect(tokenRequests, 'a token was asked for under a guard').toBe(unsent.length);
      expect(apiUrls).toEqual([]);
      const records = grantRecords().slice(unsent.length);
      expect(records).toHaveLength(2 * unsent.length);
      for (const record of records) {
        expect([record.result, record.reason, record.guardOutbound]).toEqual(
          ['denied', 'guard-outbound-unreadable', { replaced: {}, refused: {}, faults: 1 }],
        );
        expect('guardInbound' in record).toBe(false);
      }
    });

    it('a query parameter whose name and value together are a match is sent with no guard, refused under a grant that refuses, and sent with a stand-in for its value under one that replaces', async () => {
      const random = randomPart();
      const query = `${ASSIGNED_NAME}=${random}`;
      expect(query).toBe(assignment(random));
      await startProxy();

      const open = await proxied('GET', `/g/orders-db/orders?${query}`);
      expect(open.status).toBe(200);
      expect(apiUrls, 'with no guard the parameter is sent').toEqual([`/orders?${query}`]);
      const asked = tokenRequests;

      const refused = await proxied('GET', `/g/orders-refusing/orders?${query}`);
      expect(refused.status).toBe(403);
      expect(refused.json).toEqual({ error: 'denied' });
      expect(apiUrls).toHaveLength(1);
      expect(tokenRequests).toBe(asked);

      const replaced = await proxied('GET', `/g/orders-replacing/orders?page=2&${query}`);
      expect(replaced.status).toBe(200);
      expect(apiUrls[1]).toBe(`/orders?page=2&${ASSIGNED_NAME}=stand-in%3Aguard%3Asecret-assignment`);

      const records = grantRecords().slice(1);
      expect(records.map((r) => [r.result, r.reason, r.guardOutbound])).toEqual([
        ['denied', 'guard-outbound-refused', { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 }],
        ['allowed', 'resolved-exchange', { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 }],
      ]);
      expect('guardInbound' in records[0]).toBe(false);
      expectWrittenNowhere(random);
    });

    it('a value the guard replaced alone in a query is not read again with its name, and is counted once', async () => {
      const [first, second] = [randomPart(), randomPart()];
      await startProxy();

      // `q` holds a whole assignment as its value; the second parameter is one by its name and value.
      const res = await proxied(
        'GET',
        `/g/orders-replacing/orders?q=${encodeURIComponent(assignment(first))}&${ASSIGNED_NAME}=${second}`,
      );
      expect(res.status).toBe(200);
      expect(apiUrls).toEqual([
        `/orders?q=stand-in%3Aguard%3Asecret-assignment&${ASSIGNED_NAME}=stand-in%3Aguard%3Asecret-assignment`,
      ]);
      expect(grantRecords()[0]).toMatchObject({
        result: 'allowed',
        guardOutbound: { replaced: { 'secret-assignment': 2 }, refused: {}, faults: 0 },
      });
      expectWrittenNowhere(first);
      expectWrittenNowhere(second);
    });

    it('the query of an operation is read as it is sent: a number or a list as a value is read with its name', async () => {
      const digits = String(crypto.randomInt(10 ** 9, 10 ** 10));
      const halves = [randomPart(), randomPart()];
      await startProxy();

      const queries = [{ [ASSIGNED_NAME]: Number(digits) }, { [ASSIGNED_NAME]: halves }];
      for (const query of queries) await granted('orders-db', { method: 'GET', path: '/orders', query });
      expect(apiUrls, 'with no guard each is sent as one parameter').toEqual([
        `/orders?${ASSIGNED_NAME}=${digits}`,
        `/orders?${ASSIGNED_NAME}=${halves.join('%2C')}`,
      ]);

      for (const query of queries) {
        const res = await granted('orders-refusing', { method: 'GET', path: '/orders', query });
        expect(res.json).toEqual({ error: 'denied' });
      }
      const sent = await granted('orders-replacing', { method: 'GET', path: '/orders', query: queries[1] });
      expect(sent.status).toBe(200);
      expect(apiUrls.slice(2)).toEqual([`/orders?${ASSIGNED_NAME}=stand-in%3Aguard%3Asecret-assignment`]);
      expect(grantRecords().slice(2).map((r) => [r.reason, r.guardOutbound])).toEqual([
        ['guard-outbound-refused', { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 }],
        ['guard-outbound-refused', { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 }],
        ['resolved-exchange', { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 }],
      ]);
      for (const value of [digits, ...halves]) expectWrittenNowhere(value);
    });

    it('a path that does not percent-decode is refused under a guard as unreadable, and forwarded as written with none', async () => {
      const random = randomPart();
      // A `%` no two hexadecimal digits follow, and percent-encoded bytes that are not UTF-8.
      const undecodable = [`/orders/%ZZ${random}`, `/orders/%FF%FE${random}`];
      await startProxy();

      for (const tail of undecodable) await proxied('GET', `/g/orders-db${tail}`);
      expect(apiUrls, 'with no guard the path is forwarded as written').toEqual(undecodable);
      const asked = tokenRequests;

      for (const tail of undecodable) {
        const res = await proxied('GET', `/g/orders-refusing${tail}`);
        expect(res.status).toBe(403);
        expect(res.json).toEqual({ error: 'denied' });
      }
      expect(apiUrls).toHaveLength(2);
      expect(tokenRequests).toBe(asked);
      expect(grantRecords().slice(2).map((r) => [r.reason, r.guardOutbound])).toEqual([
        ['guard-outbound-unreadable', { replaced: {}, refused: {}, faults: 1 }],
        ['guard-outbound-unreadable', { replaced: {}, refused: {}, faults: 1 }],
      ]);
    });

    it('a path with percent-encoding and no match is forwarded as written under a guard', async () => {
      await startProxy();

      const res = await proxied('GET', '/g/orders-refusing/orders/a%20b%2Fc?q=x%20y');
      expect(res.status).toBe(200);
      expect(apiUrls).toEqual(['/orders/a%20b%2Fc?q=x+y']);
      expect(grantRecords()[0]).toMatchObject({
        result: 'allowed',
        guardOutbound: { replaced: {}, refused: {}, faults: 0 },
      });
    });

    it('a value split across two chunks of a chunked request is not sent', async () => {
      const random = randomPart();
      const text = JSON.stringify({ note: `it is ${assignment(random)} today` });
      const cut = text.indexOf(random) + 16;
      await startProxy();

      const res = await proxied('POST', '/g/orders-replacing/orders', {
        headers: JSON_BODY,
        chunks: [text.slice(0, cut), text.slice(cut)],
      });
      expect(res.status).toBe(200);
      expect(JSON.parse(apiBodies[0])).toEqual({ note: 'it is stand-in:guard:secret-assignment today' });

      const refused = await proxied('POST', '/g/orders-refusing/orders', {
        headers: JSON_BODY,
        chunks: [text.slice(0, cut), text.slice(cut)],
      });
      expect(refused.status).toBe(403);
      expect(refused.json).toEqual({ error: 'denied' });
      expect(apiBodies).toHaveLength(1);
      expect(grantRecords().map((r) => [r.result, r.reason, r.guardOutbound])).toEqual([
        ['allowed', 'resolved-exchange', { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 }],
        ['denied', 'guard-outbound-refused', { replaced: {}, refused: { 'secret-assignment': 1 }, faults: 0 }],
      ]);
      expectWrittenNowhere(random);
    });

    it('a request body past the 64 KB the broker reads is closed on with no answer before any grant is read, and one within it is read whole', async () => {
      const random = randomPart();
      await startProxy();

      // The guard reads up to 1 MiB of text, and a request does not reach that: the broker reads
      // 64 KB of a request body, under any binding, and closes the connection on a larger one.
      const note = 'x'.repeat(64 * 1024);
      const calls = [
        () => proxied('POST', '/g/orders-replacing/orders', { headers: JSON_BODY, body: JSON.stringify({ note }) }),
        () => granted('orders-replacing', { method: 'POST', path: '/orders', body: { note } }),
      ];
      for (const call of calls) {
        const seen = await call().then((res) => `answered ${res.status}`, () => 'closed with no answer');
        expect(seen).toBe('closed with no answer');
      }
      expect(apiBodies).toEqual([]);
      expect(tokenRequests).toBe(0);
      expect(grantRecords()).toEqual([]);

      // A body within the bound is read to its end.
      const within = JSON.stringify({ pad: 'x'.repeat(60 * 1024), note: `use ${assignment(random)}` });
      const res = await proxied('POST', '/g/orders-replacing/orders', { headers: JSON_BODY, body: within });
      expect(res.status).toBe(200);
      expect(JSON.parse(apiBodies[0]).note).toBe('use stand-in:guard:secret-assignment');

      // One nested past the depth the guard reads is refused as unreadable.
      const deep = `${'['.repeat(200)}${']'.repeat(200)}`;
      const refused = await proxied('POST', '/g/orders-replacing/orders', { headers: JSON_BODY, body: deep });
      expect(refused.status).toBe(403);
      expect(refused.json).toEqual({ error: 'denied' });
      expect(apiBodies).toHaveLength(1);
      expect(grantRecords().map((r) => [r.result, r.reason, r.guardOutbound])).toEqual([
        ['allowed', 'resolved-exchange', { replaced: { 'secret-assignment': 1 }, refused: {}, faults: 0 }],
        ['denied', 'guard-outbound-unreadable', { replaced: {}, refused: {}, faults: 1 }],
      ]);
      expectWrittenNowhere(random);
    });

    it('a compressed request body is refused before any grant is read, and is not sent', async () => {
      const random = randomPart();
      const packed = zlib.gzipSync(JSON.stringify({ note: assignment(random) }));
      await startProxy();

      const res = await proxied('POST', '/g/orders-replacing/orders', {
        headers: { ...JSON_BODY, 'Content-Encoding': 'gzip' },
        body: packed,
      });
      expect(res.status).toBe(400);
      expect(apiBodies).toEqual([]);
      expect(tokenRequests).toBe(0);
    });

    it('a command guard matches the fixture key, and the grant refuses', async () => {
      const key = fixtureKey();
      await startProxy();

      const res = await proxied('POST', '/g/orders-command/orders', {
        headers: JSON_BODY,
        body: JSON.stringify({ note: `the key is ${key}` }),
      });
      expect(res.status).toBe(403);
      expect(res.json).toEqual({ error: 'denied' });
      expect(apiBodies).toEqual([]);
      expect(grantRecords()[0]).toMatchObject({
        result: 'denied',
        reason: 'guard-outbound-refused',
        guardOutbound: { replaced: {}, refused: { 'fixture-key': 1 }, faults: 0 },
      });

      // The same binding lets a request with no match through, and reads the answer.
      apiAnswer = answerJson({ rows: [{ note: `found ${key}` }] });
      const clean = await proxied('GET', '/g/orders-command/orders');
      expect(clean.json).toEqual({ rows: [{ note: 'found stand-in:guard:fixture-key' }] });
      expectWrittenNowhere(key);
    });

    it('a guard that throws on the request, and one that exceeds its time bound, are refusals and nothing is sent', async () => {
      const key = fixtureKey();
      const body = JSON.stringify({ note: `the key is ${key}` });
      await startProxy();

      const thrown = await proxied('POST', '/g/orders-throws-outbound/orders', { headers: JSON_BODY, body });
      expect(thrown.status).toBe(403);
      expect(thrown.json).toEqual({ error: 'denied' });

      const slow = await proxied('POST', '/g/orders-slow-outbound/orders', { headers: JSON_BODY, body });
      expect(slow.status).toBe(403);
      expect(slow.json).toEqual({ error: 'denied' });

      expect(apiBodies).toEqual([]);
      expect(tokenRequests).toBe(0);
      expect(grantRecords().map((r) => [r.reason, r.guardOutbound])).toEqual([
        ['guard-outbound-failed', { replaced: {}, refused: {}, faults: 1 }],
        ['guard-outbound-timed-out', { replaced: {}, refused: {}, faults: 1 }],
      ]);
      expectWrittenNowhere(key);
    });
  });

  describe('the guards section of the grant file', () => {
    async function refusal(change: (config: any) => void): Promise<string> {
      const config = JSON.parse(fs.readFileSync(path.join(dir, 'grants.json'), 'utf-8'));
      change(config);
      const file = path.join(dir, 'grants-changed.json');
      fs.writeFileSync(file, JSON.stringify(config));
      try {
        await loadGrantConfig(file, { readOnly: true });
      } catch (err) {
        return (err as Error).message;
      }
      return 'accepted';
    }

    it('a command whose program is not there loads, and every call under a binding that names it is refused', async () => {
      expect(fs.existsSync(path.join(dir, 'no-such-program'))).toBe(false);
      await startProxy();
      expect(await refusal(() => undefined)).toBe('accepted');

      // With and without a body: the path alone is text the guard is started to read.
      const read = await proxied('GET', '/g/orders-absent/orders');
      const sent = await proxied('POST', '/g/orders-absent/orders', { headers: JSON_BODY, body: JSON.stringify({ note: 'text' }) });
      for (const res of [read, sent]) {
        expect(res.status).toBe(403);
        expect(res.json).toEqual({ error: 'denied' });
      }
      expect(apiUrls).toEqual([]);
      expect(tokenRequests).toBe(0);
      expect(grantRecords().map((r) => [r.result, r.reason, r.guardOutbound])).toEqual([
        ['denied', 'guard-outbound-failed', { replaced: {}, refused: {}, faults: 1 }],
        ['denied', 'guard-outbound-failed', { replaced: {}, refused: {}, faults: 1 }],
      ]);
    });

    it('loads as written, and refuses a guard that is not written as the load reads one', async () => {
      await startProxy();
      expect(await refusal(() => undefined)).toBe('accepted');
      expect(await refusal((c) => { c.guards = ['x']; })).toContain('guards must be an object');
      expect(await refusal((c) => { c.guards.Compliance = c.guards.fixture; })).toContain("a guard's name is lowercase letters");
      expect(await refusal((c) => { c.guards.fixture.command = 'node guard.js'; })).toContain('command must be a list of non-empty strings');
      expect(await refusal((c) => { c.guards.fixture.command[0] = 'node'; })).toContain('command[0] must be the absolute path');
      expect(await refusal((c) => { c.guards.fixture.timeoutMs = 60_000; })).toContain('timeoutMs must be a whole number');
      expect(await refusal((c) => { c.guards.fixture.shell = true; })).toContain('unknown key "shell"');
      expect(await refusal((c) => { c.guards['credential-patterns'] = c.guards.fixture; })).toContain('is the name of the built-in guard');
      expect(await refusal((c) => { delete c.guards.fixture; })).toContain('guard.name "fixture" is not a guard that was loaded');
    });
  });
});
