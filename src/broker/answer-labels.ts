/**
 * Labels: the kinds of data in a JSON answer, and which of them an agent may read.
 *
 * A LABEL is a word for a kind of data, such as `contact`, `credential`, `free-text` or `public`.
 * No label has a meaning in this code. A label is a word the operator writes in two places: in a
 * LABEL MAP, which gives each field of an upstream's answer its label, and in a grant binding,
 * which names the labels an agent may read.
 *
 * A label map is a list of patterns, each with one label. A PATTERN is a path as a field list
 * writes it (./answer-fields: member names joined by `.`, `[]` after a name whose value is an
 * array, `[]` first when the answer itself is an array), where a step may also be `*`, which
 * stands for any one member name: `items[].customer.*`. A pattern labels VALUES, not subtrees: a
 * string, a number, a boolean or a null found exactly there. Where two patterns fit one value,
 * the one that names the member is followed before the one that wrote `*`, decided at the first
 * step where the two differ.
 *
 * DEFAULT DENY. A value no pattern labels is withheld and counted as unlabelled, at every depth
 * and in every element of a list, whatever the grant names. A member the upstream adds to its
 * answer tomorrow has no label, so it is withheld with no change to the map or the grant.
 *
 * A withheld value is replaced by a STAND-IN:
 *
 *   stand-in:unlabelled         no pattern labels the value
 *   stand-in:<label>            the value has a label the grant does not name
 *   stand-in:<label>:<32 hex>   the same, under a grant that asks for a keyed token
 *
 * The first two carry nothing derived from the value: not its type, not its length. The keyed
 * token is the first 128 bits of HMAC-SHA-256 over the label, the value's type and the value,
 * under a key drawn for this one answer and dropped when the answer is built, so two equal values
 * with one label can be told equal within one answer and no further. An unlabelled value never
 * gets a token.
 *
 * The answer keeps its shape: every object, every array and every member name is passed as it
 * is, and each array keeps its length.
 *
 * WHAT LABELS DO NOT SEE. A label is given to a field, not to what a value says. A value the
 * upstream puts inside free text of an allowed field is not seen by labels: it is served with
 * that field. Member names are structure, and are served too.
 */

import * as crypto from 'crypto';
import { AnswerUnreadableError, MAX_FIELD_LIST_ANSWER_BYTES } from './answer-fields';

/** A label: a lowercase letter, then lowercase letters, digits and hyphens, 32 characters at most. */
const LABEL = /^[a-z][a-z0-9-]{0,31}$/;

/**
 * Words a label may not be: the word a stand-in uses for a value with no label, and the four
 * types a field list's stand-in names, so a stand-in of one form is never read as the other.
 */
const RESERVED_LABELS = new Set(['unlabelled', 'string', 'number', 'boolean', 'null']);

/** The stand-in of a value no pattern labels. */
export const UNLABELLED_STAND_IN = 'stand-in:unlabelled';

/** The form of a stand-in made under labels, whole. */
export const LABEL_STAND_IN = /^stand-in:[a-z][a-z0-9-]{0,31}(?::[0-9a-f]{32})?$/;

/** The most patterns a label map may hold. */
export const MAX_LABEL_PATTERNS = 1024;

/** The deepest nesting read under labels. */
const MAX_DEPTH = 128;

const NAME = '(?:[^.\\[\\]*]+|\\*)';
const PATTERN = new RegExp(`^(?:${NAME}(?:\\[\\])*|(?:\\[\\])+)(?:\\.${NAME}(?:\\[\\])*)*$`);

/** The patterns of a label map, as a tree the answer is walked beside. */
interface PatternNode {
  /** A pattern ends here: a value found here has this label. */
  label?: string;
  /** By member name. A `Map`, so a name such as `constructor` finds nothing it was not given. */
  members: Map<string, PatternNode>;
  /** Any member name: the step `*`. */
  any?: PatternNode;
  /** The elements of an array found here. */
  items?: PatternNode;
}

/** Why `label` is not a label, or undefined when it is one. The text quotes nothing. */
export function labelFault(label: unknown): string | undefined {
  if (typeof label !== 'string' || !LABEL.test(label)) {
    return (
      'a label is a lowercase letter followed by lowercase letters, digits and hyphens, 32 ' +
      'characters at most, such as "contact" or "free-text"'
    );
  }
  if (RESERVED_LABELS.has(label)) {
    return 'a stand-in uses this word itself, so it cannot be a label';
  }
  return undefined;
}

/** Why `pattern` is not a pattern of the grammar above, or undefined when it is one. */
export function labelPatternFault(pattern: unknown): string | undefined {
  if (typeof pattern !== 'string' || pattern === '') return 'a path is a non-empty string';
  if (!PATTERN.test(pattern)) {
    return (
      'a path is member names joined by ".", with "[]" after a name whose value is an array ' +
      '(items[].id), "[]" first when the answer itself is an array ([].id), and "*" alone in ' +
      'place of a name for any one member (customer.*)'
    );
  }
  return undefined;
}

/** A label map, checked and ready to read an answer with. Made by {@link parseLabelMap}. */
export class LabelMap {
  /** @internal */
  constructor(
    /** Every label a pattern of the map gives. */
    readonly labels: ReadonlySet<string>,
    /** How many patterns the map holds. */
    readonly patternCount: number,
    /** @internal The patterns as a tree. */
    readonly root: unknown,
  ) {
    Object.freeze(this);
  }
}

const MAP_KEYS = ['version', 'patterns'];
const PATTERN_KEYS = ['path', 'label'];

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Describe a rejected value in an error without printing an object's contents. */
function describe(v: unknown): string {
  if (v === null) return 'null';
  if (v === undefined) return 'undefined';
  if (typeof v === 'string') return `"${v}"`;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return Array.isArray(v) ? 'an array' : 'an object';
}

/**
 * Check the parsed JSON of a label map and compile it, or throw saying what in it this build
 * cannot apply. The whole map is checked before any of it is returned: a map with one pattern
 * that cannot be read is refused whole, never loaded without that pattern.
 *
 *   { "version": 1, "patterns": [ { "path": "items[].id", "label": "public" } ] }
 */
export function parseLabelMap(raw: unknown): LabelMap {
  if (!isRecord(raw)) {
    throw new Error(`it must be a JSON object with a "patterns" list, not ${describe(raw)}.`);
  }
  for (const key of Object.keys(raw)) {
    if (!MAP_KEYS.includes(key)) {
      throw new Error(
        `it has an unknown key "${key}". A label map may carry: ${MAP_KEYS.join(', ')}. A key ` +
        `this build does not read is refused rather than ignored.`,
      );
    }
  }
  if (raw.version !== undefined && raw.version !== 1) {
    throw new Error(`version must be 1 or absent, not ${describe(raw.version)}.`);
  }
  if (!Array.isArray(raw.patterns)) {
    throw new Error(
      `patterns must be an array of { "path": ..., "label": ... }, not ${describe(raw.patterns)}.`,
    );
  }
  // Spread first, so a hole is read as `undefined` and refused below.
  const entries = [...(raw.patterns as unknown[])];
  if (entries.length > MAX_LABEL_PATTERNS) {
    throw new Error(`patterns holds ${entries.length} entries; it may hold at most ${MAX_LABEL_PATTERNS}.`);
  }

  const root: PatternNode = { members: new Map() };
  const labels = new Set<string>();
  const seen = new Set<string>();
  entries.forEach((entry, index) => {
    const where = `patterns[${index}]`;
    if (!isRecord(entry)) {
      throw new Error(`${where} must be an object with path and label, not ${describe(entry)}.`);
    }
    for (const key of Object.keys(entry)) {
      if (!PATTERN_KEYS.includes(key)) {
        throw new Error(`${where}: unknown key "${key}". A pattern carries path and label.`);
      }
    }
    const { path, label } = entry;
    const pathFault = labelPatternFault(path);
    if (pathFault !== undefined) {
      throw new Error(
        `${where}: path is ${describe(path)}, which is not a path this build reads: ${pathFault}. ` +
        `A pattern it cannot read is refused rather than ignored, because the field it was ` +
        `meant to label would be withheld as unlabelled with nothing to say why.`,
      );
    }
    const wordFault = labelFault(label);
    if (wordFault !== undefined) {
      throw new Error(`${where}: label is ${describe(label)}, which is not a label: ${wordFault}.`);
    }
    if (seen.has(path as string)) {
      throw new Error(
        `${where}: the path ${describe(path)} is written twice. One field has one label: keep ` +
        `one of the two.`,
      );
    }
    seen.add(path as string);
    labels.add(label as string);

    let node = root;
    for (const step of (path as string).split('.')) {
      const bracket = step.indexOf('[');
      const name = bracket === -1 ? step : step.slice(0, bracket);
      const arrays = bracket === -1 ? 0 : (step.length - bracket) / 2;
      if (name === '*') {
        node.any ??= { members: new Map() };
        node = node.any;
      } else if (name !== '') {
        let next = node.members.get(name);
        if (!next) {
          next = { members: new Map() };
          node.members.set(name, next);
        }
        node = next;
      }
      for (let i = 0; i < arrays; i += 1) {
        node.items ??= { members: new Map() };
        node = node.items;
      }
    }
    node.label = label as string;
  });

  return new LabelMap(labels, entries.length, root);
}

/** How many values with one label were served, and how many withheld. */
export interface LabelCount {
  served: number;
  withheld: number;
}

/** What reading an answer under labels came to. */
export interface LabelledAnswer {
  /** The answer as the agent receives it. */
  body: unknown;
  /** By label, in the order of the labels' names: the values served and the values withheld. */
  labelCounts: Record<string, LabelCount>;
  /** How many values no pattern labels. Each was withheld. */
  unlabelled: number;
}

/**
 * The answer `body` as an agent may read it: a value is served when a pattern of `map` gives it
 * a label that `allowed` names, and is replaced by a stand-in otherwise.
 *
 * `body` is what the worker hands back, and is accepted and refused as a field list accepts and
 * refuses it (./answer-fields): text and a bare JSON string are refused, an answer with no body
 * comes back as it is, and anything else must be JSON within the size and depth bounds.
 *
 * With `options.token`, a withheld value that has a label gets the keyed token after its label.
 *
 * Throws {@link AnswerUnreadableError} for an answer it refuses, and nothing of that answer is
 * returned.
 */
export function filterByLabels(
  body: unknown,
  map: LabelMap,
  allowed: readonly string[],
  options: { token?: boolean } = {},
): LabelledAnswer {
  if (body === undefined || body === '') return { body, labelCounts: {}, unlabelled: 0 };
  if (typeof body === 'string') throw new AnswerUnreadableError();

  const served = new Set(allowed);
  const key = options.token === true ? crypto.randomBytes(32) : undefined;
  const counts = new Map<string, LabelCount>();
  let unlabelled = 0;
  let size = 0;

  const count = (bytes: number): void => {
    size += bytes;
    if (size > MAX_FIELD_LIST_ANSWER_BYTES) throw new AnswerUnreadableError();
  };

  const withholdUnlabelled = (): string => {
    unlabelled += 1;
    return UNLABELLED_STAND_IN;
  };

  /** One value: `type` and `text` say it for the keyed token and reach nothing else. */
  const read = (value: unknown, type: string, text: string, nodes: readonly PatternNode[]): unknown => {
    const label = nodes.find((node) => node.label !== undefined)?.label;
    // DEFAULT DENY: a value no pattern labels is withheld, whatever the grant names.
    if (label === undefined) return withholdUnlabelled();

    let tally = counts.get(label);
    if (!tally) {
      tally = { served: 0, withheld: 0 };
      counts.set(label, tally);
    }
    if (served.has(label)) {
      tally.served += 1;
      return value;
    }
    tally.withheld += 1;
    if (key === undefined) return `stand-in:${label}`;
    const mac = crypto
      .createHmac('sha256', key)
      .update(label)
      .update('\0')
      .update(type)
      .update('\0')
      .update(text, 'utf-8');
    return `stand-in:${label}:${mac.digest('hex').slice(0, 32)}`;
  };

  const walk = (value: unknown, nodes: readonly PatternNode[], depth: number): unknown => {
    if (depth > MAX_DEPTH) throw new AnswerUnreadableError();
    if (value === null) {
      count(4);
      return read(value, 'null', '', nodes);
    }
    switch (typeof value) {
      case 'string':
        count(Buffer.byteLength(value, 'utf-8') + 2);
        return read(value, 'string', value, nodes);
      case 'number': {
        if (!Number.isFinite(value)) throw new AnswerUnreadableError();
        const text = JSON.stringify(value);
        count(text.length);
        return read(value, 'number', text, nodes);
      }
      case 'boolean':
        count(value ? 4 : 5);
        return read(value, 'boolean', value ? 'true' : 'false', nodes);
      case 'object':
        break;
      default:
        throw new AnswerUnreadableError();
    }

    const object = value as object;
    const proto: unknown = Object.getPrototypeOf(object);
    count(2);
    if (Array.isArray(object)) {
      if (proto !== Array.prototype) throw new AnswerUnreadableError();
      const inside = nodes.flatMap((node) => (node.items ? [node.items] : []));
      const items: unknown[] = [];
      for (let i = 0; i < object.length; i += 1) {
        if (!(i in object)) throw new AnswerUnreadableError();
        items.push(walk(object[i], inside, depth + 1));
      }
      return items;
    }
    if (proto !== Object.prototype && proto !== null) throw new AnswerUnreadableError();
    const members = object as Record<string, unknown>;
    const entries: Array<[string, unknown]> = [];
    for (const name of Object.keys(members)) {
      count(Buffer.byteLength(name, 'utf-8') + 3);
      // The pattern that names the member, then the one that wrote `*`, for each pattern still
      // being followed and in their order: the first to end at a value gives its label.
      const inside: PatternNode[] = [];
      for (const node of nodes) {
        const named = node.members.get(name);
        if (named) inside.push(named);
        if (node.any) inside.push(node.any);
      }
      entries.push([name, walk(members[name], inside, depth + 1)]);
    }
    // Object.fromEntries defines each name as an own property, `__proto__` included.
    return Object.fromEntries(entries);
  };

  try {
    const answer = walk(body, [map.root as PatternNode], 0);
    const labelCounts: Record<string, LabelCount> = {};
    for (const label of [...counts.keys()].sort()) labelCounts[label] = counts.get(label)!;
    return { body: answer, labelCounts, unlabelled };
  } catch {
    // Whatever stopped the walk, the answer is refused whole and the text of what was thrown
    // goes nowhere.
    throw new AnswerUnreadableError();
  } finally {
    key?.fill(0);
  }
}
