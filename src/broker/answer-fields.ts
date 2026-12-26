/**
 * The field list of a grant: the fields of a JSON answer an agent may read.
 *
 * A binding in the grant file may carry `fields`, a list of paths into the downstream's JSON
 * answer. Under such a binding the agent receives the answer's structure, its objects, arrays
 * and member names, with a real value only at a listed path. Every other value is replaced by
 * a stand-in before the answer leaves the grant resolver, so a value the grant does not name is
 * never handed to the route that answers the agent.
 *
 * A PATH is member names joined by `.`, with `[]` after a name whose value is an array and whose
 * elements the path goes on into: `items[].id`, `customer.name`, `tags[]`. A path that starts
 * with `[]` reads an answer that is an array at the top: `[].id`. There is no wildcard.
 *
 * A path names VALUES, not subtrees. It keeps a string, a number, a boolean or a null found
 * exactly there. An object or an array found at a listed path is not released whole: each value
 * inside it is kept only when a path of its own names it. So adding a member to the downstream's
 * answer never widens what an agent reads.
 *
 * A STAND-IN is `stand-in:<type>:<32 hex characters>`, where the type is `string`, `number`,
 * `boolean` or `null`. The hex is the first 128 bits of HMAC-SHA-256 over the type and the
 * value, under a key drawn for this one answer and dropped when the answer is built. Two equal
 * values in one answer get the same stand-in, so they can still be told equal; the same value
 * in another answer gets another, and a stand-in cannot be tested against a guessed value. Its
 * length says nothing of the value's.
 *
 * Member names are structure and are passed as they are. An answer that keeps data in its member
 * names (a map keyed by an email address, say) shows those names to the agent.
 */

import * as crypto from 'crypto';

/** The type a stand-in names. */
export type StandInType = 'string' | 'number' | 'boolean' | 'null';

/** The form of a stand-in, whole. */
export const STAND_IN = /^stand-in:(?:string|number|boolean|null):[0-9a-f]{32}$/;

/**
 * The largest answer read under a field list: 1 MiB, the bound the broker already holds a JSON
 * answer it parses to (the AIM client's). It is measured as the UTF-8 bytes of the answer's
 * member names and values plus one for each value, which the answer's JSON text is never
 * shorter than.
 */
export const MAX_FIELD_LIST_ANSWER_BYTES = 1024 * 1024;

/** The deepest nesting read under a field list. */
const MAX_DEPTH = 128;

/** One step of a path: a member name, an array's elements, or both in that order. */
const NAME = '[^.\\[\\]*]+';
const PATH = new RegExp(`^(?:${NAME}(?:\\[\\])*|(?:\\[\\])+)(?:\\.${NAME}(?:\\[\\])*)*$`);

/** The paths of a field list, as a tree the answer is walked beside. */
interface FieldNode {
  /** A path ends here: a value found here is kept. */
  leaf: boolean;
  /** By member name. A `Map`, so a name such as `constructor` finds nothing it was not given. */
  members: Map<string, FieldNode>;
  /** The elements of an array found here. */
  items?: FieldNode;
}

/**
 * Why `path` is not a path of the grammar above, or undefined when it is one. The text quotes
 * nothing: the caller names the path.
 */
export function fieldPathFault(path: unknown): string | undefined {
  if (typeof path !== 'string' || path === '') return 'a path is a non-empty string';
  if (path.includes('*')) {
    return 'a path has no wildcard: name each field, with [] after a member that is an array';
  }
  if (!PATH.test(path)) {
    return (
      'a path is member names joined by ".", with "[]" after a name whose value is an array ' +
      '(items[].id), or "[]" first when the answer itself is an array ([].id)'
    );
  }
  return undefined;
}

function compile(paths: readonly string[]): FieldNode {
  const root: FieldNode = { leaf: false, members: new Map() };
  for (const path of paths) {
    if (fieldPathFault(path) !== undefined) throw new AnswerUnreadableError();
    let node = root;
    for (const step of path.split('.')) {
      const bracket = step.indexOf('[');
      const name = bracket === -1 ? step : step.slice(0, bracket);
      const arrays = bracket === -1 ? 0 : (step.length - bracket) / 2;
      if (name !== '') {
        let next = node.members.get(name);
        if (!next) {
          next = { leaf: false, members: new Map() };
          node.members.set(name, next);
        }
        node = next;
      }
      for (let i = 0; i < arrays; i += 1) {
        node.items ??= { leaf: false, members: new Map() };
        node = node.items;
      }
    }
    node.leaf = true;
  }
  return root;
}

/**
 * The answer cannot be read under a field list: it is not JSON, or it is past the size or depth
 * bound. The message is fixed text and quotes nothing of the answer.
 */
export class AnswerUnreadableError extends Error {
  constructor() {
    super('the answer is not JSON the broker can read under a field list');
  }
}

/** What reading an answer under a field list came to. */
export interface FilteredAnswer {
  /** The answer as the agent receives it. */
  body: unknown;
  /** How many values were replaced by a stand-in. */
  replaced: number;
}

/**
 * The answer `body` as an agent may read it under the field list `paths`.
 *
 * `body` is what the worker hands back: a parsed JSON value, or text when the downstream's
 * answer did not parse. Text is refused, and so is a bare JSON string, which the worker cannot
 * tell from text. An answer with no body at all (an empty string, or none) holds no value and
 * comes back as it is. Anything else must be within the JSON value space, plain objects, arrays,
 * strings, finite numbers, booleans and null, and within the size and depth bounds.
 *
 * Throws {@link AnswerUnreadableError} for an answer it refuses, and nothing of that answer is
 * returned.
 */
export function filterAnswer(body: unknown, paths: readonly string[]): FilteredAnswer {
  if (body === undefined || body === '') return { body, replaced: 0 };
  if (typeof body === 'string') throw new AnswerUnreadableError();

  const root = compile(paths);
  const key = crypto.randomBytes(32);
  // The same value is met often in a list; its stand-in is computed once.
  const made = new Map<string, string>();
  let replaced = 0;
  let size = 0;

  const count = (bytes: number): void => {
    size += bytes;
    if (size > MAX_FIELD_LIST_ANSWER_BYTES) throw new AnswerUnreadableError();
  };

  const standIn = (type: StandInType, text: string): string => {
    replaced += 1;
    const id = `${type}:${text}`;
    let token = made.get(id);
    if (token === undefined) {
      const mac = crypto.createHmac('sha256', key).update(type).update('\0').update(text, 'utf-8');
      token = `stand-in:${type}:${mac.digest('hex').slice(0, 32)}`;
      made.set(id, token);
    }
    return token;
  };

  const walk = (value: unknown, node: FieldNode | undefined, depth: number): unknown => {
    if (depth > MAX_DEPTH) throw new AnswerUnreadableError();
    const keep = node?.leaf === true;
    if (value === null) {
      count(4);
      return keep ? null : standIn('null', '');
    }
    switch (typeof value) {
      case 'string':
        count(Buffer.byteLength(value, 'utf-8') + 2);
        return keep ? value : standIn('string', value);
      case 'number': {
        if (!Number.isFinite(value)) throw new AnswerUnreadableError();
        // The number's JSON text, so equal numbers are equal here however they were written.
        const text = JSON.stringify(value);
        count(text.length);
        return keep ? value : standIn('number', text);
      }
      case 'boolean':
        count(value ? 4 : 5);
        return keep ? value : standIn('boolean', value ? 'true' : 'false');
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
      const items: unknown[] = [];
      for (let i = 0; i < object.length; i += 1) {
        if (!(i in object)) throw new AnswerUnreadableError();
        items.push(walk(object[i], node?.items, depth + 1));
      }
      return items;
    }
    if (proto !== Object.prototype && proto !== null) throw new AnswerUnreadableError();
    const members = object as Record<string, unknown>;
    const entries: Array<[string, unknown]> = [];
    for (const name of Object.keys(members)) {
      count(Buffer.byteLength(name, 'utf-8') + 3);
      entries.push([name, walk(members[name], node?.members.get(name), depth + 1)]);
    }
    // Object.fromEntries defines each name as an own property, `__proto__` included.
    return Object.fromEntries(entries);
  };

  try {
    return { body: walk(body, root, 0), replaced };
  } catch {
    // Whatever stopped the walk (a value outside JSON, the bound, a cycle that ran the stack
    // out), the answer is refused whole and the text of what was thrown goes nowhere.
    throw new AnswerUnreadableError();
  } finally {
    key.fill(0);
  }
}
