/**
 * The second guard: a reader that stands on the path of a brokered call in both directions.
 *
 * A binding's `fields` and `labels` decide by where a value sits in an answer. Neither reads
 * what a value says, so a sensitive value inside free text of an allowed field is served with
 * that field. A binding may name a GUARD beside them. The guard reads text:
 *
 *   outbound  the agent's request: its path, its query and its body, before anything is sent
 *             to the upstream and before a credential is asked for. Its method is not read: it
 *             is one of a fixed list (`PROXY_METHODS`, ./proxy). The path is read as written,
 *             as the worker sends it to the binding's audience and as the upstream decodes
 *             it (`decodedPathForms`), and each member of the query the first reading left
 *             as it was is read once more as it is sent, `name=value` (`queryMembersAsSent`)
 *   inbound   the upstream's answer, after the field rules, before it is returned to the agent
 *
 * THE SEAM DOES NOT KNOW THE GUARD. `guardValues` collects every text of what it is handed
 * (each string, each number as its JSON text, each member name; an empty one is no text),
 * hands the list to the guard once, and gets back findings: for a text, a span and the CLASS
 * of what the span holds. The seam replaces each span by a stand-in that names the class,
 * `stand-in:guard:<class>`, and counts the replacements by class. A guard is any object with
 * a `read` and a time bound.
 *
 * Two forms are made here:
 *
 *   patternsGuard   a list of expressions, each with a class. The broker's built-in guard,
 *                   `credential-patterns`, is this form over the credential patterns the rest
 *                   of this tool scans with. A finding runs from the start of a match to the
 *                   end of the run of characters it sits in, so a value longer than its
 *                   expression describes is one finding to its end (`VALUE_TAIL`). A private
 *                   key block is found by its first line and is one finding through its last.
 *   commandGuard    a local command, started once per reading with no shell. The texts go to
 *                   its standard input as JSON and its findings are read from its standard
 *                   output. It is ended when its time bound passes.
 *
 * Neither form opens a connection: the first runs expressions in this process, and the second
 * starts the program the operator named and hands it nothing but the texts.
 *
 * FAIL CLOSED. A guard that throws, exits with an error, answers with something that is not a
 * list of findings, or takes longer than its bound has not read the texts, and `guardValues`
 * says so with a fault. So does a value it cannot read whole: one outside JSON, past the size
 * or depth bound, or whose member names would collide once a span in one is replaced. The
 * caller refuses on a fault and counts it apart from the matches.
 *
 * WHAT A GUARD DOES NOT SEE. A guard sees what one of its rules describes and nothing else. A
 * value no rule describes passes it.
 */

import { spawn } from 'child_process';
import { credentialSpans } from '../redact';
import { resolveDownstreamUrl } from './worker';

/** Which way the text is travelling. */
export type GuardDirection = 'inbound' | 'outbound';

/** One span a guard matched: `texts[text].slice(start, end)` holds something of `class`. */
export interface GuardFinding {
  text: number;
  start: number;
  end: number;
  class: string;
}

/** A guard, as the seam sees one. */
export interface Guard {
  /** How long one reading may take, in milliseconds. A reading that takes longer is a fault. */
  readonly timeoutMs: number;
  /**
   * Read `texts` and return a finding for every span a rule matches. `signal` is aborted when
   * the time bound passes; a guard that started something ends it then.
   */
  read(
    texts: readonly string[],
    direction: GuardDirection,
    signal: AbortSignal,
  ): Promise<readonly GuardFinding[]> | readonly GuardFinding[];
}

/** Why a reading is not one: the guard failed, ran out of time, or the value cannot be read. */
export type GuardFault = 'failed' | 'timed-out' | 'unreadable';

/** What reading values through a guard came to. */
export type GuardReading =
  | {
      ok: true;
      /** The values, in the order given, with a stand-in in place of every matched span. */
      values: unknown[];
      /** For each value, whether a span in it was replaced. */
      changed: boolean[];
      /** By class, in the order of the classes' names: how many spans were replaced. */
      matches: Record<string, number>;
    }
  | { ok: false; fault: GuardFault };

/** What the record of a call carries for one direction: counts, never a value. */
export interface GuardCounts {
  /** By class, the matches that were replaced by a stand-in. */
  replaced: Record<string, number>;
  /** By class, the matches the call was refused for. */
  refused: Record<string, number>;
  /** 1 when the guard failed, ran out of time or could not read the value, and 0 otherwise. */
  faults: number;
}

/** A class: a lowercase letter, then lowercase letters, digits and hyphens, 48 characters at most. */
const CLASS = /^[a-z][a-z0-9-]{0,47}$/;

/** A class of this form would read as the keyed token of a stand-in made under labels. */
const TOKEN_SHAPED = /^[0-9a-f]{32}$/;

/** The form of a guard's stand-in, whole. */
export const GUARD_STAND_IN = /^stand-in:guard:[a-z][a-z0-9-]{0,47}$/;

/** The name of the built-in guard. */
export const CREDENTIAL_PATTERNS_GUARD = 'credential-patterns';

/** The time bound of a patterns guard, and of a command guard that states none. */
export const DEFAULT_GUARD_TIMEOUT_MS = 2000;

/** The shortest and the longest time bound a guard may state. */
export const MIN_GUARD_TIMEOUT_MS = 50;
export const MAX_GUARD_TIMEOUT_MS = 10_000;

/** The most text one reading holds: 1 MiB, the bound an answer is read to under a field list. */
export const MAX_GUARDED_BYTES = 1024 * 1024;

/** The most a command guard's answer may hold. */
const MAX_COMMAND_OUTPUT_BYTES = 4 * 1024 * 1024;

/** The most findings one reading may return. */
const MAX_FINDINGS = 100_000;

/** The deepest nesting read. */
const MAX_DEPTH = 128;

/** Why `name` is not a class, or undefined when it is one. */
export function guardClassFault(name: unknown): string | undefined {
  if (typeof name !== 'string' || !CLASS.test(name) || TOKEN_SHAPED.test(name)) {
    return (
      'a class is a lowercase letter followed by lowercase letters, digits and hyphens, 48 ' +
      'characters at most, such as "date-of-birth"'
    );
  }
  return undefined;
}

/** The stand-in of a span of `className`. */
export function guardStandIn(className: string): string {
  return `stand-in:guard:${className}`;
}

class Unreadable extends Error {}

/** Collect the texts of `value` into `texts`, in the order `rebuild` walks them. */
function collect(value: unknown, texts: string[], size: { bytes: number }, depth: number): void {
  if (depth > MAX_DEPTH) throw new Unreadable();
  const add = (text: string): void => {
    // An empty text is no text: nothing can be found in it, so the guard is not handed it.
    if (text === '') return;
    size.bytes += Buffer.byteLength(text, 'utf-8') + 1;
    if (size.bytes > MAX_GUARDED_BYTES) throw new Unreadable();
    texts.push(text);
  };
  if (value === null || value === undefined) return;
  switch (typeof value) {
    case 'string':
      add(value);
      return;
    case 'number':
      if (!Number.isFinite(value)) throw new Unreadable();
      add(JSON.stringify(value));
      return;
    case 'boolean':
      return;
    case 'object':
      break;
    default:
      throw new Unreadable();
  }
  const object = value as object;
  const proto: unknown = Object.getPrototypeOf(object);
  if (Array.isArray(object)) {
    if (proto !== Array.prototype) throw new Unreadable();
    for (let i = 0; i < object.length; i += 1) {
      if (!(i in object)) throw new Unreadable();
      collect(object[i], texts, size, depth + 1);
    }
    return;
  }
  if (proto !== Object.prototype && proto !== null) throw new Unreadable();
  const members = object as Record<string, unknown>;
  for (const name of Object.keys(members)) {
    add(name);
    collect(members[name], texts, size, depth + 1);
  }
}

/** The spans of one text, merged where they overlap, each with the class of its first finding. */
interface Span {
  start: number;
  end: number;
  class: string;
}

/**
 * Check what a guard returned against the texts it was handed, and group it by text. Anything
 * that is not a list of findings inside those texts throws: the guard did not answer.
 */
function spansByText(findings: unknown, texts: readonly string[]): Map<number, Span[]> {
  if (!Array.isArray(findings) || findings.length > MAX_FINDINGS) throw new Error('not a list of findings');
  const byText = new Map<number, Span[]>();
  for (const raw of [...(findings as unknown[])]) {
    if (typeof raw !== 'object' || raw === null) throw new Error('a finding is not an object');
    const { text, start, end, class: className } = raw as Record<string, unknown>;
    if (
      !Number.isInteger(text) || (text as number) < 0 || (text as number) >= texts.length ||
      !Number.isInteger(start) || !Number.isInteger(end) ||
      (start as number) < 0 || (end as number) <= (start as number) ||
      (end as number) > texts[text as number].length ||
      guardClassFault(className) !== undefined
    ) {
      throw new Error('a finding names no span of the texts');
    }
    const list = byText.get(text as number) ?? [];
    list.push({ start: start as number, end: end as number, class: className as string });
    byText.set(text as number, list);
  }
  for (const [index, list] of byText) {
    list.sort((a, b) => a.start - b.start || b.end - a.end);
    const merged: Span[] = [];
    for (const span of list) {
      const last = merged[merged.length - 1];
      if (last && span.start < last.end) last.end = Math.max(last.end, span.end);
      else merged.push({ ...span });
    }
    byText.set(index, merged);
  }
  return byText;
}

/**
 * Read `values` through `guard`: every text of them goes to the guard in one reading, and each
 * span it finds is replaced by the stand-in of its class.
 *
 * A value is what the broker forwards or returns: a JSON value, text, or nothing. A number in
 * which a span is found is replaced whole. Booleans and nulls hold no text and are not read,
 * and an empty string or member name is no text: the guard is handed none of them, and values
 * that hold no other text start no reading.
 * With `whole`, a string in which a span is found is replaced whole too, by the stand-in of
 * the class of its first span, and counted once.
 *
 * Never throws. Nothing of a value, and nothing a guard threw or printed, is in what it returns
 * on a fault.
 */
export async function guardValues(
  guard: Guard,
  direction: GuardDirection,
  values: readonly unknown[],
  whole = false,
): Promise<GuardReading> {
  const texts: string[] = [];
  try {
    const size = { bytes: 0 };
    for (const value of values) collect(value, texts, size, 0);
  } catch {
    return { ok: false, fault: 'unreadable' };
  }
  if (texts.length === 0) return { ok: true, values: [...values], changed: values.map(() => false), matches: {} };

  const bound = guard.timeoutMs;
  if (!Number.isInteger(bound) || bound < 1 || bound > MAX_GUARD_TIMEOUT_MS) return { ok: false, fault: 'failed' };

  // The guard is raced against its bound, and a guard that returned late because it held this
  // thread is still late: the time is read again once it answers.
  const controller = new AbortController();
  const started = performance.now();
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<'late'>((resolve) => {
    timer = setTimeout(() => resolve('late'), bound);
  });
  let spans: Map<number, Span[]>;
  try {
    const reading = Promise.resolve().then(() => guard.read(Object.freeze([...texts]), direction, controller.signal));
    // A guard that fails after its bound has no one left to tell.
    reading.catch(() => undefined);
    const answer = await Promise.race([reading, late]);
    if (answer === 'late' || performance.now() - started > bound) return { ok: false, fault: 'timed-out' };
    spans = spansByText(answer, texts);
  } catch {
    return { ok: false, fault: 'failed' };
  } finally {
    clearTimeout(timer);
    controller.abort();
  }

  const counts = new Map<string, number>();
  let next = 0;
  let changedHere = false;
  const replaceIn = (text: string, asOne: boolean): string => {
    // As `collect`: an empty text was not handed to the guard and has no place in its list.
    if (text === '') return text;
    const found = spans.get(next);
    next += 1;
    if (found === undefined) return text;
    changedHere = true;
    if (asOne) {
      counts.set(found[0].class, (counts.get(found[0].class) ?? 0) + 1);
      return guardStandIn(found[0].class);
    }
    let out = '';
    let at = 0;
    for (const span of found) {
      counts.set(span.class, (counts.get(span.class) ?? 0) + 1);
      out += text.slice(at, span.start) + guardStandIn(span.class);
      at = span.end;
    }
    return out + text.slice(at);
  };
  // The same walk as `collect`, so the nth text met here is the nth text the guard was handed.
  const rebuild = (value: unknown): unknown => {
    if (value === null || value === undefined || typeof value === 'boolean') return value;
    if (typeof value === 'string') return replaceIn(value, whole);
    if (typeof value === 'number') {
      const text = JSON.stringify(value);
      const written = replaceIn(text, true);
      return written === text ? value : written;
    }
    if (Array.isArray(value)) return value.map((item) => rebuild(item));
    const members = value as Record<string, unknown>;
    const entries: Array<[string, unknown]> = [];
    const names = new Set<string>();
    for (const name of Object.keys(members)) {
      const written = replaceIn(name, false);
      if (names.has(written)) throw new Unreadable();
      names.add(written);
      entries.push([written, rebuild(members[name])]);
    }
    // Object.fromEntries defines each name as an own property, `__proto__` included.
    return Object.fromEntries(entries);
  };

  try {
    const out: unknown[] = [];
    const changed: boolean[] = [];
    for (const value of values) {
      changedHere = false;
      out.push(rebuild(value));
      changed.push(changedHere);
    }
    const matches: Record<string, number> = {};
    for (const name of [...counts.keys()].sort()) matches[name] = counts.get(name)!;
    return { ok: true, values: out, changed, matches };
  } catch {
    return { ok: false, fault: 'unreadable' };
  }
}

/**
 * The forms of a request path that the upstream reads and the path as written does not show.
 *
 * A path is resolved as a URL against the binding's audience and sent percent-encoded, and the
 * upstream decodes it. A rule describes the value, not its writing, so the guard is handed the
 * path as written and each form here that differs from it:
 *
 *   - the path as the worker sends it. It is made by the worker's own function with the
 *     binding's own `audience` (`resolveDownstreamUrl`, ./worker), which removes every tab and
 *     line break, reads a backslash as a slash, folds `.` and `..` segments and percent-encodes
 *     what a URL does not carry as written. So a value written with a tab or a line break
 *     inside it is read joined, and a path that names the audience's own host (`/\host/...`)
 *     is read without it, as it is sent;
 *   - the path as written and the path as sent, each percent-decoded once;
 *   - when either carries a query of its own with a `+` in it, that query decoded as a form
 *     is, with `+` read as a space.
 *
 * Decoded once, as an upstream decodes it: a value encoded twice reaches the upstream encoded.
 * An operation's `query` member is not a form of the path (see `queryMembersAsSent`).
 *
 * Undefined when the path cannot be read as the upstream would read it:
 *
 *   - the worker refuses it: it is not text, it does not start with one slash, or it resolves
 *     to another origin than the audience's. Such a path is never sent, so it has no form as
 *     sent, and the resolver refuses it here, before a credential is asked for;
 *   - it does not decode: a `%` that is not followed by two hexadecimal digits, or bytes that
 *     are not UTF-8.
 */
export function decodedPathForms(path: unknown, audience: string): string[] | undefined {
  const forms: string[] = [];
  const add = (form: string): void => {
    if (form !== path && !forms.includes(form)) forms.push(form);
  };
  try {
    if (typeof path !== 'string') return undefined;
    const url = resolveDownstreamUrl(audience, path);
    const sent = url.pathname + url.search;
    for (const written of sent === path ? [path] : [path, sent]) {
      add(written);
      add(decodeURIComponent(written));
      const mark = written.indexOf('?');
      if (mark !== -1 && written.indexOf('+', mark) !== -1) {
        add(decodeURIComponent(written.slice(mark + 1).replace(/\+/g, ' ')));
      }
    }
  } catch {
    return undefined;
  }
  return forms;
}

/**
 * The members of an operation's query as the worker sends them: for each, its name and the
 * text of its value, which the upstream reads as `name=value`.
 *
 * The seam reads a member's name and its value as two texts, so a rule that describes a name
 * and a value together matches neither. The resolver reads each member once more as one text,
 * `name=value`, decoded, as the upstream reads it.
 *
 * Undefined when a value has no text to send (the worker fails on it and sends nothing).
 */
export function queryMembersAsSent(query: unknown): Array<[string, string]> | undefined {
  try {
    // The walk and the text of a value are the worker's own (`HttpsDownstreamCaller.call`).
    return Object.entries((query ?? {}) as Record<string, unknown>).map(([name, value]) => [name, String(value)]);
  } catch {
    return undefined;
  }
}

/** One expression of a patterns guard, and the class its matches are counted under. */
export interface GuardPattern {
  /** The class: the pattern's id. */
  id: string;
  regex: RegExp;
  /**
   * What ends a value of this pattern, stated where the pattern matches the start of a value
   * and no more of it (the first line of a private key block). A finding then runs from the
   * match through the first match of this at or after the start of it, and to the end of the
   * text where none follows.
   */
  through?: RegExp;
}

/**
 * What a finding of a patterns guard goes on across after its match: every character but white
 * space, a double quote, a single quote and a backtick.
 *
 * An expression describes a length (`[0-9a-f]{24}`, or the 512 characters `secret-assignment`
 * reads of a value), and a value can be longer. A finding that ended where the match ends
 * would leave the rest of that value after the stand-in. So a finding runs on to the end of
 * the run of characters its match sits in (`credentialSpans`, ../redact). The characters are
 * those `secret-assignment` reads a value in, which is wider than the tail `clean` rewrites a
 * transcript with: nothing of the user's is rewritten here, and what a wider finding costs is
 * a longer stretch of text under one stand-in.
 */
const VALUE_TAIL = /[^\s"'`]/;

/**
 * A guard over a list of expressions. Every match of every expression in a text is a finding of
 * that expression's class, from the start of the match to the end of the run of characters it
 * sits in (`VALUE_TAIL`): the next white space, quote or backtick, or the end of the text.
 * The text is searched on from there, so two matches with none of those between them are one
 * finding. Throws when a pattern's id is not a class, so a list that cannot be applied whole is
 * not applied in part.
 *
 * A pattern that states what ends its value (`through`) matches the value's start alone, and
 * the rest of the value is not one run of characters: a private key block is lines. Its finding
 * runs from the match through that end, and from there to the end of the run of characters the
 * end sits in. Where the text holds no such end after the match, the finding runs to the end of
 * the text: a value with no end in sight is replaced with what follows it, not left beside the
 * stand-in. A match before the end a finding ran through is part of that finding, so a block is
 * one finding.
 */
export function patternsGuard(patterns: readonly GuardPattern[], timeoutMs: number = DEFAULT_GUARD_TIMEOUT_MS): Guard {
  if (patterns.length === 0) throw new Error('a patterns guard needs at least one pattern');
  const compiled = patterns.map(({ id, regex, through }) => {
    const fault = guardClassFault(id);
    if (fault !== undefined) throw new Error(`the pattern id ${JSON.stringify(id)} is not a class: ${fault}`);
    // Every match in a text, not the first: the expression is rebuilt to search on.
    const flags = regex.flags.replace(/[gy]/g, '');
    return {
      id,
      regex: new RegExp(regex.source, `${flags}g`),
      // Searched from a place in the text on, so it is rebuilt to hold one.
      through: through === undefined ? undefined : new RegExp(through.source, `${through.flags.replace(/[gy]/g, '')}g`),
    };
  });
  return {
    timeoutMs,
    read(texts) {
      const findings: GuardFinding[] = [];
      texts.forEach((text, index) => {
        for (const { id, regex, through } of compiled) {
          // The end the last finding of this pattern ran through, and null once the text holds
          // no end after a match.
          let close: { start: number; end: number } | null | undefined;
          for (const { from, to } of credentialSpans(text, regex, { tail: VALUE_TAIL })) {
            let end = to;
            if (through !== undefined) {
              // A match before that end is inside the last finding. So the text is searched for
              // an end once for each finding, not once for each match: a text of many starts
              // and one end is read once.
              if (close === null || (close !== undefined && from < close.start)) continue;
              through.lastIndex = from;
              const found = through.exec(text);
              close = found === null ? null : { start: found.index, end: found.index + found[0].length };
              if (close === null) {
                end = text.length;
              } else {
                end = Math.max(end, close.end);
                while (end < text.length && VALUE_TAIL.test(text[end])) end += 1;
              }
            }
            findings.push({ text: index, start: from, end, class: id });
          }
        }
      });
      return findings;
    },
  };
}

/**
 * A guard that runs a local command. `command[0]` is the program and the rest its arguments;
 * no shell reads them. One reading starts the program once:
 *
 *   standard input    {"version":1,"direction":"inbound","texts":["...", "..."]}
 *   standard output   {"findings":[{"text":0,"start":4,"end":14,"class":"date-of-birth"}]}
 *
 * `text` is an index into `texts`, and `start` and `end` are offsets into that text in UTF-16
 * code units, as a JavaScript string counts them. The program must exit with status 0. Any other
 * end is a failed reading: another status, a signal, output that is not that JSON, or output
 * past 4 MiB. The program is ended when the bound passes. It is given the `PATH` of the broker
 * and no other variable of its environment, and what it writes to standard error is not read.
 */
export function commandGuard(command: readonly string[], timeoutMs: number = DEFAULT_GUARD_TIMEOUT_MS): Guard {
  if (command.length === 0 || command.some((part) => typeof part !== 'string' || part === '')) {
    throw new Error('a command guard needs a program and arguments that are non-empty strings');
  }
  const [program, ...args] = command;
  return {
    timeoutMs,
    read(texts, direction, signal) {
      return new Promise<readonly GuardFinding[]>((resolve, reject) => {
        const child = spawn(program, args, {
          shell: false,
          stdio: ['pipe', 'pipe', 'ignore'],
          env: { PATH: process.env.PATH ?? '' },
          windowsHide: true,
          signal,
          killSignal: 'SIGKILL',
        });
        const chunks: Buffer[] = [];
        let size = 0;
        let settled = false;
        const fail = (): void => {
          if (settled) return;
          settled = true;
          child.kill('SIGKILL');
          // Fixed text: nothing the program printed or the system reported travels on.
          reject(new Error('the guard command did not answer'));
        };
        child.on('error', fail);
        child.stdin.on('error', () => undefined);
        child.stdout.on('error', fail);
        child.stdout.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_COMMAND_OUTPUT_BYTES) fail();
          else chunks.push(chunk);
        });
        child.on('close', (code) => {
          if (settled) return;
          if (code !== 0) {
            fail();
            return;
          }
          try {
            const answer: unknown = JSON.parse(Buffer.concat(chunks).toString('utf-8'));
            const findings = (answer as { findings?: unknown } | null)?.findings;
            if (!Array.isArray(findings)) throw new Error('no findings');
            settled = true;
            resolve(findings as GuardFinding[]);
          } catch {
            fail();
          }
        });
        child.stdin.end(JSON.stringify({ version: 1, direction, texts }));
      });
    },
  };
}

/** The class of a private key block, and the id of the pattern that matches its first line. */
const PEM_PRIVATE_KEY = 'pem-private-key';

/**
 * The last line of a private key block. The `pem-private-key` expression of the shared package
 * matches the first line, the `BEGIN` line with or without a kind, and stops there: the key
 * itself is the lines between that one and this.
 */
const PEM_PRIVATE_KEY_END = /-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/;

/**
 * The built-in guard `credential-patterns`: the credential patterns this tool scans with
 * (`CREDENTIAL_PATTERNS` of ../patterns: the shared catalog, then the four `ADDED_PATTERNS` of
 * ../added-patterns), and the two local patterns `clean` rewrites a transcript with (this
 * tool's own bundle, and a value assigned to a secret-named variable). A class is a pattern's
 * id.
 *
 * A finding of `pem-private-key` runs from the first line of the block through its last line,
 * whatever is between them, and to the end of the text where no last line follows. A finding of
 * every other class runs to the end of the run of characters its match sits in (see
 * `patternsGuard`).
 *
 * The catalog is loaded when this is called and not before, so a broker whose grant file names
 * no such guard starts as it did.
 */
export async function credentialPatternsGuard(): Promise<Guard> {
  const { CREDENTIAL_PATTERNS, TRANSCRIPT_LOCAL_PATTERNS } = await import('../patterns.js');
  return patternsGuard(
    [...CREDENTIAL_PATTERNS, ...TRANSCRIPT_LOCAL_PATTERNS].map(({ id, regex }) =>
      id === PEM_PRIVATE_KEY ? { id, regex, through: PEM_PRIVATE_KEY_END } : { id, regex },
    ),
  );
}
