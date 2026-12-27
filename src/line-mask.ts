/**
 * Masking every credential on a line.
 *
 * Every preview the tool prints of a line is built here (`scan` text and
 * `--json`, `scan-history`, `diff`), and so is the line `clean-history` writes
 * back. Each credential on the line, not only the one a finding reports, is
 * replaced through the end of its trailing credential characters by one marker,
 * and no character of any value is kept. The marker is `[<pattern name>
 * REDACTED]`, the one `scan` prints, unless the caller passes its own.
 *
 * The spans of every pattern are found on the line as written and merged where
 * they overlap, and only then replaced, so a credential is replaced whole
 * whichever patterns match parts of it. A merged span carries the marker of the
 * credential that starts first.
 */

import { CREDENTIAL_PATTERNS, SHARED_PATTERNS, type CredentialPattern } from './patterns';
import { credentialSpans } from './redact';

/** What masking reads of a pattern. */
export type MaskPattern = Pick<CredentialPattern, 'id' | 'name' | 'regex'>;

export interface MaskOptions {
  /**
   * Patterns that find a value by the command around it rather than by its
   * format: shell history's `export NAME=`, `--api-key`, `Authorization:
   * Bearer` and `secret set NAME=`. Where that value is a credential of a known
   * format, such a pattern matches it a second time together with the command.
   * Each is therefore applied where it still matches once every credential
   * the shared catalog (`SHARED_PATTERNS`) found on the line is cut down to
   * one character: then it has found a value no format of the catalog accounts
   * for, and its spans on the line as written are merged in. A command whose
   * value is a credential of the shared catalog keeps its words, and the
   * credential its own marker.
   *
   * A credential only an added pattern (`ADDED_PATTERNS`) finds is not cut
   * down. A token of an added format inside a longer value would leave fewer
   * characters than the command pattern asks for, the command pattern would
   * not be applied, and the rest of the value would stay on the line. So a
   * command pattern is applied on exactly the lines it was applied on before
   * a pattern was added, and its span covers the whole value as it did.
   */
  commandPatterns?: readonly MaskPattern[];
  /** What replaces a span. Default `[<pattern name> REDACTED]`. */
  label?: (pattern: MaskPattern) => string;
  /**
   * Default true. A pattern that captures its value in group 1 (the name-gated
   * `aws-secret`, or `secret set NAME=VALUE`) keeps the text before the value,
   * so a preview still shows which variable is exposed. `clean-history` passes
   * false and replaces the whole match, as its rewrite always has.
   */
  preferCaptureGroup?: boolean;
}

interface Span {
  from: number;
  to: number;
  /** The pattern's position: the earlier pattern labels a span two patterns start together. */
  rank: number;
  pattern: MaskPattern;
}

/** What a known-format credential is cut down to while the command patterns are tried. */
const CUT_DOWN = '\u0000';

/**
 * `line` with every credential on it replaced by its marker.
 *
 * Masks every `CREDENTIAL_PATTERNS` entry, plus `options.commandPatterns`,
 * across the whole line. Text no pattern matches comes back unchanged.
 */
export function maskCredentials(line: string, options: MaskOptions = {}): string {
  const preferCaptureGroup = options.preferCaptureGroup ?? true;
  const spans: Span[] = [];
  const add = (pattern: MaskPattern, rank: number) => addSpans(spans, line, pattern, rank, preferCaptureGroup);

  CREDENTIAL_PATTERNS.forEach(add);
  const commands = options.commandPatterns ?? [];
  if (commands.length > 0) {
    // `CREDENTIAL_PATTERNS` is the shared catalog and then the added patterns,
    // so the spans ranked below the catalog's length are the catalog's own.
    const shared = spans.filter((span) => span.rank < SHARED_PATTERNS.length);
    const rest = render(line, merged(shared), () => CUT_DOWN);
    commands.forEach((pattern, i) => {
      if (rest.search(pattern.regex) !== -1) add(pattern, CREDENTIAL_PATTERNS.length + i);
    });
  }

  const label = options.label ?? ((pattern: MaskPattern) => `[${pattern.name} REDACTED]`);
  return render(line, merged(spans), label);
}

/** A marker `maskCredentials(line)` writes: the pattern it names and the part of the line it replaces. */
export interface Marker {
  pattern: MaskPattern;
  from: number;
  to: number;
}

/**
 * The marker `maskCredentials(line)`, called with no options, writes over the
 * character at `at`, or undefined where that preview keeps the character.
 * With `patterns`, the marker a preview made from those patterns alone would
 * write there.
 */
export function markerAt(
  line: string,
  at: number,
  patterns: readonly CredentialPattern[] = CREDENTIAL_PATTERNS,
): Marker | undefined {
  const spans: Span[] = [];
  patterns.forEach((pattern, rank) => addSpans(spans, line, pattern, rank, true));
  const span = merged(spans).find((s) => s.from <= at && at < s.to);
  return span && { pattern: span.pattern, from: span.from, to: span.to };
}

/**
 * Where a match's value starts on its line: at group 1 when the pattern
 * captures one after a name, as the preview's marker starts (`credentialSpans`).
 */
export function valueStart(match: RegExpMatchArray): number {
  const index = match.index ?? 0;
  const group = match[1];
  const rel = group ? match[0].indexOf(group) : -1;
  return rel > 0 ? index + rel : index;
}

/**
 * The match of the pattern the marker `maskCredentials(line)` writes over
 * `match` names, when that is another pattern than `pattern`: the first match
 * of it whose value starts under the marker and that `accept` takes. Null when
 * the marker names `pattern`, or there is no such match.
 *
 * A PyPI token whose body holds a Hugging Face token shape is one PyPI marker,
 * though the Hugging Face pattern comes first in the list; a finding made for
 * the Hugging Face match takes the PyPI match by this, so the finding and its
 * preview name one credential (#459).
 *
 * The marker is the one the shared catalog writes by itself. A span of an
 * added pattern (`ADDED_PATTERNS`) neither joins two credentials of the shared
 * catalog under one marker nor renames one, and a match of an added pattern
 * keeps its own name: a line is named as it was before a pattern was added.
 */
export function credentialUnderMarker(
  line: string,
  pattern: CredentialPattern,
  match: RegExpMatchArray,
  accept: (match: RegExpMatchArray) => boolean,
): { pattern: CredentialPattern; match: RegExpMatchArray } | null {
  if (!SHARED_PATTERNS.some((p) => p.id === pattern.id)) return null;
  const marker = markerAt(line, valueStart(match), SHARED_PATTERNS);
  if (!marker || marker.pattern.id === pattern.id) return null;
  const named = SHARED_PATTERNS.find((p) => p.id === marker.pattern.id);
  if (!named) return null;
  const flags = named.regex.flags.includes('g') ? named.regex.flags : `${named.regex.flags}g`;
  for (const m of line.matchAll(new RegExp(named.regex.source, flags))) {
    const at = valueStart(m);
    if (at < marker.from || at >= marker.to) continue;
    if (accept(m)) return { pattern: named, match: m };
  }
  return null;
}

function addSpans(spans: Span[], line: string, pattern: MaskPattern, rank: number, preferCaptureGroup: boolean): void {
  for (const { from, to } of credentialSpans(line, pattern.regex, { preferCaptureGroup })) {
    spans.push({ from, to, rank, pattern });
  }
}

/** The spans in line order, overlapping ones joined and labelled by the one that starts first. */
function merged(spans: readonly Span[]): Span[] {
  const sorted = [...spans].sort((a, b) => a.from - b.from || a.rank - b.rank);
  const out: Span[] = [];
  for (const span of sorted) {
    const last = out[out.length - 1];
    if (last && span.from < last.to) last.to = Math.max(last.to, span.to);
    else out.push({ ...span });
  }
  return out;
}

function render(line: string, spans: readonly Span[], label: (pattern: MaskPattern) => string): string {
  let out = '';
  let cursor = 0;
  for (const span of spans) {
    out += line.slice(cursor, span.from) + label(span.pattern);
    cursor = span.to;
  }
  return out + line.slice(cursor);
}
