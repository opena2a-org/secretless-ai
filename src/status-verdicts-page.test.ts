import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as ts from 'typescript';
import { afterAll, describe, expect, it } from 'vitest';
import { fencedBlocks } from './docs-pages.test-support';

/**
 * The section "Project protection status" of docs/commands.md against every verdict `status` can
 * print for a project, and every observation it prints above the verdict.
 * mcp-status-states-documented.test.ts does the same for `mcp-status`.
 *
 * The texts are not listed here: they are read from `runStatus` (src/commands/core.ts) and the files
 * it takes words from, so a verdict added there fails this test, by name, until the page explains it.
 *
 *   - A verdict is a line `runStatus` prints after the `── Verdict` heading. `--json` has two words
 *     for it, `summary.verdict` and `enforcement`, read from the code and the type that give them.
 *   - An observation is the `label` of a row given to `addRow`, and the words of its `detail`.
 *   - A value known only at run time is `<>` in a text here, and `<name>` or the path of a settings
 *     file on the page. A word that depends on a count of one is read as it is for any other count.
 *   - Where the source takes one of several words, each is a text of its own. A part a line can also
 *     be without, such as `(<> observations need attention)`, is an ending: the line is read without
 *     it, and with it.
 *   - The page explains a text when one two-column row of a table in the section holds it in a code
 *     span of its first cell, to the letter, and says in the second what it means and which command
 *     changes it, or `Nothing to run`. The ending of a verdict can have a row of its own instead.
 *
 * The rows under `── Resolved` name settings and their source, not a state of the project, and are
 * not read here.
 *
 * The built CLI is then run in projects in these states: each has to print the texts expected, and
 * the sample output on the page is compared with what it prints.
 */

const ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/commands.md';
const SECTION = '## Project protection status';
const SOURCE = 'src/commands/core.ts';
const CLI = path.join(ROOT, 'dist', 'cli.js');
const read = (file: string): string => fs.readFileSync(path.join(ROOT, file), 'utf-8');

const unique = <T>(values: readonly T[]): T[] => [...new Set(values)];

// ---------------------------------------------------------------------------
// The texts, from the source
// ---------------------------------------------------------------------------

const VALUE = '<>';
const tidy = (text: string): string => text.replace(/(?:<>)+/g, VALUE).replace(/\s+/g, ' ').trim();
const onlyValues = (text: string): boolean => /^(?:<>|[\s:→])*$/.test(text);

/** A text a line can come to: its words, and for each part it can be without, the forms of that part. */
type Piece = string | { endings: string[] };
type Text = Piece[];

type FunctionLike = ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression;
interface Scope { file: string; env: ReadonlyMap<string, { expr: ts.Expression; scope: Scope } | null> }

/** A text without the parts it can be without, and with each one in turn. */
function formsOf(text: Text): { text: string; ending?: string }[] {
  const written = (at: number, ending: string): string =>
    text.map((piece, i) => (typeof piece === 'string' ? piece : i === at ? ending : '')).join('');
  return [
    { text: tidy(written(-1, '')) },
    ...text.flatMap((piece, at) => (typeof piece === 'string' ? [] : piece.endings.map((ending) => ({ text: tidy(written(at, ending)), ending: tidy(ending) })))),
  ];
}

/** Functions that write a run-time value: their result is a value, not words of a state. */
const WRITES_A_VALUE = new Set([
  'escapeForDisplay', 'escapePathForDisplay', 'scriptShown', 'homeForm', 'formatUptime', 'formatRemainingTime',
  'toolDisplayName', 'effectiveBackendName',
]);

/** A property whose words are given in another file: the file, the property, and the object it is given to. */
const GIVEN_IN: Record<string, { file: string; property: string; to?: string }> = {
  's.settingsAmbiguous.reason': { file: 'src/status.ts', property: 'reason', to: 'read.ambiguous' },
  'user.ambiguous.reason': { file: 'src/status.ts', property: 'reason', to: 'read.ambiguous' },
  'gcpProject.error': { file: 'src/backends/gcp-project.ts', property: 'error' },
  'finding.summary': { file: 'src/git-credential-files.ts', property: 'summary' },
};

interface Label {
  /** As the tool prints it, `<>` where a value goes. */
  text: string;
  /** For a verdict, the part of it that can have a row of its own. */
  ending?: string;
  /** `⚠` or `✓` for an observation. */
  glyph?: string;
  /** What the line, or the row's `→`, names to run: each after `secretless-ai`. */
  commands: string[];
}

interface Printed {
  verdicts: Label[];
  observations: Label[];
  /** What `runStatus` prints that is neither: headings, and the lines that write the rows out. */
  outside: string[];
  /** The source of a line or row whose words this file does not find. */
  unread: string[];
}

const commandsIn = (text: string): string[] =>
  [...text.matchAll(/secretless-ai ([a-z][^`]*?)(?=`|$)/g)].map((m) => m[1].trim());

/** Everything `runStatus` prints, with the text of `changed` in place of a file's own. */
function readStatus(changed: Record<string, string> = {}): Printed {
  const files = new Map<string, ts.SourceFile>();
  const fileOf = (name: string): ts.SourceFile => {
    const held = files.get(name);
    if (held) return held;
    const made = ts.createSourceFile(name, changed[name] ?? read(name), ts.ScriptTarget.ES2020, true);
    files.set(name, made);
    return made;
  };
  const each = (node: ts.Node, visit: (node: ts.Node) => void): void => {
    visit(node);
    ts.forEachChild(node, (child) => each(child, visit));
  };

  /** What a name stands for where it is used: a function, or each expression it is given. */
  type Found = { fn: FunctionLike; file: string } | { given: ts.Expression[]; file: string } | undefined;
  const isFunction = (node: ts.Node): node is ts.ArrowFunction | ts.FunctionExpression => ts.isArrowFunction(node) || ts.isFunctionExpression(node);
  function declared(name: string, from: ts.Node, file: string): Found {
    for (let scope: ts.Node | undefined = from; scope; scope = scope.parent) {
      if (!ts.isBlock(scope) && !ts.isSourceFile(scope)) continue;
      for (const statement of scope.statements) {
        if (ts.isFunctionDeclaration(statement) && statement.name?.text === name && statement.body) return { fn: statement, file };
        if (ts.isVariableStatement(statement)) {
          for (const made of statement.declarationList.declarations) {
            if (!ts.isIdentifier(made.name) || made.name.text !== name) continue;
            if (made.initializer && isFunction(made.initializer)) return { fn: made.initializer, file };
            const given = made.initializer ? [made.initializer] : [];
            each(scope, (node) => {
              if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
                && ts.isIdentifier(node.left) && node.left.text === name) given.push(node.right);
            });
            return { given, file };
          }
        }
        if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier) && statement.moduleSpecifier.text.startsWith('.')) {
          const names = statement.importClause?.namedBindings;
          const found = names && ts.isNamedImports(names) ? names.elements.find((one) => one.name.text === name) : undefined;
          if (!found) continue;
          const at = `${path.posix.join(path.posix.dirname(file), statement.moduleSpecifier.text)}.ts`;
          return declared((found.propertyName ?? found.name).text, fileOf(at), at);
        }
      }
    }
    return undefined;
  }

  const returnsOf = (fn: FunctionLike): ts.Expression[] => {
    if (!fn.body) return [];
    if (!ts.isBlock(fn.body)) return [fn.body];
    const found: ts.Expression[] = [];
    const visit = (node: ts.Node): void => {
      if (ts.isFunctionLike(node)) return;
      if (ts.isReturnStatement(node) && node.expression) found.push(node.expression);
      ts.forEachChild(node, visit);
    };
    ts.forEachChild(fn.body, visit);
    return found;
  };
  const called = (fn: FunctionLike, file: string, args: readonly ts.Expression[], scope: Scope): Scope => ({
    file,
    env: new Map(fn.parameters.flatMap((p, i) => (ts.isIdentifier(p.name) ? [[p.name.text, args[i] ? { expr: args[i], scope } : null] as const] : []))),
  });
  const opened = (expr: ts.Expression): ts.Expression =>
    ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isNonNullExpression(expr) ? opened(expr.expression) : expr;

  /** Which side of a `?:` is taken where that is known: a count is not one, and an `if` around it has the same test. */
  function sideOf(expr: ts.ConditionalExpression, scope: Scope, within: string[]): 'whenTrue' | 'whenFalse' | undefined {
    const test = expr.condition.getText();
    if (/ === 1$/.test(test)) return 'whenFalse';
    if (within.includes(test)) return 'whenTrue';
    const absent = test.match(/^(\w+) === undefined$/);
    return absent && scope.env.get(absent[1]) === null ? 'whenTrue' : undefined;
  }

  /** Several texts as one part of a line: an ending where one of them is empty, else a text for each. */
  function parts(texts: Text[]): Text[] {
    if (texts.length < 2) return texts;
    const flat = unique(texts.flatMap((text) => formsOfPart(text)));
    return flat.includes('') ? [[{ endings: flat.filter((form) => form !== '') }]] : texts;
  }
  const formsOfPart = (text: Text): string[] => {
    const at = (kept: number, ending: string): string => text.map((piece, i) => (typeof piece === 'string' ? piece : i === kept ? ending : '')).join('');
    return [at(-1, ''), ...text.flatMap((piece, i) => (typeof piece === 'string' ? [] : piece.endings.map((ending) => at(i, ending))))];
  };

  /** Each text an expression can come to. */
  function textsOf(given: ts.Expression, scope: Scope, within: string[], depth = 0): Text[] {
    const expr = opened(given);
    const next = (one: ts.Expression, inside = scope): Text[] => textsOf(one, inside, within, depth + 1);
    if (depth > 30) throw new Error(`${scope.file}: ${expr.getText()} cannot be read`);
    if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return [[expr.text]];
    if (ts.isTemplateExpression(expr)) {
      return expr.templateSpans.reduce<Text[]>(
        (before, span) => before.flatMap((text) => parts(next(span.expression)).map((value) => [...text, ...value, span.literal.text])),
        [[expr.head.text]],
      );
    }
    if (ts.isConditionalExpression(expr)) {
      const side = sideOf(expr, scope, within);
      return side ? next(expr[side]) : [...next(expr.whenTrue), ...next(expr.whenFalse)];
    }
    if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      return parts(next(expr.left)).flatMap((left) => parts(next(expr.right)).map((right) => [...left, ...right]));
    }
    // A default for a variable of the environment, such as the prefix of a printed command.
    if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
      && expr.left.getText().startsWith('process.env.')) return next(expr.right);
    if (ts.isIdentifier(expr)) {
      const held = scope.env.get(expr.text);
      if (held) return textsOf(held.expr, held.scope, within, depth + 1);
      const found = scope.env.has(expr.text) ? undefined : declared(expr.text, expr, scope.file);
      if (found && 'given' in found && found.given.length > 0) {
        return found.given.flatMap((one) => next(one, found.file === scope.file ? scope : { file: found.file, env: new Map() }));
      }
    }
    if (ts.isPropertyAccessExpression(expr)) {
      const elsewhere = GIVEN_IN[expr.getText()];
      if (elsewhere) return givenTo(elsewhere, depth);
      const found = ts.isIdentifier(expr.expression) ? declared(expr.expression.text, expr, scope.file) : undefined;
      const object = found && 'given' in found && found.given.length === 1 ? opened(found.given[0]) : undefined;
      const value = object && ts.isObjectLiteralExpression(object) ? propertyOf(object, expr.name.text) : undefined;
      if (found && value) return next(value, { file: found.file, env: new Map() });
    }
    if (ts.isCallExpression(expr) && ts.isIdentifier(expr.expression) && !WRITES_A_VALUE.has(expr.expression.text)) {
      const found = declared(expr.expression.text, expr, scope.file);
      if (found && 'fn' in found) {
        const inside = called(found.fn, found.file, expr.arguments, scope);
        return returnsOf(found.fn).flatMap((one) => next(one, inside));
      }
    }
    return [[VALUE]];
  }

  const propertyOf = (object: ts.ObjectLiteralExpression, name: string): ts.Expression | undefined => {
    for (const one of object.properties) {
      if (ts.isPropertyAssignment(one) && one.name.getText() === name) return one.initializer;
      if (ts.isShorthandPropertyAssignment(one) && one.name.text === name) return one.name;
    }
    return undefined;
  };

  /** Each text a file gives a property. */
  function givenTo({ file, property, to }: { file: string; property: string; to?: string }, depth: number): Text[] {
    const found: Text[] = [];
    each(fileOf(file), (node) => {
      if (!ts.isObjectLiteralExpression(node)) return;
      if (to && !(ts.isBinaryExpression(node.parent) && node.parent.left.getText() === to)) return;
      const value = propertyOf(node, property);
      if (value) found.push(...textsOf(value, { file, env: new Map() }, [], depth + 1));
    });
    if (found.length === 0) throw new Error(`${file} gives no ${property}`);
    return found;
  }

  const status = declared('runStatus', fileOf(SOURCE), SOURCE);
  if (!status || !('fn' in status) || !status.fn.body || !ts.isBlock(status.fn.body)) throw new Error(`runStatus is not in ${SOURCE}`);
  const body = status.fn.body;
  const top: Scope = { file: SOURCE, env: new Map() };
  const printed: Printed = { verdicts: [], observations: [], outside: [], unread: [] };

  /** The tests of the `if`s a node is in the first branch of. */
  const testsAround = (node: ts.Node): string[] => {
    const found: string[] = [];
    for (let at = node; at.parent && at !== body; at = at.parent) {
      if (ts.isIfStatement(at.parent) && at.parent.thenStatement === at) found.push(at.parent.expression.getText());
    }
    return found;
  };

  /** The rows an argument of `addRow` can come to. */
  function readRow(given: ts.Expression, scope: Scope, within: string[]): void {
    const expr = opened(given);
    if (ts.isConditionalExpression(expr)) {
      readRow(expr.whenTrue, scope, within);
      readRow(expr.whenFalse, scope, within);
      return;
    }
    if (ts.isCallExpression(expr) && ts.isIdentifier(expr.expression)) {
      const found = declared(expr.expression.text, expr, scope.file);
      if (found && 'fn' in found) {
        const inside = called(found.fn, found.file, expr.arguments, scope);
        for (const one of returnsOf(found.fn)) readRow(one, inside, within);
        return;
      }
    }
    const [label, glyph, action, detail] = ts.isObjectLiteralExpression(expr)
      ? ['label', 'glyph', 'action', 'detail'].map((name) => propertyOf(expr, name)) : [];
    const glyphs = glyph ? textsOf(glyph, scope, within).flatMap(formsOf) : [];
    if (!label || glyphs.length !== 1) {
      printed.unread.push(expr.getText());
      return;
    }
    const commands = unique((action ? textsOf(action, scope, within) : []).flatMap(formsOf).flatMap((form) => commandsIn(form.text)));
    const forms = textsOf(label, scope, within).flatMap(formsOf);
    // The path a row names under it is a value; words there say more of the state.
    const details = (detail ? textsOf(detail, scope, within) : []).flatMap(formsOf).filter((form) => !onlyValues(form.text));
    for (const form of [...forms, ...details]) {
      if (onlyValues(form.text)) printed.unread.push(label.getText());
      else printed.observations.push({ text: details.includes(form) ? form.text : `${glyphs[0].text} ${form.text}`, glyph: glyphs[0].text, commands });
    }
  }

  let heading = -1;
  each(body, (node) => {
    // A row put in another way than by `addRow` would not be read.
    if (ts.isIdentifier(node) && node.text === 'rows' && !/^(?:rows\.length|rows\.filter|rows)$/.test(node.parent.getText().replace(/\(.*/s, ''))
      && !ts.isVariableDeclaration(node.parent) && !ts.isForOfStatement(node.parent) && !/^rows\[rows\.length\]$/.test(node.parent.getText())) {
      printed.unread.push(node.parent.getText());
    }
    if (!ts.isCallExpression(node) || node.arguments.length === 0) return;
    const name = node.expression.getText();
    if (name === 'addRow') readRow(node.arguments[0], top, testsAround(node));
    if (!/^(?:console\.\w+|process\.std(?:out|err)\.write)$/.test(name)) return;
    if (node.arguments[0].getText().startsWith('JSON.stringify(')) return;
    const forms = textsOf(node.arguments[0], top, testsAround(node)).flatMap(formsOf);
    if (heading === -1 || node.pos < heading) {
      printed.outside.push(...forms.map((form) => form.text));
      if (forms.some((form) => form.text.startsWith('── Verdict'))) heading = node.pos;
      return;
    }
    for (const form of forms) {
      if (onlyValues(form.text)) printed.unread.push(node.arguments[0].getText());
      else printed.verdicts.push({ ...form, commands: commandsIn(form.text) });
    }
  });

  // The words of `--json`: the values `runStatus` gives `verdict`, and the members of `Enforcement`.
  const verdict = declared('verdict', body.statements[0], SOURCE);
  const json = (field: string, value: string): Label => ({ text: `"${field}": "${value}"`, commands: [] });
  if (verdict && 'given' in verdict) {
    for (const form of verdict.given.flatMap((one) => textsOf(one, top, [])).flatMap(formsOf)) {
      if (onlyValues(form.text)) printed.unread.push('verdict');
      else printed.verdicts.push(json('verdict', form.text));
    }
  }
  each(fileOf('src/detect.ts'), (node) => {
    if (!ts.isTypeAliasDeclaration(node) || node.name.text !== 'Enforcement') return;
    for (const one of ts.isUnionTypeNode(node.type) ? node.type.types : [node.type]) {
      if (ts.isLiteralTypeNode(one) && ts.isStringLiteral(one.literal)) printed.verdicts.push(json('enforcement', one.literal.text));
      else printed.unread.push(one.getText());
    }
  });

  const once = (labels: Label[]): Label[] => [...new Map(labels.map((label) => [label.text, label])).values()];
  return { verdicts: once(printed.verdicts), observations: once(printed.observations), outside: unique(printed.outside), unread: unique(printed.unread) };
}

/** Texts the source holds and no run prints, with why. */
const NOT_PRINTED: Record<string, string> = {
  'Not enforced: the guard script is on disk and no settings file runs it. Run `for Claude Code: mkdir -p .claude && secretless-ai init` to wire it':
    'the script is in .claude/, and a project with that directory is one `init` sets up Claude Code in',
  '✓ No credentials in the <> most recent transcripts':
    'it is for a run with a transcript not read, which words it as `recent transcripts that were read`',
};
const printable = (label: Label): boolean => !Object.keys(NOT_PRINTED).some((text) => label.text === text || (label.ending !== undefined && label.text === `${text} ${label.ending}`));

const STATUS = readStatus();
const LABELS = [...STATUS.verdicts, ...STATUS.observations].filter(printable);

// ---------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------

interface Row { line: number; texts: string[]; says: string }

/** Code spans, one written with two backticks to hold a backtick included. */
const spansOf = (text: string): string[] => [...text.matchAll(/``(.+?)``(?!`)|`([^`]+)`/g)].map((m) => (m[1] ?? m[2]).trim());

/** The two-column rows of the section's tables. */
function rowsOf(page: string): Row[] {
  const lines = page.split('\n');
  const start = lines.indexOf(SECTION);
  if (start === -1) return [];
  const length = lines.slice(start + 1).findIndex((line) => line.startsWith('## '));
  return lines.slice(start, length === -1 ? undefined : start + 1 + length).flatMap((row, i) => {
    if (!row.startsWith('|')) return [];
    const cells = row.split('|').slice(1, -1).map((cell) => cell.trim());
    return cells.length === 2 ? [{ line: start + i + 1, texts: spansOf(cells[0]), says: cells[1] }] : [];
  });
}

const literal = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** A text of the source as the page writes it: a value is `<name>`, or the path of a settings file. */
const onPage = (text: string): RegExp => new RegExp(`^${text.split(VALUE).map(literal).join('(?:<[a-z]+>|(?:~/)?\\.claude/settings\\.json)')}$`);
const holds = (row: Row, { text, ending }: Label): boolean =>
  row.texts.some((span) => onPage(text).test(span) || (ending !== undefined && onPage(ending).test(span)));
const holding = (label: Label, page: string): Row[] => rowsOf(page).filter((row) => holds(row, label));

/** The fewest words that explain a text. */
const MIN_WORDS = 8;

/** Why the page does not explain a text: empty when it does. */
function problemsOf(label: Label, page: string): string[] {
  const rows = holding(label, page);
  if (rows.length !== 1) return [`${PAGE} has ${rows.length} rows under "${SECTION}" for what status prints as: ${label.text}`];
  const [{ line, says }] = rows;
  const problems: string[] = [];
  if (says.split(/\s+/).length < MIN_WORDS) problems.push(`${PAGE}:${line} does not say what it means: ${label.text}`);
  const commands = spansOf(says).filter((span) => /^npx secretless-ai [a-z]/.test(span));
  if (commands.length === 0 && (label.glyph === '⚠' || !/\bNothing to run\b/.test(says))) {
    problems.push(`${PAGE}:${line} names no command to run next${label.glyph === '⚠' ? '' : ', nor says "Nothing to run"'}: ${label.text}`);
  }
  // An ending with a row of its own is explained apart from the command of the verdict before it.
  if (label.ending === undefined) {
    for (const command of label.commands) {
      if (!commands.includes(`npx secretless-ai ${command}`)) {
        problems.push(`${PAGE}:${line} does not name \`npx secretless-ai ${command}\`, which status prints with: ${label.text}`);
      }
    }
  }
  return problems;
}

const PAGE_TEXT = read(PAGE);
const without = (page: string, line: number): string => page.split('\n').filter((_, i) => i + 1 !== line).join('\n');

describe(`${PAGE} explains every verdict and observation status prints`, () => {
  it('reads the texts from the source, and every line is read', () => {
    expect(STATUS.unread, 'words this test does not find: read them where they are given').toEqual([]);
    expect(STATUS.verdicts.map((label) => label.text)).toEqual(expect.arrayContaining(['Protected', '"verdict": "not-protected"', '"enforcement": "none"']));
    expect(STATUS.observations.length).toBeGreaterThan(0);
    // The headings, the settings under `── Resolved`, and the three ways a row is written out.
    expect(STATUS.outside, 'a line before the verdict that is not a row of `addRow`: make it one, or read it here').toEqual([
      'Secretless Status', '── Resolved <>', '<>', '── Observations <>', '<> → <>', '<> <>', '→ <>', '── Verdict <>',
    ]);
    const all = [...STATUS.verdicts, ...STATUS.observations].map((label) => label.text);
    expect(Object.keys(NOT_PRINTED).filter((text) => !all.includes(text)), 'not in the source').toEqual([]);
  });

  it.each(LABELS)('has a row that says what it means and what to run: $text', (label) => {
    expect(problemsOf(label, PAGE_TEXT)).toEqual([]);
  });

  it.each(LABELS)('without its explanation the page fails, by name: $text', (label) => {
    const [row] = holding(label, PAGE_TEXT);
    expect(problemsOf(label, without(PAGE_TEXT, row.line))).toEqual([expect.stringContaining(label.text)]);
    const emptied = PAGE_TEXT.split('\n').map((line, i) => (i + 1 === row.line ? `${line.slice(0, line.indexOf(' | '))} | |` : line)).join('\n');
    expect(problemsOf(label, emptied)).toContainEqual(expect.stringContaining(label.text));
  });

  it('explains nothing the source does not print', () => {
    const known = (span: string): boolean => LABELS.some(({ text, ending }) => onPage(text).test(span) || (ending !== undefined && onPage(ending).test(span)));
    expect(rowsOf(PAGE_TEXT).flatMap((row) => row.texts.filter((span) => !known(span)).map((span) => `${PAGE}:${row.line}: ${span}`))).toEqual([]);
  });

  describe('a text added to the source fails until the page has a row for it', () => {
    const added = (from: string, to: string, file = SOURCE): Printed => {
      const source = read(file);
      expect(source.split(from), `"${from}" is in ${file} once`).toHaveLength(2);
      return readStatus({ [file]: source.replace(from, () => to) });
    };

    it.each([
      {
        name: 'a verdict',
        from: "      console.log('  Not protected. Run `secretless-ai init` to install hooks.');",
        to: "      console.log(s.scanIncomplete ? '  Not known: the project was not read.' : '  Not protected. Run `secretless-ai init` to install hooks.');",
        fresh: ['Not known: the project was not read.'],
      },
      {
        name: 'an ending of a verdict',
        from: "${warningCount === 0 ? ' — Clean' : attention}`);",
        to: "${warningCount === 0 ? ' — Clean' : attention}${s.scanIncomplete ? ', in part' : ''}`);",
        fresh: ['Protected, in part'],
      },
      { name: 'a verdict of --json', from: "      : 'protected-warnings';", to: "      : s.hookWired ? 'protected-warnings' : 'protected-in-part';", fresh: ['"verdict": "protected-in-part"'] },
      {
        name: 'a mode of --json',
        file: 'src/detect.ts',
        from: "export type Enforcement = 'hook' |",
        to: "export type Enforcement = 'sandbox' | 'hook' |",
        fresh: ['"enforcement": "sandbox"'],
      },
      {
        name: 'an observation',
        from: "    addRow({ glyph: '⚠', label: 'Transcript watcher not running', action: 'secretless-ai watch install' });",
        to: "    addRow({ glyph: '⚠', label: tp.watcherDirs.length > 0 ? 'Transcript watcher stopped' : 'Transcript watcher not running', action: 'secretless-ai watch install' });",
        fresh: ['⚠ Transcript watcher stopped'],
      },
      {
        name: 'an observation worded in another file',
        file: 'src/git-credential-files.ts',
        from: '      summary: `${u.display}: not read (${u.reason})`,',
        to: '      summary: u.reason ? `${u.display}: not read (${u.reason})` : `${u.display}: not looked at`,',
        fresh: ['⚠ <>: not looked at'],
      },
    ])('$name', ({ from, to, file, fresh }) => {
      const now = added(from, to, file);
      expect(now.unread).toEqual([]);
      expect([...now.verdicts, ...now.observations].filter(printable).filter((label) => problemsOf(label, PAGE_TEXT).length > 0).map((label) => label.text)).toEqual(fresh);
    });

    it('a command the page does not name for a row', () => {
      const now = added("action: 'secretless-ai watch install' });", "action: 'secretless-ai watch start' });");
      expect(now.observations.filter(printable).flatMap((label) => problemsOf(label, PAGE_TEXT))).toEqual([expect.stringMatching(/`npx secretless-ai watch start`.*Transcript watcher not running/)]);
    });

    it.each([
      { name: 'a verdict', from: "console.log('  Not protected. Run `secretless-ai init` to install hooks.');", to: 'console.log(`  ${s.words}`);', unread: '`  ${s.words}`' },
      { name: 'an observation', from: "label: 'Transcript watcher not running',", to: 'label: tp.words,', unread: 'tp.words' },
      { name: 'a row', from: '  const warningCount = rows.', to: '  rows.push(extra);\n  const warningCount = rows.', unread: 'rows.push' },
    ])('$name whose words are not found is named', ({ from, to, unread }) => {
      expect(added(from, to).unread).toContain(unread);
    });
  });
});

// ---------------------------------------------------------------------------
// The built CLI
// ---------------------------------------------------------------------------

const made: string[] = [];

afterAll(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

interface Ran { status: number | null; out: string; err: string }
interface Box {
  home: string;
  project: string;
  env: Record<string, string>;
  /** Write a file under the home directory or the project; `~/` starts one of the home's. */
  write: (file: string, text: string) => void;
  read: (file: string) => string;
  remove: (file: string) => void;
  at: (file: string) => string;
  /** Change a settings file as an edit by hand does. */
  settings: (file: string, change: (settings: Settings) => void) => void;
  run: (args: string[], cwd?: string) => Ran;
  /** Run the CLI in the project, and expect exit 0. */
  cli: (...args: string[]) => Ran;
}
interface Settings { permissions?: { deny?: string[] }; hooks: Record<string, unknown> }

const PROJECT_SETTINGS = '.claude/settings.json';
const USER_SETTINGS = '~/.claude/settings.json';

/**
 * A home and a project of their own, both empty but for the backend: `local`, set by name, is the
 * encrypted file on every platform. Nothing of this machine's user is read.
 */
function sandbox(): Box {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-status-')));
  made.push(root);
  const [home, project] = ['home', 'project'].map((name) => path.join(root, name));
  for (const dir of [home, project]) fs.mkdirSync(dir);
  const box: Box = {
    home,
    project,
    env: { PATH: process.env.PATH ?? '', HOME: home, USER: 'demo', SECRETLESS_OS_KEYCHAIN: 'off', OPENA2A_TELEMETRY: 'off', GIT_CONFIG_NOSYSTEM: '1' },
    at: (file) => (file.startsWith('~/') ? path.join(home, file.slice(2)) : path.join(project, file)),
    write: (file, text) => {
      fs.mkdirSync(path.dirname(box.at(file)), { recursive: true });
      fs.writeFileSync(box.at(file), text);
    },
    read: (file) => fs.readFileSync(box.at(file), 'utf-8'),
    remove: (file) => fs.rmSync(box.at(file), { recursive: true }),
    settings: (file, change) => {
      const settings = JSON.parse(box.read(file)) as Settings;
      change(settings);
      box.write(file, JSON.stringify(settings));
    },
    run: (args, cwd = project) => {
      const res = spawnSync(process.execPath, args, { cwd, encoding: 'utf-8', timeout: 60_000, env: box.env });
      return { status: res.status, out: res.stdout, err: res.stderr };
    },
    cli: (...args) => {
      const ran = box.run([CLI, ...args]);
      expect(ran.status, ran.out + ran.err).toBe(0);
      return ran;
    },
  };
  box.write('~/.secretless-ai/config.json', JSON.stringify({ backend: 'local' }));
  return box;
}

/** A line the scan reads as a credential, made here, so no file of this repository holds one. */
const credential = (): string => `const key = "${['sk', 'ant', 'api03', crypto.randomBytes(30).toString('hex')].join('-')}";\n`;
const inTranscript = (): string => `${JSON.stringify({ type: 'user', message: { content: credential() } })}\n`;
const madeUp = (): string => crypto.randomBytes(12).toString('hex');

/** `.claude/` and `init`, as for a project of Claude Code. */
const claude = (box: Box): void => { fs.mkdirSync(box.at('.claude')); box.cli('init'); };
const tool = (dir: string) => (box: Box): void => { fs.mkdirSync(box.at(dir)); };
/** `init` in the home directory, whose settings Claude Code applies in every project. */
const user = (box: Box): void => {
  fs.mkdirSync(box.at('~/.claude'));
  const ran = box.run([CLI, 'init'], box.home);
  expect(ran.status, ran.out + ran.err).toBe(0);
};
const backend = (box: Box, config: Record<string, unknown>): void => box.write('~/.secretless-ai/config.json', JSON.stringify(config));
/** A process that is there: this one. The CLI only asks whether it is. */
const running = (box: Box, file: string, more: Record<string, unknown> = {}): void => box.write(`~/.secretless-ai/${file}`, JSON.stringify({ pid: process.pid, ...more }));
/** The hooks name a copy of the CLI that is gone, as after an upgrade that removed it. */
const copyGone = (box: Box, file: string): void => {
  const settings = box.read(file);
  expect(settings).toContain(CLI);
  box.write(file, settings.split(CLI).join('/gone/cli.js'));
};
const transcript = (box: Box, name: string, text = '{}\n'): void => box.write(`~/.claude/projects/app/${name}.jsonl`, text);
const session = (box: Box, expired = false): void => {
  backend(box, { backend: '1password' });
  const ran = box.run(['-e', 'require(process.argv[1]).writeSessionState(Number(process.argv[2]))', path.join(ROOT, 'dist', 'session', 'session-state.js'), expired ? '1' : '300']);
  expect(ran.status, ran.err).toBe(0);
  if (expired) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1100);
};
const netrc = (count: number): string => Array.from({ length: count }, (_, i) => `machine host${i}.example login demo password ${madeUp()}\n`).join('');
const gitCredentials = (count: number): string => Array.from({ length: count }, (_, i) => `https://demo:${madeUp()}@host${i}.example\n`).join('');

const DAY = '2026-01-01T00:00:00.000Z';

const PROTECTED = 'Protected';
const ADVISORY = 'Advisory only: instructions for <>, which nothing enforces';
const IGNORE = 'Ignore file only: .aiderignore for <>, which no hook enforces';
const NOT_ENFORCED = 'Not enforced: the guard script is on disk and no settings file runs it. Run `secretless-ai init` to wire it';
const NOT_PROTECTED = 'Not protected. Run `secretless-ai init` to install hooks.';
const NOT_CONFIGURED = 'Not protected. Run `secretless-ai init` to configure <>. Hooks are installed for Claude Code only.';
const NOT_JSON = 'Not protected. Fix the JSON in <>, then run `secretless-ai init`.';
const BY_USER = 'Protected by user-level settings in <>';
const ATTENTION = ' (<> observations need attention)';
const REVIEW = ' (<> unblocked credentials need review)';

interface Case {
  name: string;
  make?: (box: Box) => void;
  /** The verdict line, its ending included. */
  verdict: string;
  /** `summary.verdict` and `enforcement` of `--json`. */
  json?: [string, string];
  /** Observations it prints, or lines under one. */
  shows?: string[];
  exit?: number;
  /** What the page gives next, and the verdict after it. */
  next?: { run: (box: Box) => void; verdict: string };
}

const init = (box: Box): void => { box.cli('init'); };
const addClaude = (box: Box): void => { fs.mkdirSync(box.at('.claude')); box.cli('init'); };

const CASES: Case[] = [
  {
    name: 'nothing set up',
    verdict: NOT_PROTECTED,
    json: ['not-protected', 'none'],
    shows: [
      '⚠ Claude Code hook not installed', '⚠ Output check hook not installed', '⚠ Stop hook not installed (transcripts unredacted)',
      '⚠ Prompt check not installed (a credential in a prompt is sent and is not redacted)', '✓ No credentials detected in scanned files',
      '⚠ Transcript watcher not running', '⚠ Broker daemon not installed',
    ],
    next: { run: init, verdict: PROTECTED + ATTENTION },
  },
  {
    name: 'Claude Code after init',
    make: claude,
    verdict: PROTECTED + ATTENTION,
    json: ['protected-warnings', 'hook'],
    shows: [
      '✓ Claude Code hook installed (.claude/settings.json — <> deny patterns)', '✓ Output check hook installed (PostToolUse)', '✓ Stop hook installed (transcript redaction)',
      '✓ Prompt check installed (a credential in a prompt is refused before it is sent)', '✓ Tool instructions: <> (advisory, not enforced)',
    ],
  },
  {
    name: 'no observation that needs attention',
    make: (box) => {
      claude(box);
      running(box, 'watch.pid', { startedAt: 0, dirs: [path.join(box.home, '.claude', 'projects')] });
      running(box, 'broker.pid', { startedAt: new Date().toISOString() });
    },
    verdict: `${PROTECTED} — Clean`,
    json: ['protected-clean', 'hook'],
    shows: ['✓ Transcript watcher running (watching <>)', '✓ Broker running (PID <>, <>)'],
  },
  {
    name: 'credentials in the project',
    make: (box) => { claude(box); box.write('a.ts', credential()); box.write('b.ts', credential()); },
    verdict: PROTECTED + REVIEW,
    shows: ['⚠ <> credentials detected in project files'],
  },
  { name: 'Cursor before init', make: tool('.cursor'), verdict: NOT_CONFIGURED, json: ['not-protected', 'none'], next: { run: init, verdict: ADVISORY + ATTENTION } },
  {
    name: 'Cursor after init',
    make: (box) => { tool('.cursor')(box); box.cli('init'); },
    verdict: ADVISORY + ATTENTION,
    json: ['not-protected', 'advisory'],
    shows: ['✓ Tool instructions: <> (advisory, not enforced)', '⚠ Claude Code hook not installed'],
    next: { run: addClaude, verdict: PROTECTED + ATTENTION },
  },
  {
    name: 'Cursor after init, and credentials in the project',
    make: (box) => { tool('.cursor')(box); box.cli('init'); box.write('a.ts', credential()); box.write('b.ts', credential()); },
    verdict: ADVISORY + REVIEW,
  },
  { name: 'Aider before init', make: (box) => box.write('.aider.conf.yml', ''), verdict: NOT_CONFIGURED, next: { run: init, verdict: IGNORE + ATTENTION } },
  {
    name: 'Aider after init',
    make: (box) => { box.write('.aider.conf.yml', ''); box.cli('init'); },
    verdict: IGNORE + ATTENTION,
    json: ['protected-warnings', 'ignore-file'],
    shows: ['✓ Ignore file: <> (.aiderignore, no hook enforces it)'],
    next: { run: addClaude, verdict: PROTECTED + ATTENTION },
  },
  {
    name: 'Aider after init, and credentials in the project',
    make: (box) => { box.write('.aider.conf.yml', ''); box.cli('init'); box.write('a.ts', credential()); box.write('b.ts', credential()); },
    verdict: IGNORE + REVIEW,
  },
  {
    name: 'a guard script nothing runs',
    make: (box) => { claude(box); box.remove(PROJECT_SETTINGS); box.remove('CLAUDE.md'); },
    verdict: NOT_ENFORCED + ATTENTION,
    json: ['protected-warnings', 'none'],
    shows: ['⚠ Claude Code guard script not run: .claude/settings.json does not run it'],
    next: { run: init, verdict: PROTECTED + ATTENTION },
  },
  {
    name: 'that script in a project of another tool, and credentials in it',
    make: (box) => { claude(box); box.remove(PROJECT_SETTINGS); box.remove('CLAUDE.md'); tool('.cursor')(box); box.write('a.ts', credential()); box.write('b.ts', credential()); },
    verdict: NOT_ENFORCED + REVIEW,
  },
  {
    name: 'deny patterns and a guard script nothing runs',
    make: (box) => { claude(box); box.settings(PROJECT_SETTINGS, (settings) => { delete settings.hooks.PreToolUse; }); },
    verdict: PROTECTED + ATTENTION,
    json: ['protected-warnings', 'hook'],
    shows: ['⚠ Claude Code guard script not run: .claude/settings.json does not run it; <> deny patterns apply'],
  },
  {
    name: 'deny patterns and no guard script',
    make: (box) => { claude(box); box.remove('.claude/hooks'); box.remove('CLAUDE.md'); },
    verdict: NOT_PROTECTED,
  },
  {
    name: 'a guard and no deny patterns',
    make: (box) => { claude(box); box.settings(PROJECT_SETTINGS, (settings) => { delete settings.permissions; }); },
    verdict: PROTECTED + ATTENTION,
    shows: ['✓ Claude Code hook installed (.claude/settings.json)'],
  },
  {
    name: 'project settings that are not JSON',
    make: (box) => { claude(box); box.write(PROJECT_SETTINGS, '{'); },
    verdict: NOT_JSON,
    json: ['not-protected', 'none'],
    shows: ['⚠ <> does not parse — deny patterns and hook wiring cannot be read'],
    next: {
      run: (box) => {
        // What the page says of `init` here: it leaves the file, so the file comes first.
        box.run([CLI, 'init']);
        expect(box.read(PROJECT_SETTINGS)).toBe('{');
        box.write(PROJECT_SETTINGS, '{}');
        box.cli('init');
      },
      verdict: PROTECTED + ATTENTION,
    },
  },
  {
    name: 'project settings that repeat a key',
    make: (box) => { claude(box); box.write(PROJECT_SETTINGS, box.read(PROJECT_SETTINGS).replace('{', '{"permissions":{},')); },
    verdict: PROTECTED + ATTENTION,
    shows: ['⚠ <> repeats "<>", so only the last copy is in effect — the deny patterns cannot be read as configured'],
  },
  {
    name: 'scripts that were edited',
    make: (box) => {
      claude(box);
      for (const name of fs.readdirSync(box.at('.claude/hooks'))) fs.appendFileSync(box.at(`.claude/hooks/${name}`), '\n');
    },
    verdict: PROTECTED + ATTENTION,
    shows: [
      '⚠ Claude Code guard script differs from the one secretless-ai <> writes: <>',
      '⚠ Output check hook differs from the one secretless-ai <> writes (its credential patterns may be out of date): <>',
    ],
    next: { run: init, verdict: PROTECTED + ATTENTION },
  },
  {
    name: 'rules that cannot be loaded',
    make: (box) => { claude(box); box.write('.secretless-rules.yaml', 'files:\n  - "a;b"\n'); },
    verdict: PROTECTED + ATTENTION,
    shows: ['⚠ Claude Code guard script could not be compared: <>'],
  },
  {
    name: 'hooks whose target is gone',
    make: (box) => { claude(box); copyGone(box, PROJECT_SETTINGS); },
    verdict: PROTECTED + ATTENTION,
    shows: ['⚠ Stop hook installed, target missing (transcripts unredacted)', '⚠ Prompt check installed, target missing (a credential in a prompt is sent and is not redacted)'],
    next: { run: init, verdict: PROTECTED + ATTENTION },
  },
  {
    name: 'hooks whose target is gone, and a watcher',
    make: (box) => { claude(box); copyGone(box, PROJECT_SETTINGS); running(box, 'watch.pid'); },
    verdict: PROTECTED + ATTENTION,
    shows: ['⚠ Prompt check installed, target missing (a credential in a prompt is sent, then redacted)', '✓ Transcript watcher running'],
  },
  {
    name: 'nothing set up, and a watcher',
    make: (box) => running(box, 'watch.pid'),
    verdict: NOT_PROTECTED,
    shows: ['⚠ Prompt check not installed (a credential in a prompt is sent, then redacted)'],
  },
  {
    name: 'user-level settings only',
    make: user,
    verdict: BY_USER + ATTENTION,
    json: ['protected-warnings', 'hook'],
    shows: [
      '⚠ Claude Code hook not installed in this project (<> expects it here)', '✓ User-level deny patterns apply (<> — <> deny patterns)',
      '✓ Stop hook installed at user level (~/.claude/settings.json, transcript redaction)',
      '✓ Prompt check installed at user level (~/.claude/settings.json, a credential in a prompt is refused before it is sent)',
    ],
    next: { run: init, verdict: PROTECTED + ATTENTION },
  },
  {
    name: 'user-level settings that run the scripts of the home directory, and credentials in the project',
    make: (box) => {
      user(box);
      box.write(USER_SETTINGS, box.read(USER_SETTINGS).split('$CLAUDE_PROJECT_DIR').join('$HOME'));
      box.write('a.ts', credential());
      box.write('b.ts', credential());
    },
    verdict: BY_USER + REVIEW,
    shows: ['✓ Claude Code hook installed at user level (<> — <> deny patterns)', '✓ Output check hook installed at user level (~/.claude/settings.json, PostToolUse)'],
  },
  {
    name: 'the same with no deny patterns',
    make: (box) => {
      user(box);
      box.write(USER_SETTINGS, box.read(USER_SETTINGS).split('$CLAUDE_PROJECT_DIR').join('$HOME'));
      box.settings(USER_SETTINGS, (settings) => { delete settings.permissions; });
    },
    verdict: BY_USER + ATTENTION,
    shows: ['✓ Claude Code hook installed at user level (<>)'],
  },
  {
    name: 'user-level hooks whose target is gone',
    make: (box) => { user(box); copyGone(box, USER_SETTINGS); },
    verdict: BY_USER + ATTENTION,
    shows: [
      '⚠ Stop hook installed at user level (~/.claude/settings.json), target missing (transcripts unredacted)',
      '⚠ Prompt check installed at user level (~/.claude/settings.json), target missing (a credential in a prompt is sent and is not redacted)',
    ],
    next: {
      run: (box) => {
        const ran = box.cli('init', box.home);
        expect(ran.err).toBe('');
        expect(box.read(USER_SETTINGS)).not.toContain('/gone/cli.js');
      },
      verdict: BY_USER + ATTENTION,
    },
  },
  {
    name: 'the same, and a watcher',
    make: (box) => { user(box); copyGone(box, USER_SETTINGS); running(box, 'watch.pid'); },
    verdict: BY_USER + ATTENTION,
    shows: ['⚠ Prompt check installed at user level (~/.claude/settings.json), target missing (a credential in a prompt is sent, then redacted)'],
  },
  {
    name: 'user-level settings that are not JSON',
    make: (box) => box.write(USER_SETTINGS, '{'),
    verdict: NOT_PROTECTED,
    shows: ['⚠ <> does not parse — user-level deny patterns and hooks cannot be read'],
  },
  {
    name: 'user-level settings that repeat a key',
    make: (box) => { user(box); box.write(USER_SETTINGS, box.read(USER_SETTINGS).replace('{', '{"permissions":{},')); },
    verdict: NOT_PROTECTED,
    shows: ['⚠ <> repeats "<>", so only the last copy is in effect — the user-level deny patterns cannot be read as configured'],
  },
  {
    name: 'a backend this version does not have',
    make: (box) => backend(box, { backend: 'nosuch' }),
    verdict: NOT_PROTECTED,
    exit: 1,
    shows: ['⚠ backend: <> (unsupported by <>)', 'secret store not read: backend <> is not supported by this version; every secret command refuses it'],
    next: { run: (box) => { box.cli('backend', 'set', 'local'); }, verdict: NOT_PROTECTED },
  },
  { name: 'gcp-sm with no project', make: (box) => backend(box, { backend: 'gcp-sm' }), verdict: NOT_PROTECTED, shows: ['⚠ GCP project not set — gcp-sm cannot resolve any name'] },
  {
    name: 'gcp-sm with a project of the repository',
    make: (box) => { backend(box, { backend: 'gcp-sm' }); box.write('.secretless', 'gcp.projectId: demo-project\n'); },
    verdict: NOT_PROTECTED,
    shows: ['✓ GCP project <> (named by <>)'],
  },
  {
    name: 'gcp-sm with a project of this machine',
    make: (box) => backend(box, { backend: 'gcp-sm', gcp: { projectId: 'demo-project' } }),
    verdict: NOT_PROTECTED,
    shows: ['✓ GCP project <> (from <>)'],
  },
  {
    name: 'gcp-sm with two projects',
    make: (box) => { backend(box, { backend: 'gcp-sm' }); box.write('.secretless', 'gcp.projectId: demo-project\ngcp.projectId: other-project\n'); },
    verdict: NOT_PROTECTED,
    shows: ['⚠ <> line <>: <>'],
  },
  { name: 'a session', make: (box) => session(box), verdict: NOT_PROTECTED, shows: ['✓ Biometric session warm (expires <>)'] },
  { name: 'a session that ran out', make: (box) => session(box, true), verdict: NOT_PROTECTED, shows: ['⚠ Biometric session expired (last auth <>)'] },
  { name: 'no session', make: (box) => backend(box, { backend: '1password' }), verdict: NOT_PROTECTED, shows: ['⚠ Biometric session not initialized'] },
  { name: 'every transcript read', make: (box) => { transcript(box, 'a'); transcript(box, 'b'); }, verdict: NOT_PROTECTED, shows: ['✓ Transcripts clean (<> files scanned)'] },
  {
    name: 'more transcripts than are read',
    make: (box) => ['a', 'b', 'c', 'd'].forEach((name) => transcript(box, name)),
    verdict: NOT_PROTECTED,
    shows: ['✓ No credentials in the <> most recent transcripts (<> found; the rest were not read)'],
  },
  {
    name: 'credentials in transcripts',
    make: (box) => { transcript(box, 'a', inTranscript()); transcript(box, 'b', inTranscript()); },
    verdict: NOT_PROTECTED,
    shows: ['⚠ <> credentials in the <> most recent transcripts'],
  },
  {
    name: 'links among the transcripts',
    make: (box) => { transcript(box, 'a'); transcript(box, 'b'); for (const name of ['c', 'd']) fs.symlinkSync(box.project, box.at(`~/.claude/projects/app/${name}`)); },
    verdict: NOT_PROTECTED,
    shows: ['✓ No credentials in the <> recent transcripts that were read', '⚠ <> transcript paths were not read, so not known to be clean'],
  },
  {
    name: 'a link among more transcripts than are read',
    make: (box) => { ['a', 'b', 'c', 'd'].forEach((name) => transcript(box, name)); fs.symlinkSync(box.project, box.at('~/.claude/projects/app/e')); },
    verdict: NOT_PROTECTED,
    shows: ['✓ No credentials in the <> recent transcripts that were read (<> found; the rest were not read)'],
  },
  {
    name: 'a link beside transcripts that hold credentials',
    make: (box) => { transcript(box, 'a', inTranscript()); transcript(box, 'b', inTranscript()); fs.symlinkSync(box.project, box.at('~/.claude/projects/app/c')); },
    verdict: NOT_PROTECTED,
    shows: ['⚠ <> credentials in the <> recent transcripts that were read'],
  },
  {
    name: 'records of exposed secrets that cannot be read',
    make: (box) => box.write('~/.secretless-ai/secret-annotations.json', '{'),
    verdict: NOT_PROTECTED,
    shows: ['⚠ Exposed-secret records could not be read'],
  },
  {
    name: 'exposed secrets',
    make: (box) => box.write('~/.secretless-ai/secret-annotations.json', JSON.stringify({
      version: 1,
      secrets: Object.fromEntries(['ONE', 'TWO'].map((name) => [name, { meta: { exposedAt: DAY }, recordedAt: DAY, updatedAt: DAY }])),
    })),
    verdict: NOT_PROTECTED,
    shows: ['⚠ <> exposed secrets not yet rotated'],
  },
  {
    name: 'git credentials in plain text',
    make: (box) => { box.write('~/.git-credentials', gitCredentials(2)); box.write('~/.netrc', netrc(2)); },
    verdict: NOT_PROTECTED,
    shows: ['⚠ <>: <> plaintext credential lines (lines <>)', '⚠ <>: <> plaintext passwords (lines <>)'],
  },
  {
    name: 'many of them',
    make: (box) => { box.write('~/.git-credentials', gitCredentials(12)); box.write('~/.netrc', netrc(12)); },
    verdict: NOT_PROTECTED,
    shows: ['⚠ <>: <> plaintext credential lines (lines <> and <> more)', '⚠ <>: <> plaintext passwords (lines <> and <> more)'],
  },
  { name: 'a file of them too large to read', make: (box) => box.write('~/.netrc', ' '.repeat(4 * 1024 * 1024 + 1)), verdict: NOT_PROTECTED, shows: ['⚠ <>: not read (<>)'] },
  {
    name: 'a git setting that saves them',
    make: (box) => box.write('~/.gitconfig', '[credential]\n\thelper = store\n'),
    verdict: NOT_PROTECTED,
    shows: ['⚠ <>=store in <>: git saves credentials in plaintext'],
  },
  {
    name: 'that setting from the environment',
    make: (box) => Object.assign(box.env, { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'credential.helper', GIT_CONFIG_VALUE_0: 'store' }),
    verdict: NOT_PROTECTED,
    shows: ['⚠ <>=store: git saves credentials in plaintext'],
  },
];

/** The texts no case makes, with why. */
const NOT_MADE: Record<string, string> = {
  '⚠ <> keys could not be checked for collisions: <> — the deny patterns cannot be read as configured': 'it takes an install whose key check does not load',
  '⚠ <> keys could not be checked for collisions: <> — the user-level deny patterns cannot be read as configured': 'the same',
  '⚠ Output check hook could not be compared: <>': 'it takes a script this user cannot open, which root can',
  '⚠ <> could not be read, so the GCP project it may name is unknown (<>)': 'the same, for .secretless',
  '⚠ Broker daemon not running': 'only macOS has the file that says the broker is installed',
};

/** Whether the output has a line that is this text, with `→` and its command after it or not. */
function shown(text: string, out: string): boolean {
  const pattern = new RegExp(`^${text.split(VALUE).map(literal).join('.+')}(?: → .*)?$`);
  return out.split('\n').some((line) => pattern.test(tidy(line)));
}
const verdictOf = (out: string): string => tidy(out.slice(out.indexOf('── Verdict')).split('\n').slice(1).join(' '));

describe('the built CLI prints these, and what the page gives next does what it says', () => {
  it('every text is made by a case, or said here why not', () => {
    const cases = unique(CASES.flatMap((one) => [one.verdict, ...(one.shows ?? []), ...(one.json ? [`"verdict": "${one.json[0]}"`, `"enforcement": "${one.json[1]}"`] : [])]));
    const texts = LABELS.map((label) => label.text);
    // The two endings follow a verdict by user-level settings too, where the source has two endings in a row.
    const joined = [ATTENTION, REVIEW].map((ending) => BY_USER + ending);
    expect(cases.filter((text) => !texts.includes(text) && !joined.includes(text)), 'a text of a case that is not in the source').toEqual([]);
    // A verdict with an ending is the verdict too.
    const isMade = (text: string): boolean => cases.includes(text) || cases.some((one) => [ATTENTION, REVIEW, ' — Clean'].some((ending) => one === text + ending));
    expect(texts.filter((text) => isMade(text) === text in NOT_MADE), 'made and not made').toEqual([]);
    expect(Object.keys(NOT_MADE).filter((text) => !texts.includes(text))).toEqual([]);
  });

  it.each(CASES)('$name', ({ make, verdict, json, shows = [], exit = 0, next }) => {
    const box = sandbox();
    make?.(box);
    const { status, out, err } = box.run([CLI, 'status']);
    expect(status, out + err).toBe(exit);
    expect(verdictOf(out)).toMatch(new RegExp(`^${verdict.split(VALUE).map(literal).join('.+')}$`));
    expect(shows.filter((text) => !shown(text, out)), `not in:\n${out}`).toEqual([]);
    if (json) {
      const document = JSON.parse(box.run([CLI, 'status', '--json']).out) as { enforcement: string; summary: { verdict: string } };
      expect([document.summary.verdict, document.enforcement]).toEqual(json);
    }
    if (next) {
      next.run(box);
      const after = box.cli('status').out;
      expect(verdictOf(after)).toMatch(new RegExp(`^${next.verdict.split(VALUE).map(literal).join('.+')}$`));
      // A warning the command was run for is gone.
      const left = shows.filter((text) => text.startsWith('⚠') && LABELS.some((label) => label.text === text && label.commands.some((command) => /^(?:init|backend)/.test(command))) && shown(text, after));
      expect(left, `still in:\n${after}`).toEqual([]);
    }
  }, 60_000);

  it('the samples on the page are what it prints', () => {
    const { blocks } = fencedBlocks(PAGE_TEXT.slice(PAGE_TEXT.indexOf(`\n${SECTION}\n`)));
    const observed = (box: Box): string[] => {
      const lines = box.cli('status').out.split('\n').map((line) => line.trimEnd());
      return lines.slice(lines.findIndex((line) => line.includes('── Observations')), lines.findIndex((line) => line.includes('── Verdict')) + 2);
    };
    const [ofClaude, ofCursor] = [sandbox(), sandbox()];
    claude(ofClaude);
    tool('.cursor')(ofCursor);
    ofCursor.cli('init');
    expect(blocks[0].body).toEqual(observed(ofClaude));
    expect(blocks[1].body).toEqual(observed(ofCursor).slice(-1));
  }, 60_000);
});
