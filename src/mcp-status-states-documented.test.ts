import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as ts from 'typescript';
import { afterAll, describe, expect, it } from 'vitest';

/**
 * The section "MCP server protection" of docs/commands.md against every state `mcp-status` can
 * print for a server or a config file. docs-mcp-refusals.test.ts does the same for the lines of the
 * wrapper.
 *
 * The states are not listed here: they are read from the source of the command, so a state added
 * to it fails this test, by name, until the page explains it.
 *
 *   - The lines are the ones `runMcpStatus` (src/commands/mcp.ts) prints under a config's heading,
 *     four spaces in or more, itself or in a function of that file it calls. The lines at the end
 *     of the output, two spaces in, count and sum up what those lines said, and are not read.
 *   - A line is made of parts: the words of a state, why the server does not start, how the line
 *     ends. Where the source takes one part of several (a `switch`, a `?:`, a variable set in more
 *     than one place), each is a label of its own, and the line around them is one too.
 *   - A value known only at run time, such as a path, is `<>` in a label, and `<name>` on the page.
 *   - The page explains a label when a two-column row of a table in the section holds it in a code
 *     span of its first cell, to the letter (without the backticks the tool prints around a
 *     command), and says in the second what it means and what to run, or `Nothing to run`.
 *
 * `--history` prints one state for each start, `pin:`, and its values are read from their type.
 * `--json` is refused by the command, which the test holds too: there is no second form to read.
 *
 * The built CLI is then run on configs in most of these states. Each has to print the labels
 * expected, which are labels of the source, and what the page gives as the next command has to do
 * what the page says of it.
 */

const ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/commands.md';
const SECTION = '## MCP server protection';
const CLI = path.join(ROOT, 'dist', 'cli.js');
const WRAPPER = path.join(ROOT, 'dist', 'mcp-wrapper.js');
const read = (...at: string[]): string => fs.readFileSync(path.join(ROOT, ...at), 'utf-8');

const unique = <T>(values: readonly T[]): T[] => [...new Set(values)];

// ---------------------------------------------------------------------------
// The labels, from the source
// ---------------------------------------------------------------------------

type FunctionLike = ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression;
/** What a name stands for: an expression where it was given, or each element of one. */
interface Given { expr: ts.Expression; env: Env; each?: boolean }
type Env = ReadonlyMap<string, Given>;
/** Text with `<>` for a value, and the labels among the parts of it. */
interface Text { text: string; parts: string[] }

interface Label {
  /** As the tool prints it, `<>` where a value goes, without the marker and the server's name. */
  text: string;
  /** The markers of the lines it is on: `+`, `?`, `!` or `*`, or none for a line under a server's. */
  markers: string[];
}

const VALUE = '<>';
/**
 * Two values in a row are one, spaces in a row are one, a command is written without its backticks,
 * and an ending a line may have, right after its last word, is a label of its own.
 */
const tidy = (text: string): string =>
  text.replace(/`/g, '').replace(/(?:<>)+/g, VALUE).replace(/(?<=[a-z])<>$/, '').replace(/\s+/g, ' ').trim();
/** What only joins the parts of a line, and says nothing by itself. */
const JOINS = /^(?:<>|but|[\s,;:.()])*$/;
/** Whether a text is a value and nothing else, so what it says is not known here. */
const onlyValues = (text: string): boolean => text.includes(VALUE) && JOINS.test(text);
/** A part without the `, but` or `;` that joins it to the part before. */
const part = (text: string): string => tidy(text).replace(/^[,;] (?:but )?/, '');

const isFunction = (node: ts.Node): node is FunctionLike =>
  ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node);

/** Each `return` of a function, or what an arrow without a block gives. */
function returnsOf(fn: FunctionLike): ts.Expression[] {
  if (!fn.body) return [];
  if (!ts.isBlock(fn.body)) return [fn.body];
  const found: ts.Expression[] = [];
  const visit = (node: ts.Node): void => {
    if (isFunction(node)) return;
    if (ts.isReturnStatement(node) && node.expression) found.push(node.expression);
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(fn.body, visit);
  return found;
}

interface Printed {
  labels: Label[];
  /** Each line of the loop over the configs that is not under a config's heading. */
  outside: string[];
  /** The expressions of a whole line, or of a part that is one of several, whose text this file does not always hold. */
  unread: string[];
}

interface Source {
  /** What the function `entry` prints under a config. */
  collect: (entry: string) => Printed;
  /** Each text an element of the array a function returns can come to. */
  returned: (name: string) => string[];
  /** Each text the file gives a property of this name. */
  property: (name: string) => string[];
}

function sourceOf(source: string): Source {
  const file = ts.createSourceFile('source.ts', source, ts.ScriptTarget.ES2020, true);
  let entry = 'the file';

  const functions = new Map<string, FunctionLike>();
  for (const statement of file.statements) {
    if (ts.isFunctionDeclaration(statement) && statement.name) functions.set(statement.name.text, statement);
    if (!ts.isVariableStatement(statement)) continue;
    for (const made of statement.declarationList.declarations) {
      if (ts.isIdentifier(made.name) && made.initializer && isFunction(made.initializer)) functions.set(made.name.text, made.initializer);
    }
  }

  /** What a variable declared in the file was given: at its declaration, wherever it is set, and with `pushed` what is pushed to it. */
  function givenTo(name: ts.Identifier, pushed = false): ts.Expression[] {
    for (let scope: ts.Node | undefined = name.parent; scope; scope = scope.parent) {
      if (!ts.isBlock(scope) && !ts.isSourceFile(scope)) continue;
      const declared = scope.statements.filter(ts.isVariableStatement).flatMap((s) => [...s.declarationList.declarations])
        .find((each) => ts.isIdentifier(each.name) && each.name.text === name.text);
      if (!declared) continue;
      const found = declared.initializer ? [declared.initializer] : [];
      const visit = (node: ts.Node): void => {
        if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
          && ts.isIdentifier(node.left) && node.left.text === name.text) found.push(node.right);
        if (pushed && ts.isCallExpression(node) && node.expression.getText(file) === `${name.text}.push`) {
          found.push(ts.factory.createArrayLiteralExpression(node.arguments));
        }
        ts.forEachChild(node, visit);
      };
      visit(scope);
      return found;
    }
    return [];
  }

  const bind = (fn: FunctionLike, args: readonly ts.Expression[], env: Env): Env =>
    new Map(fn.parameters.flatMap((p, i) => (ts.isIdentifier(p.name) && args[i] ? [[p.name.text, { expr: args[i], env }] as const] : [])));

  const opened = (expr: ts.Expression): ts.Expression =>
    ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isNonNullExpression(expr) ? opened(expr.expression) : expr;
  const nothing = (expr: ts.Expression): boolean =>
    (ts.isIdentifier(expr) && expr.text === 'undefined') || expr.kind === ts.SyntaxKind.NullKeyword;

  /** Each text an expression can come to. */
  function textsOf(given: ts.Expression, env: Env, depth = 0): Text[] {
    const expr = opened(given);
    if (depth > 30) throw new Error(`${entry}: ${expr.getText(file)} cannot be read`);
    if (nothing(expr)) return [];
    if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return [{ text: expr.text, parts: [] }];
    if (ts.isTemplateExpression(expr)) {
      const out: Text = { text: expr.head.text, parts: [] };
      for (const span of expr.templateSpans) {
        const value = oneOf(textsOf(span.expression, env, depth + 1), span.expression);
        out.text += value.text + span.literal.text;
        out.parts.push(...value.parts);
      }
      return [out];
    }
    if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const [left, right] = [expr.left, expr.right].map((side) => oneOf(textsOf(side, env, depth + 1), side));
      return [{ text: left.text + right.text, parts: [...left.parts, ...right.parts] }];
    }
    if (ts.isConditionalExpression(expr)) return [...textsOf(expr.whenTrue, env, depth + 1), ...textsOf(expr.whenFalse, env, depth + 1)];
    if (ts.isIdentifier(expr)) {
      const held = env.get(expr.text);
      if (held) return held.each ? elementsOf(held.expr, held.env, depth + 1) : textsOf(held.expr, held.env, depth + 1);
      const values = givenTo(expr);
      if (values.length > 0) return values.flatMap((value) => textsOf(value, env, depth + 1));
    }
    if (ts.isCallExpression(expr) && ts.isIdentifier(expr.expression)) {
      const name = expr.expression.text;
      if (name === 'cliCommand') return [{ text: `${VALUE} ${oneOf(textsOf(expr.arguments[0], env, depth + 1), expr.arguments[0]).text}`, parts: [] }];
      const fn = functions.get(name);
      if (fn) return returnsOf(fn).flatMap((value) => textsOf(value, bind(fn, expr.arguments, env), depth + 1));
    }
    return [{ text: VALUE, parts: [] }];
  }

  /** Each text an element of an array can come to. */
  function elementsOf(given: ts.Expression, env: Env, depth = 0): Text[] {
    const expr = opened(given);
    if (depth > 30) throw new Error(`${entry}: ${expr.getText(file)} cannot be read`);
    if (ts.isArrayLiteralExpression(expr)) {
      return expr.elements.flatMap((each) => (ts.isSpreadElement(each) ? elementsOf(each.expression, env, depth + 1) : textsOf(each, env, depth + 1)));
    }
    if (ts.isConditionalExpression(expr)) return [...elementsOf(expr.whenTrue, env, depth + 1), ...elementsOf(expr.whenFalse, env, depth + 1)];
    if (ts.isIdentifier(expr)) {
      const held = env.get(expr.text);
      if (held && !held.each) return elementsOf(held.expr, held.env, depth + 1);
      const values = held ? [] : givenTo(expr, true);
      if (values.length > 0) return values.flatMap((value) => elementsOf(value, env, depth + 1));
    }
    if (ts.isCallExpression(expr) && ts.isIdentifier(expr.expression)) {
      const fn = functions.get(expr.expression.text);
      if (fn) return returnsOf(fn).flatMap((value) => elementsOf(value, bind(fn, expr.arguments, env), depth + 1));
    }
    if (ts.isCallExpression(expr) && ts.isPropertyAccessExpression(expr.expression) && expr.expression.name.text === 'map') {
      const fn = expr.arguments[0];
      if (fn && isFunction(fn)) return returnsOf(fn).flatMap((value) => textsOf(value, env, depth + 1));
    }
    return [{ text: VALUE, parts: [] }];
  }

  /** Several texts as one part of a line: a value, with each text a label. */
  function oneOf(texts: Text[], of: ts.Expression): Text {
    const each = unique(texts.map((text) => text.text));
    const parts = texts.flatMap((text) => text.parts);
    if (each.length === 1) return { text: each[0], parts };
    if (texts.some((text) => text.parts.length === 0 && onlyValues(text.text))) unread.push(of.getText(file));
    return { text: VALUE, parts: [...parts, ...each.map(part)] };
  }

  let labels = new Map<string, Set<string>>();
  let outside: string[] = [];
  let unread: string[] = [];

  const printed = (arg: ts.Expression, env: Env, inLoop: boolean): void => {
    for (const { text, parts } of textsOf(arg, env)) {
      const line = text.replace(/\n/g, '');
      if (!/^ {4}/.test(line)) {
        if (inLoop) outside.push(...[tidy(line), ...parts].filter((each) => !JOINS.test(each)));
        continue;
      }
      const [, marker = '', rest] = tidy(line).match(/^(?:([+?!*~-]) (?:<>: )?)?(.*)$/) as RegExpMatchArray;
      if (inLoop && parts.length === 0 && onlyValues(rest)) unread.push(arg.getText(file));
      for (const label of [rest, ...parts]) {
        if (JOINS.test(label)) continue;
        labels.set(label, (labels.get(label) ?? new Set()).add(marker));
      }
    }
  };

  const running = new Set<FunctionLike>();
  const walk = (node: ts.Node, env: Env, inLoop: boolean): void => {
    if (ts.isForOfStatement(node) && ts.isVariableDeclarationList(node.initializer)) {
      const name = node.initializer.declarations[0].name;
      const within = new Map(env);
      if (ts.isIdentifier(name)) within.set(name.text, { expr: node.expression, env, each: true });
      walk(node.expression, env, inLoop);
      walk(node.statement, within, inLoop || node.expression.getText(file) === 'configs');
      return;
    }
    if (ts.isCallExpression(node)) {
      const called = node.expression.getText(file);
      if (/^(?:console\.\w+|process\.std(?:out|err)\.write)$/.test(called) && node.arguments.length > 0) {
        printed(node.arguments[0], env, inLoop);
        return;
      }
      const fn = functions.get(called);
      if (fn?.body && !running.has(fn)) {
        running.add(fn);
        walk(fn.body, bind(fn, node.arguments, env), inLoop);
        running.delete(fn);
      }
    }
    ts.forEachChild(node, (child) => walk(child, env, inLoop));
  };
  const textOf = (texts: Text[]): string[] => unique(texts.map((text) => tidy(text.text))).filter((text) => !JOINS.test(text));
  return {
    collect: (name) => {
      entry = name;
      [labels, outside, unread] = [new Map(), [], []];
      const start = functions.get(name);
      if (!start?.body) throw new Error(`${name} is not in the source`);
      walk(start.body, new Map(), false);
      return { labels: [...labels].map(([text, markers]) => ({ text, markers: [...markers] })), outside, unread: unique(unread) };
    },
    returned: (name) => {
      const fn = functions.get(name);
      if (!fn) throw new Error(`${name} is not in the source`);
      return textOf(returnsOf(fn).flatMap((value) => elementsOf(value, new Map())));
    },
    property: (name) => {
      const found: string[] = [];
      const visit = (node: ts.Node): void => {
        if (ts.isPropertyAssignment(node) && ts.isIdentifier(node.name) && node.name.text === name) found.push(...textOf(textsOf(node.initializer, new Map())));
        ts.forEachChild(node, visit);
      };
      visit(file);
      return unique(found);
    },
  };
}

const SOURCE = read('src', 'commands', 'mcp.ts');
const { labels: STATUS, outside: OUTSIDE, unread: UNREAD } = sourceOf(SOURCE).collect('runMcpStatus');

/** The values a `pin` of the record of a start can have, from the type of a start in src/mcp/history.ts. */
function historyPins(source: string): string[] {
  const file = ts.createSourceFile('history.ts', source, ts.ScriptTarget.ES2020, true);
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isPropertySignature(node) && node.name.getText(file) === 'pin' && node.type) {
      for (const each of ts.isUnionTypeNode(node.type) ? node.type.types : [node.type]) {
        found.push(ts.isLiteralTypeNode(each) && ts.isStringLiteral(each.literal) ? each.literal.text : each.getText(file));
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return found;
}
const HISTORY: Label[] = historyPins(read('src', 'mcp', 'history.ts')).map((pin) => ({ text: `pin: ${pin}`, markers: [''] }));

/** The labels the page needs a row for. */
const LABELS: Label[] = [...STATUS, ...HISTORY];

/** Texts another file gives a value of a label. The row of the label holds each in a code span of its second cell. */
interface Detail { text: string; under: string[] }
const DISCOVER = sourceOf(read('src', 'mcp', 'discover.ts'));
const NOT_CHECKED = ['<> not checked: <>', 'not checked: <>'];
const CHANGED = 'program changed since it was pinned:';
const COPY_UNCHECKED = '<> could not be checked for a copy of its binding (<>)';
const DETAILS: Detail[] = [
  ...['reason', 'part'].flatMap((name) => DISCOVER.property(name)).map((text) => ({ text, under: NOT_CHECKED })),
  ...DISCOVER.property('why').map((text) => ({ text, under: [COPY_UNCHECKED] })),
  ...sourceOf(read('src', 'mcp', 'pins.ts')).returned('pinDifferences').map((text) => ({ text, under: [CHANGED] })),
];

// ---------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------

interface Row { line: number; labels: string[]; says: string }

const spansOf = (text: string): string[] => [...text.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
/** A code span as a label: each `<name>` is a value. */
const asLabel = (span: string): string => tidy(span.replace(/<[a-z]+>/g, VALUE));

/** The two-column rows of the section's tables. */
function rowsOf(page: string): Row[] {
  const start = page.indexOf(`\n${SECTION}\n`);
  if (start === -1) return [];
  const rest = page.slice(start + 1);
  const end = rest.slice(SECTION.length).search(/^## /m);
  const first = page.slice(0, start + 1).split('\n').length;
  return (end === -1 ? rest : rest.slice(0, SECTION.length + end)).split('\n').flatMap((row, i) => {
    if (!row.startsWith('|')) return [];
    const cells = row.split('|').slice(1, -1).map((cell) => cell.trim());
    if (cells.length !== 2) return [];
    return [{ line: first + i, labels: spansOf(cells[0]).map(asLabel), says: cells[1] }];
  });
}

const holding = (label: string, page: string): Row[] => rowsOf(page).filter((row) => row.labels.includes(label));

/** The fewest words that explain a label. */
const MIN_WORDS = 8;
const COMMAND = /^npx secretless-ai [a-z]/;

/** Why the page does not explain a label: empty when it does. */
function problemsOf(label: Label, page: string): string[] {
  const rows = holding(label.text, page);
  if (rows.length !== 1) return [`${PAGE} has ${rows.length} rows under "${SECTION}" for what mcp-status prints as: ${label.text}`];
  const [{ line, says }] = rows;
  const problems: string[] = [];
  if (says.split(/\s+/).length < MIN_WORDS) problems.push(`${PAGE}:${line} does not say what it means: ${label.text}`);
  const commands = spansOf(says).filter((span) => COMMAND.test(span));
  const toAct = label.markers.every((marker) => marker === '?' || marker === '!');
  if (commands.length === 0 && (toAct || !/\bNothing to run\b/.test(says))) {
    problems.push(`${PAGE}:${line} names no command to run next${toAct ? '' : ', nor says "Nothing to run"'}: ${label.text}`);
  }
  const named = label.text.match(/<> (protect-mcp|mcp-[a-z]+) /);
  if (named && !commands.some((span) => span.startsWith(`npx secretless-ai ${named[1]}`))) {
    problems.push(`${PAGE}:${line} does not name \`npx secretless-ai ${named[1]}\`, which the line names: ${label.text}`);
  }
  return problems;
}

const PAGE_TEXT = read(...PAGE.split('/'));
const withoutLines = (page: string, lines: number[]): string => page.split('\n').filter((_, i) => !lines.includes(i + 1)).join('\n');

/** Whether the row of one of the labels a text is a value of holds the text. */
const detailHeld = ({ text, under }: Detail, page: string): boolean =>
  under.some((label) => holding(label, page).some((row) => spansOf(row.says).map(asLabel).includes(text)));

describe(`${PAGE} explains every state mcp-status prints for a server or a config file`, () => {
  it('reads labels from the source, and every line under a config is read', () => {
    expect(STATUS.length).toBeGreaterThan(0);
    // The heading over a config's lines: its client and path, and for a part of ~/.claude.json the project.
    const heading = { text: '<> (<>, project <>)', from: 'configLabel(config)' };
    expect(OUTSIDE, 'a line of the loop over the configs that is not under a config: indent it, or read it here').toEqual([heading.text]);
    // The one line taken whole from another file: what differs from a pin, read from src/mcp/pins.ts.
    expect(UNREAD, 'a line whose text is not in src/commands/mcp.ts: read it where it is made').toEqual([heading.from, 'line']);
    expect(sourceOf(SOURCE).collect('runMcpHistory').labels.map((label) => label.text)).toContain('pin: <>');
    expect(HISTORY.length).toBeGreaterThan(0);
    for (const under of [NOT_CHECKED, [COPY_UNCHECKED], [CHANGED]]) {
      expect(DETAILS.filter((detail) => detail.under[0] === under[0]).length, `texts under "${under[0]}"`).toBeGreaterThan(0);
      for (const label of under) expect(STATUS.map((each) => each.text)).toContain(label);
    }
  });

  it.each(LABELS)('has a row that says what it means and what to run: $text', (label) => {
    expect(problemsOf(label, PAGE_TEXT)).toEqual([]);
  });

  it.each(LABELS)('without its explanation the page fails, by name: $text', (label) => {
    const rows = holding(label.text, PAGE_TEXT);
    expect(rows).toHaveLength(1);
    expect(problemsOf(label, withoutLines(PAGE_TEXT, [rows[0].line]))).toEqual([expect.stringContaining(label.text)]);
    const emptied = PAGE_TEXT.split('\n').map((line, i) => (i + 1 === rows[0].line ? `${line.slice(0, line.indexOf('|', 1))}| |` : line)).join('\n');
    expect(problemsOf(label, emptied)).not.toEqual([]);
  });

  it.each(DETAILS)('the row that can print it holds: $text', (detail) => {
    expect(detailHeld(detail, PAGE_TEXT), `${PAGE}: the row for "${detail.under.join('" or "')}" does not hold: ${detail.text}`).toBe(true);
  });

  it('explains no state the source does not print', () => {
    const known = LABELS.map((label) => label.text);
    const ours = rowsOf(PAGE_TEXT).filter((row) => row.labels.some((label) => known.includes(label)));
    expect(ours.flatMap((row) => row.labels.filter((label) => !known.includes(label)).map((label) => `${PAGE}:${row.line}: ${label}`))).toEqual([]);
  });

  describe('a state added to the source fails until the page has a row for it', () => {
    const added = (from: string, to: string): Printed => {
      expect(SOURCE.split(from), `"${from}" is in the source once`).toHaveLength(2);
      return sourceOf(SOURCE.replace(from, () => to)).collect('runMcpStatus');
    };
    const fresh = (now: Printed): string[] => now.labels.filter((label) => problemsOf(label, PAGE_TEXT).length > 0).map((label) => label.text);

    it.each([
      {
        name: 'the words of a state',
        from: "      return 'protected and bound';",
        to: "      return state.binding.scope === 'home' ? 'protected and bound' : 'protected, bound and put aside';",
        label: 'protected, bound and put aside',
      },
      {
        name: 'why a server does not start',
        from: "    case 'copy-found':\n",
        to: "    case 'expired':\n      return `its binding expired on ${place.date}`;\n    case 'copy-found':\n",
        label: 'its binding expired on <>',
      },
      {
        name: 'a line of its own',
        from: '    printUncheckedServers(config.unchecked);',
        to: "    console.log(`    ? ${config.servers.length} server(s) skipped`);\n    printUncheckedServers(config.unchecked);",
        label: '<> server(s) skipped',
      },
      {
        name: 'a line on the program',
        from: "          if (rewritten) program = pinLines(config, server);",
        to: "          if (rewritten) program = pinLines(config, server);\n          program.push('program signed');",
        label: 'program signed',
      },
      {
        name: 'what protect-mcp does',
        from: '      return FIX_BIND();',
        to: '      return `      ${PROTECT_MCP()} asks before it binds it.`;',
        label: '<> protect-mcp asks before it binds it.',
      },
    ])('$name', ({ from, to, label }) => {
      expect(fresh(added(from, to))).toEqual([label]);
    });

    it.each([
      { name: 'the words of a state', from: "      return 'protected and bound';", to: '      return wordsOf(state);', unread: 'words' },
      { name: 'a whole line', from: "console.log(`    * ${name}: clean (no secrets in env)`);", to: 'console.log(`    * ${name}: ${wordsOf(server)}`);', unread: '`    * ${name}: ${wordsOf(server)}`' },
    ])('$name taken from another file, which is not read', ({ from, to, unread }) => {
      expect(added(from, to).unread).toContain(unread);
    });

    it('a line of the loop over the configs that is not under a config', () => {
      const now = added('    printUncheckedServers(config.unchecked);', "    console.log('  skipped');\n    printUncheckedServers(config.unchecked);");
      expect(now.outside).toEqual([...OUTSIDE, 'skipped']);
    });

    it('a value of the pin of a start', () => {
      expect(historyPins("interface Start { pin: 'pinned' | 'signed' }")).toEqual(['pinned', 'signed']);
      expect(problemsOf({ text: 'pin: signed', markers: [''] }, PAGE_TEXT)).toEqual([expect.stringContaining('pin: signed')]);
    });
  });
});

// ---------------------------------------------------------------------------
// The built CLI
// ---------------------------------------------------------------------------

const SERVER = 'weather';
const SECRET_NAME = 'WEATHER_API_KEY';
const made: string[] = [];

afterAll(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

interface Entry { command: string; args: string[]; env?: Record<string, unknown> }
interface Ran { status: number | null; out: string; err: string }
interface Box {
  root: string;
  home: string;
  project: string;
  elsewhere: string;
  /** The program of the server, and the config its entry is in. */
  program: string;
  config: string;
  /** Files of `~/.secretless-ai`: the backend's name, the pins and the encrypted file. */
  backend: string;
  pins: string;
  store: string;
  /** Where the CLI is run. */
  cwd: string;
  /** Run node on a file. */
  run: (args: string[]) => Ran;
  cli: (...args: string[]) => Ran;
  write: (file: string, servers: Record<string, unknown>) => void;
  /** The entry as a config holds it now, and a change to it as an edit by hand makes one. */
  entry: (file?: string) => Entry;
  edit: (change: (entry: Entry) => void, file?: string) => void;
  /** The entry as it is before it is protected. */
  plain: () => Entry;
  protect: () => void;
  /** Whether the secret's value is in anything a command printed. */
  valuePrinted: () => boolean;
}

/**
 * A home of its own, a project, and a second directory. The server is in the home's
 * `.cursor/mcp.json`, or with `scope: 'project'` in the project's `.mcp.json`. Its secret's value is
 * made here, and is in no file of this repository.
 */
function sandbox(scope: 'home' | 'project' = 'home'): Box {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-mcp-states-')));
  made.push(root);
  const [home, project, elsewhere] = ['home', 'project', 'elsewhere'].map((name) => path.join(root, name));
  const data = path.join(home, '.secretless-ai');
  for (const dir of [data, project, elsewhere]) fs.mkdirSync(dir, { recursive: true });
  // As `backend set local` leaves it: `local` is the encrypted file.
  const backend = path.join(data, 'config.json');
  fs.writeFileSync(backend, JSON.stringify({ backend: 'local' }));
  const program = path.join(root, 'server.js');
  fs.writeFileSync(program, '// the server\n');
  const value = ['planted', crypto.randomBytes(20).toString('hex')].join('');
  const config = scope === 'home' ? path.join(home, '.cursor', 'mcp.json') : path.join(project, '.mcp.json');
  let printed = '';
  const box: Box = {
    root, home, project, elsewhere, backend, program, config,
    cwd: project,
    pins: path.join(data, 'mcp-pins.json'),
    store: path.join(data, 'mcp-vault', 'secrets.enc'),
    run: (args) => {
      const res = spawnSync(process.execPath, args, {
        cwd: box.cwd,
        encoding: 'utf-8',
        timeout: 60_000,
        env: { PATH: process.env.PATH, HOME: home, USER: 'demo', SECRETLESS_OS_KEYCHAIN: 'off', OPENA2A_TELEMETRY: 'off' },
      });
      printed += res.stdout + res.stderr;
      return { status: res.status, out: res.stdout, err: res.stderr };
    },
    cli: (...args) => box.run([CLI, ...args]),
    write: (file, servers) => {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, JSON.stringify({ mcpServers: servers }));
    },
    entry: (file = config) => JSON.parse(fs.readFileSync(file, 'utf-8')).mcpServers[SERVER] as Entry,
    edit: (change, file = config) => {
      const entry = box.entry(file);
      change(entry);
      box.write(file, { [SERVER]: entry });
    },
    plain: () => ({ command: 'node', args: [program], env: { [SECRET_NAME]: value } }),
    protect: () => {
      const ran = box.cli('protect-mcp');
      expect(ran.status, ran.out + ran.err).toBe(0);
    },
    valuePrinted: () => printed.includes(value),
  };
  box.write(config, { [SERVER]: box.plain() });
  return box;
}

/** The names stored for the pair are deleted and its binding is left, as a removal that stopped part way leaves them. */
const EMPTIED = [
  'const { McpVault } = require(process.argv[1]);',
  "const vault = new McpVault({ storeDir: process.argv[2], backendType: 'local' });",
  '(async () => {',
  `  const binding = await vault.getBinding('cursor', '${SERVER}');`,
  `  await vault.removeServerSecrets('cursor', '${SERVER}');`,
  `  await vault.storeBinding('cursor', '${SERVER}', binding);`,
  '})().catch((err) => { console.error(String(err)); process.exit(1); });',
].join('\n');

const takeBinding = (entry: Entry): void => { entry.args.splice(entry.args.indexOf('--binding'), 2); };
const changeCommand = (entry: Entry): void => { entry.args.push('--verbose'); };
/** The home entry copied into another config of the home directory, changed by `change`. */
const copyInHome = (change: (entry: Entry) => void = () => undefined) => (box: Box): void => {
  const file = path.join(box.home, '.windsurf', 'mcp.json');
  box.write(file, { [SERVER]: box.entry() });
  box.edit(change, file);
};
const inAnotherWrapper = (version: string | undefined) => (box: Box): void => {
  const dir = path.join(box.root, 'secretless-old');
  fs.mkdirSync(dir);
  if (version !== undefined) fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'secretless-ai', version }));
  fs.writeFileSync(path.join(dir, 'mcp-wrapper.js'), '// another build\n');
  box.edit((entry) => { entry.command = path.join(dir, 'mcp-wrapper.js'); });
};

const DOES_NOT_START = 'so the wrapper does not start it';
const BUT = '<>, but <>, so the wrapper does not start it';
const LEAVES = '<> protect-mcp leaves it not bound: <>';
const GOOD = ['protected and bound', 'program pinned: <>'];

interface Case {
  name: string;
  scope?: 'home' | 'project';
  /** The entry is left as it is written: `protect-mcp` is not run first. */
  bare?: true;
  make: (box: Box) => void;
  /** The labels `mcp-status` prints, each as the source has it. */
  shows: string[];
  /** A label it must not print. */
  not?: string;
  /** What the page gives next, and the labels after it. */
  next?: { run: string[][]; shows: string[] };
}

const PROTECT_NEXT = { run: [['protect-mcp']], shows: GOOD };
const RESTORE_NEXT = { run: [['mcp-unprotect'], ['protect-mcp']], shows: GOOD };

const CASES: Case[] = [
  { name: 'a protected server', make: () => undefined, shows: [...GOOD, 'not compared: <>'] },
  { name: 'a secret in plaintext', bare: true, make: () => undefined, shows: ['EXPOSED (<> plaintext secret(s))'], next: PROTECT_NEXT },
  {
    name: 'a secret added to the env of a protected server',
    make: (box) => box.edit((entry) => { entry.env = box.plain().env; }),
    shows: ['EXPOSED (<> plaintext secret(s))'],
    not: 'protected and bound',
  },
  { name: 'no secret', bare: true, make: (box) => box.edit((entry) => { delete entry.env; }), shows: ['clean (no secrets in env)'] },
  {
    name: 'a program that changed',
    make: (box) => fs.appendFileSync(box.program, '// changed\n'),
    shows: ['protected and bound', '<>, but its program is not the one it is pinned to, so the wrapper does not start it', CHANGED, 'pinned: <>', 'now: <>'],
    next: { run: [['mcp-pin', `cursor/${SERVER}`]], shows: GOOD },
  },
  { name: 'no pin', make: (box) => fs.rmSync(box.pins), shows: ['protected and bound', 'program unpinned: <> protect-mcp pins it'], next: PROTECT_NEXT },
  {
    name: 'a package with no version',
    bare: true,
    make: (box) => { box.edit((entry) => { Object.assign(entry, { command: 'npx', args: ['-y', 'example-server'] }); }); box.protect(); },
    shows: ['protected and bound', 'program cannot be pinned: <>'],
  },
  {
    name: 'a pins file that cannot be used',
    make: (box) => fs.writeFileSync(box.pins, 'not a list of pins'),
    shows: ['protected, but its binding could not be read (<>), so the wrapper does not start it', 'program not compared: <>'],
  },
  {
    name: 'a store that cannot be decrypted',
    make: (box) => fs.writeFileSync(box.store, 'not a store'),
    shows: ['protected, but its binding could not be read (<>), so the wrapper does not start it'],
  },
  {
    name: 'a backend this version does not have',
    make: (box) => fs.writeFileSync(box.backend, JSON.stringify({ backend: 'nosuch' })),
    shows: ['protected, but its binding was not read: backend <> is not supported by this version, so the wrapper does not start it'],
    next: { run: [['backend', 'set', 'local']], shows: GOOD },
  },
  {
    name: 'a changed command in a home config',
    make: (box) => box.edit(changeCommand),
    shows: ['protected, but its command or arguments changed since it was bound', DOES_NOT_START, '<> protect-mcp binds it again with its command as it is now.'],
    next: { run: [['protect-mcp']], shows: ['protected and bound'] },
  },
  {
    name: 'a changed command in a .mcp.json',
    scope: 'project',
    make: (box) => box.edit(changeCommand),
    shows: ['protected, but its command or arguments changed since it was bound', DOES_NOT_START, LEAVES],
    next: RESTORE_NEXT,
  },
  {
    name: 'a binding taken out of a home config',
    make: (box) => box.edit(takeBinding),
    shows: ['protected, but it does not carry the binding stored for it', DOES_NOT_START, '<> protect-mcp writes its binding into it again.'],
    next: PROTECT_NEXT,
  },
  {
    name: 'a binding taken out of a .mcp.json',
    scope: 'project',
    make: (box) => box.edit(takeBinding),
    shows: ['protected, but it does not carry the binding stored for it', LEAVES],
    next: RESTORE_NEXT,
  },
  {
    name: 'a store that no longer holds the secrets',
    make: (box) => fs.rmSync(box.store),
    shows: ['protected, not bound', DOES_NOT_START, '<> protect-mcp binds it.'],
    next: RESTORE_NEXT,
  },
  {
    name: 'that store, and protect-mcp alone',
    make: (box) => { fs.rmSync(box.store); box.protect(); },
    shows: ['protected and bound', BUT, 'no secret is stored for the pair it reads'],
  },
  {
    name: 'a binding with no secret stored',
    make: (box) => {
      const emptied = box.run(['-e', EMPTIED, path.join(ROOT, 'dist', 'mcp', 'vault.js'), path.dirname(box.store)]);
      expect(emptied.status, emptied.err).toBe(0);
    },
    shows: ['protected and bound', 'no secret is stored for the pair it reads'],
    next: RESTORE_NEXT,
  },
  {
    name: 'a copy in another home config',
    make: copyInHome(),
    shows: [...GOOD, 'carries the binding of the entry for <>', "so the wrapper starts it with that entry's secrets", '<> protect-mcp replaces the binding of <>; this entry then no longer starts.'],
    next: { run: [['protect-mcp']], shows: [...GOOD, 'the secrets it reads are bound to the entry for <>', DOES_NOT_START, LEAVES] },
  },
  {
    name: 'a copy with another command',
    make: copyInHome(changeCommand),
    shows: ['carries the binding of the entry for <>', BUT, 'its command or arguments are not the ones that entry was bound with'],
  },
  {
    name: "a copy of a project's entry in a home config",
    scope: 'project',
    make: (box) => box.write(path.join(box.home, '.cursor', 'mcp.json'), { [SERVER]: box.entry() }),
    shows: [...GOOD, 'carries the binding of the entry for <>', '<> protect-mcp reports it as a copy of <> and writes nothing for it.'],
  },
  {
    name: 'a copy in a project-level config',
    make: (box) => box.write(path.join(box.project, '.vscode', 'mcp.json'), { [SERVER]: box.entry() }),
    shows: ['protected and bound', BUT, 'its binding also appears in <>'],
    next: { run: [['protect-mcp']], shows: GOOD },
  },
  {
    name: 'a project-level config too large to look in',
    make: (box) => fs.writeFileSync(path.join(box.project, '.mcp.json'), JSON.stringify({ mcpServers: {}, filler: 'x'.repeat(1048577) })),
    shows: ['protected and bound', BUT, COPY_UNCHECKED],
  },
  {
    name: 'a project started from outside it',
    scope: 'project',
    make: (box) => { fs.copyFileSync(box.config, path.join(box.elsewhere, '.mcp.json')); box.cwd = box.elsewhere; },
    shows: ['carries the binding of the entry for <>', BUT, 'its binding is to the project in <>, and this directory is <>'],
  },
  {
    name: 'a project that moved',
    scope: 'project',
    make: (box) => { box.cwd = path.join(box.root, 'moved'); fs.renameSync(box.project, box.cwd); },
    shows: ['carries the binding of the entry for <>', BUT, 'its binding is to the project in <>, which is not on this machine', '<> protect-mcp binds it.'],
    next: PROTECT_NEXT,
  },
  {
    name: 'a project whose config moved',
    scope: 'project',
    make: (box) => { fs.renameSync(box.config, path.join(box.elsewhere, '.mcp.json')); box.cwd = box.elsewhere; },
    shows: [BUT, 'its binding is to the project in <>, and <> is not on this machine'],
    next: PROTECT_NEXT,
  },
  {
    name: 'a project whose config cannot be read',
    scope: 'project',
    make: (box) => {
      // A link to itself: it is there and cannot be followed.
      fs.renameSync(box.config, path.join(box.elsewhere, '.mcp.json'));
      fs.symlinkSync(box.config, box.config);
      box.cwd = box.elsewhere;
    },
    shows: [BUT, 'its binding is to the project in <>, and <> could not be read (<>)'],
  },
  {
    name: 'a wrapped entry in a config protect-mcp does not rewrite',
    bare: true,
    make: (box) => box.write(path.join(box.project, '.vscode', 'mcp.json'), {
      [SERVER]: { command: WRAPPER, args: ['--server', SERVER, '--client', 'vscode', '--', 'node', box.program] },
    }),
    shows: ['runs through the wrapper from a config protect-mcp does not rewrite, so it is never bound', '<> and the wrapper does not start it'],
  },
  {
    name: 'a wrapper of an earlier version',
    make: inAnotherWrapper('0.20.0'),
    shows: ['protected, but it runs through a wrapper that does not check its binding', "<> protect-mcp re-points it to this version's wrapper"],
    next: PROTECT_NEXT,
  },
  {
    name: 'a wrapper that states no version',
    make: inAnotherWrapper(undefined),
    shows: ['protected, but it runs through a wrapper whose version could not be read', "<> protect-mcp re-points it to this version's wrapper"],
    next: PROTECT_NEXT,
  },
  {
    name: 'a wrapper named without a path, in a config protect-mcp does not rewrite',
    bare: true,
    make: (box) => box.write(path.join(box.project, '.vscode', 'mcp.json'), { [SERVER]: { command: 'secretless-mcp', args: [] } }),
    shows: ['protected, but it runs through a wrapper whose version could not be read', 'protect-mcp does not rewrite this config, so it does not re-point it'],
  },
  {
    name: 'an env that is not an object',
    bare: true,
    make: (box) => box.edit((entry) => { Object.assign(entry, { env: 'none' }); }),
    shows: ['<> not checked: <>'],
    not: 'clean (no secrets in env)',
  },
  { name: 'a config that is not JSON', bare: true, make: (box) => fs.writeFileSync(box.config, '{'), shows: ['not checked: <>'] },
];

/** The labels no case makes, with why. */
const NOT_MADE: Record<string, string> = {
  'this directory could not be resolved (<>)': 'the command ends with an error before it prints a server when its own directory is gone, and no other way to it is known',
  "this build's own version could not be read, so protect-mcp does not re-point it": 'the built tool would have to be changed',
  'program not compared: what its command starts could not be worked out (<>)': 'no config is known to do it; src/mcp/pin-line-failure.test.ts makes it with a check that throws',
  'the secrets it reads were bound by protect-mcp on another machine, or on this one before ~/.secretless-ai was replaced': 'it takes a store several machines read, such as 1Password',
  'and the wrapper starts it with the secrets stored for that binding': 'the same',
  'and the wrapper does not start it': 'the same',
  ...Object.fromEntries(HISTORY.map((label) => [label.text, 'made below, by a start'])),
};

/** Whether the output has a line that is this label, or holds it as one of its parts. */
function shown(label: string, out: string): boolean {
  const text = label.split(VALUE).map((each) => each.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.+');
  const pattern = new RegExp(`(?:^(?:[+?!*] (?:[\\w-]+: )?)?|, |, but |; )${text}`);
  return out.split('\n').map((line) => tidy(line)).some((line) => pattern.test(line));
}

const ofTheSource = [...LABELS, ...DETAILS].map((label) => label.text);

describe('the built CLI prints these states, and what the page gives next does what it says', () => {
  it('every label is made by a case, or said here why not', () => {
    const cases = unique(CASES.flatMap((each) => [...each.shows, ...(each.next?.shows ?? [])]));
    expect(cases.filter((label) => !ofTheSource.includes(label)), 'a label of a case that is not in the source').toEqual([]);
    expect(LABELS.map((label) => label.text).filter((label) => cases.includes(label) === label in NOT_MADE), 'made and not made').toEqual([]);
    expect(Object.keys(NOT_MADE).filter((label) => !ofTheSource.includes(label))).toEqual([]);
  });

  it.each(CASES)('$name', ({ scope, bare, make, shows, not, next }) => {
    const box = sandbox(scope);
    if (!bare) box.protect();
    make(box);
    const { out, err } = box.cli('mcp-status');
    expect(shows.filter((label) => !shown(label, out)), `not in:\n${out}${err}`).toEqual([]);
    if (not !== undefined) expect(shown(not, out), out).toBe(false);
    if (next) {
      for (const args of next.run) {
        const ran = box.cli(...args);
        expect(ran.status, ran.out + ran.err).toBe(0);
      }
      const after = box.cli('mcp-status').out;
      expect(next.shows.filter((label) => !shown(label, after)), `not in:\n${after}`).toEqual([]);
      for (const args of next.run) {
        const named = `npx secretless-ai ${args[0]}`;
        const rows = shows.flatMap((label) => holding(label, PAGE_TEXT));
        expect(rows.some((row) => spansOf(row.says).some((span) => span.startsWith(named))), `a row for these labels names \`${named}\``).toBe(true);
      }
    }
    expect(box.valuePrinted(), 'the value is in nothing printed').toBe(false);
  }, 60_000);

  it('--history prints how the pin of each start compared', () => {
    const box = sandbox();
    const start = (): void => {
      const ran = box.run([WRAPPER, ...box.entry().args]);
      expect(ran.status, ran.err).toBe(0);
    };
    box.protect();
    start();
    fs.rmSync(box.pins);
    start();
    // A program given an argument it is not known to read is not pinned.
    box.edit((entry) => { entry.args.splice(entry.args.indexOf('--') + 1, 2, process.execPath, '-e', '0'); });
    box.protect();
    start();
    const { status, out } = box.cli('mcp-status', '--history');
    expect(status).toBe(0);
    expect(HISTORY.filter((label) => !shown(label.text, out)), out).toEqual([]);
    expect(box.valuePrinted()).toBe(false);
  }, 60_000);

  it('--json is refused, so there is no second form of the states', () => {
    const { status, out } = sandbox().cli('mcp-status', '--json');
    expect(status).toBe(2);
    expect(out).toBe('');
  });
});
