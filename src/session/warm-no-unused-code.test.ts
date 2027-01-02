import * as fs from 'fs';
import * as path from 'path';
import * as ts from 'typescript';
import { describe, expect, it } from 'vitest';

/**
 * No declaration of the three files that make `warm` is left without a use.
 *
 * The rows are not written here. They are read from the source: every
 * top-level declaration of src/session/touchid.ts, src/session/warm.ts and
 * src/commands/session.ts is a row, and a function, constant, type or export
 * added to one of them is a row the day it is added. A top-level statement
 * the collector cannot read as a declaration fails the test, so nothing is
 * passed over for being of a kind nobody thought of.
 *
 * A use is the name as an identifier of the program, outside its own
 * declaration and outside the test files: a call, a reference, an import or a
 * re-export. A comment or a string that holds the name is no use. A
 * declaration that is not exported can be used in its own file only. A
 * declaration only a test uses has no use: the test would be all that keeps
 * it.
 */

const ROOT = path.resolve(__dirname, '..', '..');
const SRC = path.join(ROOT, 'src');
const FILES = ['src/session/touchid.ts', 'src/session/warm.ts', 'src/commands/session.ts'];

interface Declared {
  /** The file it is declared in, from the root of the repository. */
  file: string;
  /** The 1-based line of its name. */
  line: number;
  name: string;
  /** What it is, as `function` or `interface`. */
  kind: string;
  exported: boolean;
  /** Where its name stands in the text of its file. */
  at: number;
}

function parse(file: string, text: string): ts.SourceFile {
  return ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true);
}

function isExported(node: ts.Node): boolean {
  return ts.canHaveModifiers(node)
    && (ts.getModifiers(node) ?? []).some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword);
}

/** Every top-level declaration of the source, and every top-level statement that is none. */
function declarationsOf(file: string, text: string): { declared: Declared[]; unread: string[] } {
  const source = parse(file, text);
  const declared: Declared[] = [];
  const unread: string[] = [];
  const lineOf = (node: ts.Node): number => source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
  const add = (name: ts.Node, kind: string, exported: boolean): void => {
    declared.push({ file, line: lineOf(name), name: name.getText(source), kind, exported, at: name.getStart(source) });
  };
  const kinds: Array<[(node: ts.Node) => boolean, string]> = [
    [ts.isFunctionDeclaration, 'function'],
    [ts.isClassDeclaration, 'class'],
    [ts.isInterfaceDeclaration, 'interface'],
    [ts.isTypeAliasDeclaration, 'type'],
    [ts.isEnumDeclaration, 'enum'],
  ];

  for (const statement of source.statements) {
    // An import declares nothing of this file: what it brings in is another file's row.
    if (ts.isImportDeclaration(statement)) continue;

    const kind = kinds.find(([is]) => is(statement));
    const name = (statement as { name?: ts.Node }).name;
    if (kind && name && ts.isIdentifier(name)) {
      add(name, kind[1], isExported(statement));
      continue;
    }
    if (ts.isVariableStatement(statement)
      && statement.declarationList.declarations.every(declaration => ts.isIdentifier(declaration.name))) {
      for (const declaration of statement.declarationList.declarations) {
        add(declaration.name, 'constant', isExported(statement));
      }
      continue;
    }
    // `export { a, b }` and `export { a } from './x'`: each name is handed on, and is a row.
    if (ts.isExportDeclaration(statement) && statement.exportClause && ts.isNamedExports(statement.exportClause)) {
      for (const element of statement.exportClause.elements) add(element.name, 're-export', true);
      continue;
    }
    unread.push(`${file}:${lineOf(statement)}: ${ts.SyntaxKind[statement.kind]}: ${statement.getText(source).split('\n')[0]}`);
  }
  return { declared, unread };
}

/** Every `.ts` file under src/ that is not a test or a test's support file. */
function programFiles(dir: string = SRC): string[] {
  const found: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) found.push(...programFiles(full));
    else if (/\.tsx?$/.test(entry.name) && !/\.(test|test-support|d)\.tsx?$/.test(entry.name)) found.push(full);
  }
  return found;
}

/** Where `name` stands as an identifier in the source: offsets into its text. */
function identifiers(source: ts.SourceFile, name: string): number[] {
  const at: number[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node) && node.text === name) at.push(node.getStart(source));
    ts.forEachChild(node, visit);
  };
  visit(source);
  return at;
}

/** The uses of a declaration, as `file:line`. */
function usesOf(row: Declared, texts: Map<string, string>): string[] {
  const uses: string[] = [];
  for (const [file, text] of texts) {
    if (!row.exported && file !== row.file) continue;
    if (!text.includes(row.name)) continue;
    const source = parse(file, text);
    for (const at of identifiers(source, row.name)) {
      if (file === row.file && at === row.at) continue;
      uses.push(`${file}:${source.getLineAndCharacterOfPosition(at).line + 1}`);
    }
  }
  return uses;
}

const texts = new Map<string, string>(
  programFiles().map(full => [path.relative(ROOT, full).split(path.sep).join('/'), fs.readFileSync(full, 'utf-8')]),
);
const collected = FILES.map(file => declarationsOf(file, texts.get(file) ?? ''));
const rows = collected.flatMap(one => one.declared);

describe('the files that make `warm` hold no declaration without a use', () => {
  it('reads every top-level statement of the three files as an import or a declaration', () => {
    expect(FILES.filter(file => !texts.has(file))).toEqual([]);
    expect(collected.flatMap(one => one.unread)).toEqual([]);
    // Each file declares something: an empty listing would pass every row below.
    expect(collected.map(one => one.declared.length).every(count => count > 0)).toBe(true);
  });

  it.each(rows.map(row => [`${row.file}:${row.line}`, row.kind, row.name, row] as const))(
    '%s: the %s `%s` has a use outside its declaration',
    (_where, _kind, _name, row) => {
      expect(usesOf(row, texts).length).toBeGreaterThan(0);
    },
  );

  it('finds no use for a declaration nothing calls, and one for a declaration that is called', () => {
    // The collector against a source made for it: the second function is what
    // `ensureTouchIdBinary` was, a wrapper left behind when its caller moved.
    const made = [
      'export function built(): number { return 1; }',
      '/** Calls built(). Once named leftOver in a comment: leftOver. */',
      'export function leftOver(): number { return built(); }',
      'function inner(): string { return "inner"; }',
    ].join('\n');
    const madeTexts = new Map([['made.ts', made], ['other.ts', 'const inner = 1; export const text = "leftOver";']]);
    const { declared, unread } = declarationsOf('made.ts', made);
    expect(unread).toEqual([]);
    const used = Object.fromEntries(declared.map(row => [row.name, usesOf(row, madeTexts)]));
    expect(used).toEqual({ built: ['made.ts:3'], leftOver: [], inner: [] });
    // A statement that declares nothing is named, not passed over.
    expect(declarationsOf('made.ts', 'export default 1;\nconsole.log(2);').unread).toHaveLength(2);
  });
});
