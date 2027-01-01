import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as ts from 'typescript';

/**
 * The result of a test does not depend on the name of the folder the
 * repository is checked out in.
 *
 * runsThroughSecretlessWrapper (src/mcp/discover.ts) takes a path ending
 * /mcp-wrapper.js as a wrapper when it is the running build's own or when it
 * holds `secretless`. Run from source, the build's own is src/mcp-wrapper.js.
 * A test that gives protect-mcp, run from source, the path of
 * dist/mcp-wrapper.js in this checkout is therefore right only where the
 * checkout's folder has the word in its name.
 *
 * This file reads every test and test-support file under src/ and fails when
 * one hands that path over as the wrapper to write: as `wrapperPath`, or as
 * the wrapper argument of rewriteConfig or rewriteServerMaps. A test gives
 * thisBuildWrapperPath(), or, when it also starts the built wrapper or CLI,
 * linkedWrapper() of src/mcp/linked-wrapper.test-support.ts. Starting
 * dist/mcp-wrapper.js itself is no part of this.
 */

const SRC = __dirname;
const REPO_ROOT = path.resolve(SRC, '..');
const THIS_FILE = path.basename(__filename);

/** The position of the wrapper argument in the functions that write it into a config. */
const WRAPPER_ARGUMENT: Record<string, number> = Object.assign(Object.create(null), { rewriteConfig: 3, rewriteServerMaps: 3 });

/** The initialisers of the `const`s of a file, by name. */
function constants(file: ts.SourceFile): Map<string, ts.Expression> {
  const found = new Map<string, ts.Expression>();
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) found.set(node.name.text, node.initializer);
    ts.forEachChild(node, visit);
  };
  visit(file);
  return found;
}

/**
 * The path `expr` stands for, read from the source, when it starts at the
 * file's own folder; undefined for any other expression. `names` are the
 * constants of the file, `imported` the names it takes from a test-support
 * file, with their paths.
 */
function checkoutPath(
  expr: ts.Expression, dir: string, names: Map<string, ts.Expression>, imported: Map<string, string>, depth = 0,
): string | undefined {
  if (depth > 20) return undefined;
  const read = (e: ts.Expression): string | undefined => checkoutPath(e, dir, names, imported, depth + 1);
  if (ts.isIdentifier(expr)) {
    if (expr.text === '__dirname') return dir;
    const initializer = names.get(expr.text);
    return initializer ? read(initializer) : imported.get(expr.text);
  }
  if (ts.isCallExpression(expr) && /^(?:path\.)?(?:join|resolve)$/.test(expr.expression.getText())) {
    const [first, ...rest] = expr.arguments;
    const base = first && read(first);
    if (base === undefined || !rest.every(ts.isStringLiteralLike)) return undefined;
    return path.join(base, ...rest.map((part) => (part as ts.StringLiteralLike).text));
  }
  return undefined;
}

const BUILT_WRAPPER = path.join(REPO_ROOT, 'dist', 'mcp-wrapper.js');

/** The 1-based lines of `source`, a file in `dir`, that hand over dist/mcp-wrapper.js as the wrapper to write. */
function handedOverLines(source: string, dir: string, imported = new Map<string, string>()): number[] {
  const file = ts.createSourceFile('read.ts', source, ts.ScriptTarget.ES2020, true);
  const names = constants(file);
  const lines: number[] = [];
  const check = (expr: ts.Expression | undefined, at: ts.Node): void => {
    if (expr && checkoutPath(expr, dir, names, imported) === BUILT_WRAPPER) lines.push(file.getLineAndCharacterOfPosition(at.getStart()).line + 1);
  };
  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAssignment(node) && node.name.getText() === 'wrapperPath') check(node.initializer, node);
    else if (ts.isShorthandPropertyAssignment(node) && node.name.text === 'wrapperPath') check(node.name, node);
    else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken && /(?:^|\.)wrapperPath$/.test(node.left.getText())) check(node.right, node);
    else if (ts.isCallExpression(node)) {
      const name = node.expression.getText().split('.').pop() ?? '';
      if (name in WRAPPER_ARGUMENT) check(node.arguments[WRAPPER_ARGUMENT[name]], node);
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return lines;
}

function testFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return testFiles(full);
    return /\.test(-support)?\.ts$/.test(entry.name) && entry.name !== THIS_FILE ? [full] : [];
  });
}

const FILES = testFiles(SRC).map((full) => ({ full, source: fs.readFileSync(full, 'utf-8') }));

/** The paths the test-support files export under a name, as WRAPPER_JS of binding-homes.test-support.ts. */
const EXPORTED = new Map<string, string>();
for (const { full, source } of FILES.filter((f) => f.full.endsWith('.test-support.ts'))) {
  if (!source.includes('mcp-wrapper.js')) continue;
  const names = constants(ts.createSourceFile('read.ts', source, ts.ScriptTarget.ES2020, true));
  for (const [name, initializer] of names) {
    const at = checkoutPath(initializer, path.dirname(full), names, new Map());
    if (at !== undefined) EXPORTED.set(name, at);
  }
}

describe('a test does not depend on the name of the checkout\'s folder', () => {
  const inMcp = path.join(SRC, 'mcp');

  it('finds the built wrapper handed to protect-mcp in the forms the tests wrote it in', () => {
    const old = [
      "const WRAPPER_JS = path.resolve(__dirname, '..', '..', 'dist', 'mcp-wrapper.js');",
      'const WRAPPER_PATH = WRAPPER_JS;',
      'const protect = () => protectMcp({ projectDir: project, wrapperPath: WRAPPER_PATH });',
      "const ROOT = path.resolve(__dirname, '..', '..');",
      "fixture.wrapperPath = path.join(ROOT, 'dist', 'mcp-wrapper.js');",
      "rewriteConfig(file, 'cursor', secrets, WRAPPER_JS, backupDir);",
      'const wrapperPath = WRAPPER_JS;',
      'protectMcp({ projectDir, wrapperPath });',
      'protectMcp({ wrapperPath: SHARED });',
    ].join('\n');
    expect(handedOverLines(old, inMcp, new Map([['SHARED', BUILT_WRAPPER]]))).toEqual([3, 5, 6, 8, 9]);
  });

  it('passes the forms that hold in any folder, and a start of the built wrapper', () => {
    const allowed = [
      "const WRAPPER_JS = path.resolve(__dirname, '..', '..', 'dist', 'mcp-wrapper.js');",
      'spawnSync(process.execPath, [WRAPPER_JS, ...args]);',
      'protectMcp({ projectDir, wrapperPath: thisBuildWrapperPath() });',
      'const WRAPPER_PATH = linkedWrapper();',
      'protectMcp({ projectDir, wrapperPath: WRAPPER_PATH });',
      "protectMcp({ projectDir, wrapperPath: path.join(scratch, 'dist', 'mcp-wrapper.js') });",
      "protectMcp({ projectDir, wrapperPath: '/usr/local/bin/secretless-mcp' });",
    ].join('\n');
    expect(handedOverLines(allowed, inMcp)).toEqual([]);
  });

  it('reads the test files of src/, and some of them name a wrapper to write', () => {
    expect(FILES.length).toBeGreaterThan(100);
    expect(FILES.filter(({ source }) => source.includes('wrapperPath: WRAPPER_PATH')).length).toBeGreaterThan(5);
    expect(EXPORTED.get('WRAPPER_JS')).toBe(BUILT_WRAPPER);
  });

  it('no test file hands dist/mcp-wrapper.js of this checkout to protect-mcp as the wrapper to write', () => {
    const found = FILES.flatMap(({ full, source }) =>
      (/wrapperPath|rewriteConfig|rewriteServerMaps/.test(source) ? handedOverLines(source, path.dirname(full), EXPORTED) : [])
        .map((line) => `${path.relative(REPO_ROOT, full).split(path.sep).join('/')}:${line}`));
    expect(
      found,
      'each of these is right only where the checkout\'s folder holds the word `secretless`. Give thisBuildWrapperPath() of '
      + 'src/mcp/discover.ts, or, in a file that also starts the built wrapper or CLI, linkedWrapper() of src/mcp/linked-wrapper.test-support.ts',
    ).toEqual([]);
  });
});
