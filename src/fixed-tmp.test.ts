import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as ts from 'typescript';

/**
 * A test writes in the temporary folder it is given, os.tmpdir(), and never in
 * a fixed /tmp: a run that may write only in its own folder refuses that write
 * (EPERM), and the test fails for where it ran. A test whose Unix socket would
 * not fit below a long TMPDIR takes its folder from
 * src/socket-folder.test-support.ts, the one place that may choose /tmp.
 *
 * This file reads every test and test-support file under src/ and fails when
 * one holds /tmp as a folder (the whole of a string), or hands a path below it
 * to `path` or `fs`. A string that only mentions such a path, as a command line
 * a test reads and never runs, is not one of these. A file that must hold one
 * is named in NAMES_TMP with its reason and how many it holds.
 */

const SRC = __dirname;
const REPO_ROOT = path.resolve(SRC, '..');
const HELPER = 'src/socket-folder.test-support.ts';
const THIS_FILE = path.relative(REPO_ROOT, __filename).split(path.sep).join('/');

const NAMES_TMP: Record<string, { strings: number; reason: string }> = {
  [HELPER]: { strings: 2, reason: 'the helper itself: it chooses /tmp when a socket would not fit below os.tmpdir(), and measures it for its error' },
  'src/socket-folder.test.ts': { strings: 2, reason: 'compares the folder the helper chose with /tmp, and makes nothing there' },
  'src/backends/cache.test.ts': { strings: 1, reason: 'the key derivation of src/backends/cache.ts, which ends in this word when no home is set: it is text in a key' },
  'src/backends/factory.test.ts': { strings: 1, reason: 'the same key derivation, to read a cache file: it is text in a key' },
  'src/pr-review-workflow.test.ts': { strings: 1, reason: 'the text it takes out of a workflow script, to put a folder of the test in its place' },
};

/** A folder every program of the machine shares, with or without the slash at its end. */
const SHARED_FOLDER = /^(?:\/private)?(?:\/var)?\/tmp\/?$/;
const BELOW_SHARED_FOLDER = /^(?:\/private)?(?:\/var)?\/tmp\//;

/** Whether `call` is a function of `path` or `fs`, by either's usual name or by its own. */
function takesPath(call: ts.CallExpression): boolean {
  const name = call.expression.getText();
  return /^(?:path|fs|fsp|fs\.promises)\.\w+$/.test(name) || /^(?:mkdtemp|mkdir|writeFile|symlink|copyFile|cp|open)(?:Sync)?$/.test(name);
}

/** The 1-based lines of `source` that hold a fixed /tmp as a folder, or hand a path below it to `path` or `fs`. */
function fixedTmpLines(source: string): number[] {
  if (!source.includes('/tmp')) return [];
  const file = ts.createSourceFile('read.ts', source, ts.ScriptTarget.ES2020, true);
  const lines: number[] = [];
  const visit = (node: ts.Node): void => {
    const text = ts.isStringLiteralLike(node) ? node.text : ts.isTemplateExpression(node) ? node.head.text : undefined;
    if (text !== undefined) {
      const handedOver = ts.isCallExpression(node.parent) && node.parent.arguments.includes(node as ts.Expression) && takesPath(node.parent);
      const built = ts.isTemplateExpression(node) || handedOver;
      if (SHARED_FOLDER.test(text) || (built && BELOW_SHARED_FOLDER.test(text))) {
        lines.push(file.getLineAndCharacterOfPosition(node.getStart()).line + 1);
      }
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
    return /\.test(-support)?\.ts$/.test(entry.name) ? [full] : [];
  });
}

const FOUND = new Map(testFiles(SRC)
  .map((full) => [path.relative(REPO_ROOT, full).split(path.sep).join('/'), full] as const)
  .filter(([name]) => name !== THIS_FILE)
  .map(([name, full]) => [name, fixedTmpLines(fs.readFileSync(full, 'utf-8'))] as const));

describe('a test takes the temporary folder it is given, and never a fixed /tmp', () => {
  it('finds a fixed /tmp in the forms the tests wrote it in, and in the nearest others', () => {
    const fixed = [
      "fs.mkdtempSync(path.join(process.platform === 'win32' ? os.tmpdir() : '/tmp', 'sl-'));",
      "const root = long ? '/tmp' : os.tmpdir();",
      'fs.mkdtempSync("/tmp/sl-");',
      "fs.writeFileSync('/private/tmp/out.txt', text);",
      'const home = `/tmp/sl-${process.pid}`;',
      "mkdirSync('/var/tmp/sl');",
    ].join('\n');
    expect(fixedTmpLines(fixed)).toEqual([1, 2, 3, 4, 5, 6]);
  });

  it('passes the folder a test is given, a comment, and a path that is only text', () => {
    const allowed = [
      "fs.mkdtempSync(path.join(os.tmpdir(), 'sl-'));",
      "// made under '/tmp'",
      "expect(prepareArgv('clean', ['clean', '--path=/tmp/t'])).toBeDefined();",
      "runVault(['scan', '/tmp/myproject']);",
    ].join('\n');
    expect(fixedTmpLines(allowed)).toEqual([]);
  });

  it('reads the test files of src/, the helper among them', () => {
    expect(FOUND.size).toBeGreaterThan(100);
    expect([...FOUND.keys()]).toContain(HELPER);
  });

  it('no test file holds one, but the ones named here with a reason', () => {
    const unnamed = [...FOUND].filter(([name]) => !(name in NAMES_TMP)).flatMap(([name, lines]) => lines.map((line) => `${name}:${line}`));
    expect(
      unnamed,
      'each of these names a fixed /tmp, which a run that may write only in its own folder refuses. Use os.tmpdir(), or, '
      + `for a folder with a Unix socket below it, makeSocketFolder of ${HELPER}`,
    ).toEqual([]);
  });

  it('each file named here still holds as many as its reason covers', () => {
    for (const [name, { reason }] of Object.entries(NAMES_TMP)) expect(reason.length, `${name} is named without a reason`).toBeGreaterThan(20);
    expect(Object.fromEntries(Object.keys(NAMES_TMP).map((name) => [name, FOUND.get(name)?.length ?? 0])))
      .toEqual(Object.fromEntries(Object.entries(NAMES_TMP).map(([name, { strings }]) => [name, strings])));
  });
});
