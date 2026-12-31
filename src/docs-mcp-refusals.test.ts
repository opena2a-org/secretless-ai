import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as ts from 'typescript';
import { afterAll, describe, expect, it } from 'vitest';
import { fencedBlocks } from './docs-pages.test-support';

/**
 * The section "MCP server protection" of docs/commands.md against every case in which the
 * secretless-mcp wrapper (src/mcp-wrapper.ts) exits without starting the server it protects.
 * docs-broker-call-refusals.test.ts does the same for the broker's refusals.
 *
 * A person who meets a refusal sees one line in their AI tool's MCP log. The page must say what
 * the line means and what to run. The cases are not listed here: they are read from the wrapper's
 * source, so a refusal added to it fails this test until the page explains it.
 *
 *   - A refusal is a `process.exit(1)` or `process.exit(EXIT_USAGE)` of the source. Its line is
 *     the first `process.stderr.write` on the way to it, and where the way forks (a `switch`, an
 *     `if`, a function that returns one sentence of several) each branch is a line of its own.
 *   - The stable part of a line is what the source writes as text. A value known only at run
 *     time, such as a server's name or a path, may be anything.
 *   - The page explains a line when a row of a table in the section holds it in a code span of
 *     its first cell, with the stable part to the letter, says what it means in the second cell,
 *     and in the third names every command the wrapper's own lines tell the reader to run
 *     (`cliCommand(...)` in the source).
 *   - A line the source takes whole from an error has no stable part to look for. Such a refusal
 *     is produced for real below, and what the built wrapper printed is looked for instead.
 *
 * The changed-program refusal is produced for real too: a server is protected in a temporary
 * project, its pinned program is changed, and the built wrapper is run. Each line it prints must
 * be a line of the page, and the commands the page gives must show the change and pin again.
 *
 * `--help` and `--version` exit 0 without a server and are no refusal. The exit that hands on
 * the server's own exit code is the one exit that is none either, and it is named below.
 */

const ROOT = path.resolve(__dirname, '..');
const WRAPPER_SOURCE = path.join(ROOT, 'src', 'mcp-wrapper.ts');
const PAGE = 'docs/commands.md';
const SECTION = '## MCP server protection';
const CLI = path.join(ROOT, 'dist', 'cli.js');
const WRAPPER = path.join(ROOT, 'dist', 'mcp-wrapper.js');
/** What every line of the wrapper begins with. The page's table leaves it out. */
const PREFIX = /^secretless-mcp: ?/;
/** The fewest characters of text a line must hold to be looked for on the page. */
const MIN_STABLE = 12;
/** The exit that is no refusal: the wrapper leaves with the exit code of the server it started. */
const SERVERS_OWN_EXIT = 'process.exit(code ?? 1)';

// ---------------------------------------------------------------------------
// The refusals, from the source
// ---------------------------------------------------------------------------

/** A line as the source writes it: text, and `null` where a value is known only at run time. */
type Line = Array<string | null>;

interface Refusal {
  /** The function it is in and the 1-based line of its exit, as `main:407`. */
  where: string;
  /** The source of the block that ends in the exit. */
  block: string;
  /** Each line it can open with. */
  lines: Line[];
  /** The commands its lines tell the reader to run, as `mcp-status`. */
  commands: string[];
}

type FunctionLike = ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression;

const unique = <T>(values: readonly T[]): T[] => [...new Set(values)];

function collect(text: string): { refusals: Refusal[]; otherExits: string[] } {
  const file = ts.createSourceFile('mcp-wrapper.ts', text, ts.ScriptTarget.ES2020, true);
  const calls = (node: ts.Node, name: string): node is ts.CallExpression =>
    ts.isCallExpression(node) && node.expression.getText(file) === name;
  const isFunction = (node: ts.Node): node is FunctionLike =>
    ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node);

  /** The functions the file declares at its top, by name. */
  const functions = new Map<string, FunctionLike>();
  for (const statement of file.statements) {
    if (ts.isFunctionDeclaration(statement) && statement.name) functions.set(statement.name.text, statement);
    if (!ts.isVariableStatement(statement)) continue;
    for (const made of statement.declarationList.declarations) {
      if (ts.isIdentifier(made.name) && made.initializer && isFunction(made.initializer)) functions.set(made.name.text, made.initializer);
    }
  }

  /** What a function returns, each `return` of its own. */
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

  /** The statements of a node that holds a list of them. */
  function statementsOf(node: ts.Node): readonly ts.Statement[] | undefined {
    return ts.isBlock(node) || ts.isSourceFile(node) || ts.isCaseClause(node) || ts.isDefaultClause(node) ? node.statements : undefined;
  }

  /** What a `const` of this name was given, looked for outward from where the name is used. */
  function constOf(name: ts.Identifier): ts.Expression | undefined {
    for (let node: ts.Node = name; node.parent; node = node.parent) {
      const scope = node.parent;
      if (isFunction(scope) && scope.parameters.some((p) => ts.isIdentifier(p.name) && p.name.text === name.text)) return undefined;
      for (const statement of statementsOf(scope) ?? []) {
        if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
        for (const made of statement.declarationList.declarations) {
          if (ts.isIdentifier(made.name) && made.name.text === name.text) return made.initializer;
        }
      }
    }
    return undefined;
  }

  /** Each line an expression can come to. */
  function expand(expr: ts.Expression, seen: ReadonlySet<ts.Node>): Line[] {
    if (ts.isParenthesizedExpression(expr)) return expand(expr.expression, seen);
    if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return [[expr.text]];
    if (ts.isTemplateExpression(expr)) {
      let lines: Line[] = [[expr.head.text]];
      for (const span of expr.templateSpans) {
        const values = expand(span.expression, seen);
        lines = lines.flatMap((line) => values.map((value) => [...line, ...value, span.literal.text]));
      }
      return lines;
    }
    if (ts.isConditionalExpression(expr)) return [...expand(expr.whenTrue, seen), ...expand(expr.whenFalse, seen)];
    if (ts.isIdentifier(expr)) {
      const given = constOf(expr);
      return given && !seen.has(given) ? expand(given, new Set([...seen, given])) : [[null]];
    }
    if (ts.isCallExpression(expr) && ts.isIdentifier(expr.expression)) {
      const fn = functions.get(expr.expression.text);
      if (fn && !seen.has(fn)) {
        const returned = returnsOf(fn).flatMap((value) => expand(value, new Set([...seen, fn])));
        if (returned.length > 0) return returned;
      }
    }
    return [[null]];
  }

  /** Text beside text joined, and one unknown for several in a row. */
  function joined(line: Line): Line {
    const out: Line = [];
    for (const part of line) {
      const last = out[out.length - 1];
      if (part === null) {
        if (out.length === 0 || last !== null) out.push(null);
      } else if (typeof last === 'string') out[out.length - 1] = last + part;
      else out.push(part);
    }
    return out;
  }

  /** What the first statement that writes a line writes, one for each way through it. */
  function firstWrites(statements: readonly ts.Statement[]): ts.Expression[] {
    for (const statement of statements) {
      const found = writesOf(statement);
      if (found.length > 0) return found;
    }
    return [];
  }
  function writesOf(statement: ts.Statement): ts.Expression[] {
    if (ts.isExpressionStatement(statement)) {
      return calls(statement.expression, 'process.stderr.write') ? [statement.expression.arguments[0]] : [];
    }
    if (ts.isBlock(statement)) return firstWrites(statement.statements);
    if (ts.isIfStatement(statement)) {
      return [...writesOf(statement.thenStatement), ...(statement.elseStatement ? writesOf(statement.elseStatement) : [])];
    }
    if (ts.isSwitchStatement(statement)) return statement.caseBlock.clauses.flatMap((clause) => firstWrites(clause.statements));
    if (ts.isForOfStatement(statement) || ts.isForInStatement(statement) || ts.isForStatement(statement) || ts.isWhileStatement(statement)) {
      return writesOf(statement.statement);
    }
    if (ts.isTryStatement(statement)) return firstWrites(statement.tryBlock.statements);
    return [];
  }

  /** Whether a statement leaves the process by itself, outside any function it declares. */
  function exits(node: ts.Node): boolean {
    if (isFunction(node)) return false;
    if (calls(node, 'process.exit')) return true;
    return ts.forEachChild(node, (child) => exits(child) || undefined) === true;
  }

  /** The commands the statements name, in the functions of this file they call too. */
  function commandsIn(statements: readonly ts.Statement[]): string[] {
    const found: string[] = [];
    const seen = new Set<ts.Node>();
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
        if (node.expression.text === 'cliCommand') {
          const arg = node.arguments[0];
          const said = ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg) ? arg.text : ts.isTemplateExpression(arg) ? arg.head.text : '';
          found.push(said.trim());
        }
        const fn = functions.get(node.expression.text);
        if (fn && !seen.has(fn)) {
          seen.add(fn);
          visit(fn);
        }
      }
      ts.forEachChild(node, visit);
    };
    statements.forEach(visit);
    return unique(found);
  }

  /** The name of the function a node is in. */
  function functionOf(node: ts.Node): string {
    for (let at = node.parent; at; at = at.parent) {
      if (ts.isFunctionDeclaration(at) && at.name) return at.name.text;
      if (isFunction(at) && ts.isVariableDeclaration(at.parent) && ts.isIdentifier(at.parent.name)) return at.parent.name.text;
    }
    return 'the file';
  }

  const refusals: Refusal[] = [];
  const otherExits: string[] = [];
  const visit = (node: ts.Node): void => {
    ts.forEachChild(node, visit);
    if (!calls(node, 'process.exit')) return;
    const code = node.arguments.map((arg) => arg.getText(file)).join(', ');
    if (code !== '1' && code !== 'EXIT_USAGE') {
      otherExits.push(`process.exit(${code})`);
      return;
    }
    let statement: ts.Node = node;
    while (statement.parent && !statementsOf(statement.parent)) statement = statement.parent;
    const all = statementsOf(statement.parent) ?? [];
    const before = all.slice(0, all.indexOf(statement as ts.Statement));
    // A statement before it that exits is a refusal of its own, and so is what it printed.
    const own = before.slice(before.reduce((at, each, i) => (exits(each) ? i + 1 : at), 0));
    const line = file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
    refusals.push({
      where: `${functionOf(node)}:${line}`,
      block: statement.parent.getText(file),
      lines: unique(firstWrites(own).flatMap((write) => expand(write, new Set())).map((each) => JSON.stringify(joined(each))))
        .map((each) => JSON.parse(each) as Line),
      commands: commandsIn(own),
    });
  };
  visit(file);
  return { refusals, otherExits };
}

/** A line without the wrapper's name in front and the line break at its end. */
function bare(line: Line): Line {
  const out = [...line];
  if (typeof out[0] === 'string') out[0] = out[0].replace(PREFIX, '');
  const last = out.length - 1;
  if (typeof out[last] === 'string') out[last] = (out[last] as string).replace(/\n$/, '');
  return out;
}

/** The line for a reader of a failure: `<...>` where a value goes. */
const written = (line: Line): string => bare(line).map((part) => part ?? '<...>').join('');

/** What a code span must be to be this line, or null for a line with no stable part. */
function patternOf(line: Line): RegExp | null {
  const parts = bare(line);
  const stable = parts.filter((part): part is string => part !== null).join('').trim();
  if (stable.length < MIN_STABLE) return null;
  const source = parts.map((part) => {
    if (part === null) return '.*?';
    return /^\s*$/.test(part) ? '\\s*' : part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  });
  return new RegExp(`^${source.join('')}$`);
}

/** Whether a refusal has a line the source takes whole from an error. */
const fromAnError = (refusal: Refusal): boolean => refusal.lines.some((line) => patternOf(line) === null);

// ---------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------

interface Row { line: number; cells: string[]; spans: string[] }

/** The section of the page, from its heading to the next of the same level, and the line it begins on. */
function sectionOf(page: string): { text: string; line: number } {
  const start = page.indexOf(`\n${SECTION}\n`);
  if (start === -1) return { text: '', line: 0 };
  const rest = page.slice(start + 1);
  const end = rest.slice(SECTION.length).search(/^## /m);
  return {
    text: end === -1 ? rest : rest.slice(0, SECTION.length + end),
    line: page.slice(0, start + 1).split('\n').length,
  };
}

const spansOf = (text: string): string[] => [...text.matchAll(/`([^`]+)`/g)].map((m) => m[1]);

/** The rows of the section's tables, without the rules under their headings. */
function rowsOf(page: string): Row[] {
  const { text, line } = sectionOf(page);
  return text.split('\n').flatMap((row, i) => {
    if (!row.startsWith('|')) return [];
    const cells = row.split('|').slice(1, -1).map((cell) => cell.trim());
    if (cells.every((cell) => /^:?-+:?$/.test(cell))) return [];
    return [{ line: line + i, cells, spans: spansOf(cells[0] ?? '') }];
  });
}

/** The lines inside the fenced blocks of the section. */
const blockLines = (page: string): string[] => fencedBlocks(sectionOf(page).text).blocks.flatMap((block) => block.body);

/** The code spans of the section, outside its fenced blocks. */
function sectionSpans(page: string): string[] {
  const fenced = new Set(blockLines(page));
  return sectionOf(page).text.split('\n').filter((line) => !fenced.has(line) && !line.startsWith('```')).flatMap(spansOf);
}

/** What is wrong with a row as the explanation of a refusal that names `commands`. */
function rowProblems(row: Row, commands: readonly string[]): string[] {
  const problems: string[] = [];
  if (row.cells.length < 3 || !row.cells[1] || !row.cells[2]) {
    problems.push(`${PAGE}:${row.line} holds the line and does not say both what it means and what resolves it`);
    return problems;
  }
  const named = spansOf(row.cells[2]);
  for (const command of commands) {
    if (!named.some((span) => new RegExp(`\\bsecretless-ai ${command}\\b`).test(span))) {
      problems.push(`${PAGE}:${row.line} does not name \`secretless-ai ${command}\`, which the wrapper tells the reader to run`);
    }
  }
  return problems;
}

/** The rows that hold a line of the source. */
function rowsFor(line: Line, page: string): Row[] {
  const pattern = patternOf(line);
  return pattern === null ? [] : rowsOf(page).filter((row) => row.spans.some((span) => pattern.test(span)));
}

/** Why the page does not explain a refusal: empty when it does. A line with no stable part is not looked for. */
function problemsOf(refusal: Refusal, page: string): string[] {
  return refusal.lines.flatMap((line) => {
    if (patternOf(line) === null) return [];
    const rows = rowsFor(line, page);
    if (rows.length === 0) {
      return [`${PAGE} has no row under "${SECTION}" for the refusal at src/mcp-wrapper.ts ${refusal.where}: ${written(line)}`];
    }
    const each = rows.map((row) => rowProblems(row, refusal.commands));
    return each.some((problems) => problems.length === 0) ? [] : each[0];
  });
}

const SOURCE = fs.readFileSync(WRAPPER_SOURCE, 'utf-8');
const PAGE_TEXT = fs.readFileSync(path.join(ROOT, PAGE), 'utf-8');
const { refusals: REFUSALS, otherExits: OTHER_EXITS } = collect(SOURCE);

// ---------------------------------------------------------------------------
// A protected server in a temporary project
// ---------------------------------------------------------------------------

const SERVER = 'weather';
const SECRET_NAME = 'WEATHER_API_KEY';
const made: string[] = [];

afterAll(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

interface Ran { status: number | null; out: string; err: string }

interface Entry { command: string; args: string[]; env?: Record<string, string> }

/**
 * A home of its own and a project whose `.mcp.json` has one server with one secret, protected by
 * the built CLI. The secret's value is made here, and is in no file of this repository.
 * `scope`: `home` puts the server in the home's `.cursor/mcp.json` instead, a config of the home
 * directory. `command`: the server's command, where it is not `node`.
 */
function protectedProject(options: { scope?: 'project' | 'home'; command?: string } = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-mcp-refusals-')));
  made.push(root);
  const [home, project] = ['home', 'project'].map((name) => path.join(root, name));
  const dataDir = path.join(home, '.secretless-ai');
  for (const dir of [project, dataDir]) fs.mkdirSync(dir, { recursive: true });
  // As `backend set local` leaves it: `local` is the encrypted file.
  const backendConfig = path.join(dataDir, 'config.json');
  fs.writeFileSync(backendConfig, JSON.stringify({ backend: 'local' }));

  const program = path.join(project, 'server.js');
  const startedFile = path.join(root, 'started');
  // The server says that it started, and nothing of what it was given.
  fs.writeFileSync(program, `require('fs').writeFileSync(${JSON.stringify(startedFile)}, 'started');\n`);
  const value = ['planted', crypto.randomBytes(20).toString('hex')].join('');
  const config = options.scope === 'home' ? path.join(home, '.cursor', 'mcp.json') : path.join(project, '.mcp.json');
  fs.mkdirSync(path.dirname(config), { recursive: true });
  fs.writeFileSync(config, JSON.stringify({ mcpServers: { [SERVER]: { command: options.command ?? 'node', args: [program], env: { [SECRET_NAME]: value } } } }));

  let printed = '';
  const run = (file: string, args: string[]): Ran => {
    const res = spawnSync(process.execPath, [file, ...args], {
      cwd: project,
      encoding: 'utf-8',
      timeout: 60_000,
      env: { PATH: process.env.PATH, HOME: home, USER: 'demo', SECRETLESS_OS_KEYCHAIN: 'off', OPENA2A_TELEMETRY: 'off' },
    });
    printed += res.stdout + res.stderr;
    return { status: res.status, out: res.stdout, err: res.stderr };
  };
  const cli = (...args: string[]): Ran => run(CLI, args);

  const protect = cli('protect-mcp');
  expect(protect.status, protect.out + protect.err).toBe(0);
  const read = (): Entry => JSON.parse(fs.readFileSync(config, 'utf-8')).mcpServers[SERVER] as Entry;
  const entry = read();
  expect(entry.command, 'the protected entry starts the built wrapper').toBe(WRAPPER);
  const client = entry.args[entry.args.indexOf('--client') + 1];

  return {
    program,
    backendConfig,
    client,
    cli,
    /** Start the entry as a client does: the wrapper, with the args the config holds now. */
    start: (): Ran => {
      const now = read();
      expect(now.command, 'the entry starts the built wrapper').toBe(WRAPPER);
      return run(WRAPPER, now.args);
    },
    /** The entry as the config holds it now. */
    entry: read,
    /** Change the entry in its config, as an edit by hand does. */
    edit: (change: (entry: Entry) => void): void => {
      const file = JSON.parse(fs.readFileSync(config, 'utf-8'));
      change(file.mcpServers[SERVER]);
      fs.writeFileSync(config, JSON.stringify(file, null, 2));
    },
    /** The encrypted file the `local` backend stores in. */
    storeFile: path.join(dataDir, 'mcp-vault', 'secrets.enc'),
    /** Whether the server ran since this was last asked. */
    started: (): boolean => {
      const ran = fs.existsSync(startedFile);
      fs.rmSync(startedFile, { force: true });
      return ran;
    },
    /** Whether the secret's value is in anything a command printed. */
    valuePrinted: (): boolean => printed.includes(value),
  };
}

/** The lines the wrapper printed on standard error. */
const linesOf = (text: string): string[] => text.split('\n').filter((line) => line !== '');

/**
 * A line of the wrapper as the page can hold it: the pair, the program's path and hash, and the
 * command of the build that printed it are this run's, and stand for any.
 */
const shown = (line: string): string => line
  .replace(/client "[^"]*", server "[^"]*"/, 'client "<client>", server "<server>"')
  .replace(/^(secretless-mcp: {3}(?:pinned|now): ).* sha256:[0-9a-f]{64}$/, '$1<file> sha256:<hash>')
  .replace(/run '.* mcp-pin \S+' to pin/, "run '<command> mcp-pin <client>/<server>' to pin");

/**
 * The refusals this test produces with the built wrapper. `site` is text of the one block of the
 * source that makes the refusal, after the name of its function.
 */
const CHANGED_PROGRAM = 'refuseChanged:';
const UNSUPPORTED_BACKEND = 'err instanceof UnsupportedBackendError';
const PRODUCED = [CHANGED_PROGRAM, UNSUPPORTED_BACKEND];

const madeAt = (site: string): Refusal[] => REFUSALS.filter((refusal) => `${refusal.where}\n${refusal.block}`.includes(site));

describe(`${PAGE} explains every case in which the MCP wrapper does not start a protected server`, () => {
  it('reads refusals from the wrapper source, and rows from the page', () => {
    expect(REFUSALS.length, 'refusals of src/mcp-wrapper.ts').toBeGreaterThan(0);
    expect(rowsOf(PAGE_TEXT).length, `rows of tables under "${SECTION}"`).toBeGreaterThan(0);
    expect(REFUSALS.filter((refusal) => refusal.lines.length === 0).map((refusal) => refusal.where), 'a refusal that prints no line').toEqual([]);
    expect(REFUSALS.flatMap((refusal) => refusal.commands).filter((command) => !/^[a-z][a-z-]*$/.test(command)), 'a command this test cannot read').toEqual([]);
  });

  it('knows every exit of the wrapper: a refusal, or the exit code of the server it started', () => {
    expect(OTHER_EXITS, 'an exit that is neither: say here what it is, or make it a refusal').toEqual([SERVERS_OWN_EXIT]);
  });

  describe('the page has a row for each line a refusal opens with, with what it means and what to run', () => {
    const cases = REFUSALS.flatMap((refusal) =>
      refusal.lines.filter((line) => patternOf(line) !== null).map((line) => ({ refusal, line, name: `${refusal.where}: ${written(line)}` })));

    it.each(cases)('$name', ({ refusal, line }) => {
      expect(problemsOf({ ...refusal, lines: [line] }, PAGE_TEXT)).toEqual([]);
    });

    it.each(cases)('without its row, the page fails for $name', ({ refusal, line }) => {
      const rows = rowsFor(line, PAGE_TEXT).map((row) => row.line);
      expect(rows.length).toBeGreaterThan(0);
      const without = PAGE_TEXT.split('\n').filter((_, i) => !rows.includes(i + 1)).join('\n');
      expect(problemsOf({ ...refusal, lines: [line] }, without)).not.toEqual([]);
    });
  });

  it('names a refusal that is new to the wrapper and has no row', () => {
    const added = [
      'function refuseExample(name: string): never {',
      '  process.stderr.write(`secretless-mcp: The example of ${name} is not the one expected. The server was not started.\\n`);',
      "  process.stderr.write(`secretless-mcp: Run '${cliCommand(\"mcp-status\")}'.\\n`);",
      '  process.exit(1);',
      '}',
    ].join('\n');
    const { refusals } = collect(`${SOURCE}\n${added}\n`);
    expect(refusals).toHaveLength(REFUSALS.length + 1);
    const example = refusals.filter((refusal) => refusal.where.startsWith('refuseExample:'));
    expect(example).toHaveLength(1);
    expect(example[0].commands).toEqual(['mcp-status']);
    expect(problemsOf(example[0], PAGE_TEXT)).toEqual([
      expect.stringContaining('The example of <...> is not the one expected. The server was not started.'),
    ]);
    expect(collect(`${SOURCE}\nprocess.exit(3);\n`).otherExits).toEqual([SERVERS_OWN_EXIT, 'process.exit(3)']);
  });

  it('holds a row to the commands the wrapper names', () => {
    const [refusal] = madeAt(CHANGED_PROGRAM);
    expect(refusal.commands).toEqual(['mcp-pin']);
    const rows = rowsFor(refusal.lines[0], PAGE_TEXT);
    expect(rows).toHaveLength(1);
    const without = PAGE_TEXT.split('\n')
      .map((text, i) => (i + 1 === rows[0].line ? text.split('secretless-ai mcp-pin').join('secretless-ai mcp-status') : text))
      .join('\n');
    expect(problemsOf(refusal, without)).toEqual([expect.stringContaining('does not name `secretless-ai mcp-pin`')]);
  });

  it('produces for real every refusal whose line the source takes whole from an error', () => {
    for (const site of PRODUCED) expect(madeAt(site).map((refusal) => refusal.where), `the one refusal at "${site}"`).toHaveLength(1);
    expect(
      REFUSALS.filter(fromAnError).filter((refusal) => !PRODUCED.some((site) => madeAt(site).includes(refusal))).map((refusal) => refusal.where),
      'a refusal with a line this test cannot look for: produce it below, and compare what is printed with the page',
    ).toEqual([]);
  });

  it('a pinned program that changed: each line the built wrapper prints is on the page, and its commands show the change and pin again', () => {
    const box = protectedProject();
    expect(box.start().status, 'the protected server starts').toBe(0);
    expect(box.started()).toBe(true);

    fs.appendFileSync(box.program, '// changed after it was pinned\n');
    const refused = box.start();
    expect(refused.status).toBe(1);
    expect(refused.out).toBe('');
    expect(box.started(), 'the changed program was not started').toBe(false);

    // The first line is the refusal the source makes in refuseChanged, and the page explains it.
    const [refusal] = madeAt(CHANGED_PROGRAM);
    const printed = linesOf(refused.err);
    expect(printed[0]).toContain(`client "${box.client}", server "${SERVER}"`);
    expect(refusal.lines.map(patternOf).some((pattern) => pattern?.test(printed[0].replace(PREFIX, '')))).toBe(true);
    expect(problemsOf(refusal, PAGE_TEXT)).toEqual([]);

    // Every line, with what changed and what to run, is a line of the page's sample.
    expect(printed).toHaveLength(4);
    const sample = blockLines(PAGE_TEXT).map(shown);
    expect(printed.map(shown).filter((line) => !sample.includes(line)), `printed, and in no sample under "${SECTION}"`).toEqual([]);
    expect(printed[3]).toContain(`mcp-pin ${box.client}/${SERVER}' to pin the program as it is now.`);

    // How to see what changed: the page names mcp-status, which prints the same two lines.
    const heading = 'program changed since it was pinned:';
    expect(sectionSpans(PAGE_TEXT), `"${heading}" in a code span under "${SECTION}"`).toContain(heading);
    const status = box.cli('mcp-status');
    expect(status.status).toBe(0);
    expect(status.out).toContain(heading);
    for (const line of printed.slice(1, 3)) expect(status.out).toContain(line.replace(PREFIX, '').trim());

    // How to pin again: the command of the page's row, for this pair.
    const row = rowsFor(refusal.lines[0], PAGE_TEXT)[0];
    expect(spansOf(row.cells[2])).toContain('npx secretless-ai mcp-pin <client>/<server>');
    expect(box.cli('mcp-pin', `${box.client}/${SERVER}`).status).toBe(0);
    expect(box.start().status).toBe(0);
    expect(box.started(), 'the server starts once its program is pinned again').toBe(true);
    expect(box.valuePrinted()).toBe(false);
  });

  it('a backend this version does not have: the line the built wrapper prints is a row of the page', () => {
    const box = protectedProject();
    const name = 'nosuch';
    fs.writeFileSync(box.backendConfig, JSON.stringify({ backend: name }));
    const refused = box.start();
    expect(refused.status).toBe(1);
    expect(box.started()).toBe(false);

    const printed = linesOf(refused.err).map((line) => line.replace(PREFIX, ''));
    const first = printed[0]
      .replace(`Backend "${name}"`, 'Backend "<name>"')
      .replace(/secretless-ai \d+\.\d+\.\d+(?:-[\w.]*\w)?/, 'secretless-ai <version>');
    const last = printed[printed.length - 1];
    expect(last).toBe('The server was not started.');
    const rows = rowsOf(PAGE_TEXT).filter((row) => row.spans.includes(first));
    expect(rows.map((row) => row.line), `the row under "${SECTION}" for: ${first}`).toHaveLength(1);
    expect(rowProblems(rows[0], [])).toEqual([]);
    expect(spansOf(rows[0].cells[1]), 'the row says how the lines end').toContain(last);

    // The command the wrapper's own lines give is the one the row gives.
    const fix = printed.map((line) => line.match(/^Fix:\s+secretless-ai (.+)$/)).filter((m): m is RegExpMatchArray => m !== null);
    expect(fix).toHaveLength(1);
    expect(spansOf(rows[0].cells[2])).toContain(`npx secretless-ai ${fix[0][1]}`);
    expect(box.valuePrinted()).toBe(false);
  });

  // -------------------------------------------------------------------------
  // What a row says resolves a refusal, held to a run of the built CLI
  // -------------------------------------------------------------------------

  /** A printed line as the first cell of its row writes it. */
  const asRow = (line: string): string => shown(line).replace(PREFIX, '')
    .replace(/ in the \S+ backend([,.])/, ' in the <backend> backend$1')
    .replace(/, which belongs to .*, so no secret was read\./, ', which belongs to <entry>, so no secret was read.')
    .replace(/^Failed to start .*$/, 'Failed to start <program>: <reason>');

  /** The one row of the page for a line the built wrapper printed, which the source makes. */
  const rowHolding = (line: string): Row => {
    const bare = line.replace(PREFIX, '');
    expect(REFUSALS.some((refusal) => refusal.lines.map(patternOf).some((pattern) => pattern?.test(bare))), `a refusal of the source: ${bare}`).toBe(true);
    const rows = rowsOf(PAGE_TEXT).filter((row) => row.spans.includes(asRow(line)));
    expect(rows.map((row) => row.line), `the row under "${SECTION}" for: ${asRow(line)}`).toHaveLength(1);
    return rows[0];
  };

  const UNPROTECT = 'npx secretless-ai mcp-unprotect';
  const PROTECT = 'npx secretless-ai protect-mcp';
  const PROJECT_CONFIG = '.mcp.json';
  const HOME_CONFIG = 'a config in your home directory';

  /** A refused start: nothing ran, and the first line printed. */
  const refusedLine = (box: ReturnType<typeof protectedProject>): string => {
    const refused = box.start();
    expect(refused.status, refused.err).toBe(1);
    expect(box.started(), 'the server was not started').toBe(false);
    return linesOf(refused.err)[0];
  };

  /**
   * A row whose refusal comes of an edit to a protected entry says what \`protect-mcp\` does about
   * it in each kind of config, and the built CLI does that: in a config of the home directory it
   * binds the entry again, and in a project's \`.mcp.json\` it leaves the entry not bound, where
   * \`mcp-unprotect\`, the change made again when \`again\` is set, and \`protect-mcp\` start the server.
   */
  const heldToARun = (change: (entry: Entry) => void, stable: string, again: boolean): void => {
    const inHome = protectedProject({ scope: 'home' });
    inHome.edit(change);
    const row = rowHolding(refusedLine(inHome));
    expect(row.spans[0]).toContain(stable);
    expect(inHome.cli('protect-mcp').status).toBe(0);
    expect(inHome.start().status, 'protect-mcp binds an entry of a home config again').toBe(0);
    expect(inHome.started()).toBe(true);
    expect(row.cells[2], `${PAGE}:${row.line} says where protect-mcp binds the entry again`).toContain(HOME_CONFIG);

    const inProject = protectedProject();
    inProject.edit(change);
    const line = refusedLine(inProject);
    expect(rowHolding(line).line).toBe(row.line);
    const left = inProject.cli('protect-mcp');
    expect(left.status).toBe(0);
    expect(left.out, 'protect-mcp names the entry of a .mcp.json as one it leaves').toContain(`? ${SERVER}: not bound: `);
    expect(refusedLine(inProject), 'protect-mcp alone does not resolve it in a .mcp.json').toBe(line);

    // What the row gives for a project: its values back in env, then protected again.
    const spans = spansOf(row.cells[2]);
    for (const span of [PROTECT, UNPROTECT, PROJECT_CONFIG, 'env']) expect(spans, `${PAGE}:${row.line}, what resolves it`).toContain(span);
    expect(row.cells[2].indexOf(UNPROTECT), 'mcp-unprotect is named for the project entry, after the home one').toBeGreaterThan(row.cells[2].indexOf(PROJECT_CONFIG));
    expect(inProject.cli('mcp-unprotect').status).toBe(0);
    expect(Object.keys(inProject.entry().env ?? {}), 'mcp-unprotect puts the values back in env').toEqual([SECRET_NAME]);
    if (again) inProject.edit(change);
    expect(inProject.cli('protect-mcp').status).toBe(0);
    expect(inProject.start().status).toBe(0);
    expect(inProject.started(), 'the server starts once it is protected again').toBe(true);
    expect(inHome.valuePrinted() || inProject.valuePrinted()).toBe(false);
  };

  /** The entry's args after the \`--\` that ends the wrapper's own. */
  const afterDashes = (entry: Entry): number => entry.args.indexOf('--') + 1;

  it('a changed command: protect-mcp binds it again in a home config and not in a .mcp.json, where the row gives mcp-unprotect first', () => {
    heldToARun((entry) => {
      // Protected: after the wrapper's own args. Restored: the entry's own args.
      entry.args.push('--verbose');
    }, 'The command or arguments in the config entry for', true);
  }, 120_000);

  it('an entry whose binding id was taken out, or is another: the rows say the same of a home config and a .mcp.json', () => {
    heldToARun((entry) => {
      entry.args.splice(entry.args.indexOf('--binding'), 2);
    }, 'is not bound to its stored secrets', false);
    heldToARun((entry) => {
      const at = entry.args.indexOf('--binding') + 1;
      entry.args[at] = [...entry.args[at]].reverse().join('');
    }, 'does not match the one stored for its secrets', false);
  }, 240_000);

  it('a command that cannot be started: the row gives PATH and mcp-unprotect, and limits protect-mcp on an edited entry to a home config', () => {
    const missing = ['no-such-server', crypto.randomBytes(4).toString('hex')].join('-');
    const byFullPath = (entry: Entry): void => {
      if (entry.command === WRAPPER) entry.args[afterDashes(entry)] = process.execPath;
      else entry.command = process.execPath;
    };

    const inHome = protectedProject({ scope: 'home', command: missing });
    const line = refusedLine(inHome);
    expect(line).toContain(`Failed to start ${missing}: `);
    const row = rowHolding(line);
    const spans = spansOf(row.cells[2]);
    for (const span of [PROTECT, UNPROTECT, PROJECT_CONFIG, 'PATH']) expect(spans, `${PAGE}:${row.line}, what resolves it`).toContain(span);
    expect(row.cells[2], `${PAGE}:${row.line} says where protect-mcp binds an edited entry again`).toContain(HOME_CONFIG);
    expect(row.cells[2].indexOf(UNPROTECT), 'mcp-unprotect comes before protect-mcp').toBeLessThan(row.cells[2].indexOf(PROTECT));

    // The full path written in the protected entry: a changed command, bound again in a home config.
    inHome.edit(byFullPath);
    const changed = rowHolding(refusedLine(inHome));
    expect(changed.spans[0]).toContain('The command or arguments in the config entry for');
    expect(spans, 'the row names the row of a changed command').toContain('The command or arguments');
    expect(inHome.cli('protect-mcp').status).toBe(0);
    expect(inHome.start().status).toBe(0);
    expect(inHome.started()).toBe(true);

    // In a .mcp.json protect-mcp leaves that entry, and the row's own steps start the server.
    const inProject = protectedProject({ command: missing });
    expect(rowHolding(refusedLine(inProject)).line).toBe(row.line);
    inProject.edit(byFullPath);
    expect(inProject.cli('protect-mcp').out).toContain(`? ${SERVER}: not bound: `);
    expect(rowHolding(refusedLine(inProject)).line).toBe(changed.line);
    expect(inProject.cli('mcp-unprotect').status).toBe(0);
    expect(inProject.entry().command, 'mcp-unprotect restores the original command').toBe(missing);
    inProject.edit(byFullPath);
    expect(inProject.cli('protect-mcp').status).toBe(0);
    expect(inProject.start().status).toBe(0);
    expect(inProject.started()).toBe(true);
    expect(inHome.valuePrinted() || inProject.valuePrinted()).toBe(false);
  }, 120_000);

  it('no binding in the store read: the row gives backend set, and mcp-unprotect before protect-mcp, which alone does not bring the secrets back', () => {
    const box = protectedProject({ scope: 'home' });
    fs.rmSync(box.storeFile);
    const line = refusedLine(box);
    expect(line).toContain('is stored in the local backend');
    const row = rowHolding(line);
    const spans = spansOf(row.cells[2]);
    const backendSet = 'npx secretless-ai backend set <name>';
    for (const span of ['npx secretless-ai mcp-status', 'Backend:', backendSet, UNPROTECT, PROTECT]) {
      expect(spans, `${PAGE}:${row.line}, what resolves it`).toContain(span);
    }
    expect(row.cells[2].indexOf(UNPROTECT), 'mcp-unprotect comes before protect-mcp').toBeLessThan(row.cells[2].indexOf(PROTECT));
    expect(row.cells[2]).toContain('`protect-mcp` alone does not bring the secrets back');

    // The backend the wrapper read is on the line of mcp-status the row names, and backend set selects one.
    expect(box.cli('mcp-status').out).toContain('Backend: local');
    const set = box.cli('backend', 'set', 'local');
    expect(set.status, set.out + set.err).toBe(0);
    expect(JSON.parse(fs.readFileSync(box.backendConfig, 'utf-8')).backend).toBe('local');

    // protect-mcp alone: the server still does not start, and the line is another row of the page.
    expect(box.cli('protect-mcp').status).toBe(0);
    const still = rowHolding(refusedLine(box));
    expect(still.spans[0]).toContain('No secrets are stored for');
    expect(spansOf(still.cells[2])).toEqual(expect.arrayContaining([UNPROTECT, PROTECT]));

    // The row's two commands, in its order.
    expect(box.cli('mcp-unprotect').status).toBe(0);
    expect(box.cli('protect-mcp').status).toBe(0);
    expect(box.start().status).toBe(0);
    expect(box.started(), 'the server starts once its config is restored and protected again').toBe(true);
    expect(box.valuePrinted()).toBe(false);
  }, 120_000);
});
