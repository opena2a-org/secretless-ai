import { beforeAll, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as ts from 'typescript';
import { fencedBlocks } from './docs-pages.test-support';
import { CREDENTIAL_PATTERNS } from './patterns';
import { AUTOMATED_RUN_VARIABLES } from './telemetry-gate';

/**
 * docs/environment-variables.md names every environment variable the source
 * reads.
 *
 * The page says it lists every one, and nothing held it to that: a variable
 * added to the code left the page incomplete without a failure.
 *
 * The source is what the build compiles, so tsconfig.json decides what is test
 * code. The reads are found through the type checker and not by a search for
 * `process.env.`, because much of the source reads a variable from a parameter
 * (`telemetrySettingFile(env)` reads `env.XDG_CONFIG_HOME`). An expression is
 * the environment when its type is `NodeJS.ProcessEnv`, or when the
 * environment, or a copy of it (`{ ...process.env }`), was assigned, passed or
 * returned to it.
 *
 * Every use of the environment is one of these:
 *   - a read of a name the checker knows: `env.NAME`, `env['NAME']`,
 *     `'NAME' in env`, `const { NAME } = env`, `env[CONSTANT]`, and `env[name]`
 *     where `name` runs over a read-only list of literals. The page must hold
 *     each name as a code span of its own (`NAME`);
 *   - a read of a computed name, which must be in COMPUTED_READS with the names
 *     it stands for, and those are held to the page the same way;
 *   - a use of the environment as a whole that is not followed further, such as
 *     `Object.keys(env)`, which must be in WHOLE_USES with a reason;
 *   - the `env` of a child process. What that program reads is its own, and the
 *     page says so. A write or a `delete` is not a read.
 * No variable is excused from the page: a name the page lacks is added to it.
 *
 * Not looked at: the scripts src/init.ts writes, which are text here, and what
 * a dependency reads. That the page names a variable no code reads is not
 * checked either.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGE = 'docs/environment-variables.md';

interface Use {
  kind: 'name' | 'computed' | 'whole';
  /** Path from the root of the repository. */
  file: string;
  line: number;
  /** The named function or class the use is in, or `(module)`. */
  within: string;
  /** The source of the use, on one line. */
  text: string;
  /** The variables read; empty unless `kind` is `name`. */
  names: string[];
}

/** The calls of a list whose callback gets one element of it as its first argument. */
const ELEMENT_CALLBACKS = new Set(['every', 'filter', 'find', 'flatMap', 'forEach', 'map', 'some']);

/** Every use of the environment in the files of `program` that `isSource` accepts. */
function environmentUses(program: ts.Program, root: string, isSource: (file: string) => boolean): Use[] {
  const checker = program.getTypeChecker();
  const files = program.getSourceFiles().filter(f => !f.isDeclarationFile && isSource(f.fileName));
  const sources = new Set(files);
  /** Variables, parameters and properties the environment was put in. */
  const carriers = new Set<ts.Symbol>();
  /** Functions that return it. */
  const returning = new Set<ts.Node>();

  const nodes: ts.Node[] = [];
  const visit = (node: ts.Node): void => {
    nodes.push(node);
    ts.forEachChild(node, visit);
  };
  files.forEach(visit);

  const bare = (e: ts.Node): ts.Node => {
    let node = e;
    while (
      ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node)
      || ts.isSatisfiesExpression(node) || ts.isTypeAssertionExpression(node)
    ) node = node.expression;
    return node;
  };
  const typeNamed = (type: ts.Type, name: string): boolean =>
    type.isUnion() ? type.types.some(t => typeNamed(t, name)) : type.getSymbol()?.name === name;
  const symbolOf = (node: ts.Node): ts.Symbol | undefined => {
    const symbol = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node
      ? checker.getShorthandAssignmentValueSymbol(node.parent)
      : checker.getSymbolAtLocation(node);
    return symbol && symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol;
  };
  const inSource = (symbol: ts.Symbol | undefined): boolean =>
    (symbol?.declarations ?? []).some(d => sources.has(d.getSourceFile()));

  /** The symbol a variable, `a.name` or `a['name']` refers to. */
  const referredTo = (node: ts.Node): ts.Symbol | undefined => symbolOf(
    ts.isPropertyAccessExpression(node) ? node.name
      : ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression) ? node.argumentExpression : node);

  /** Whether an expression is the environment or a copy of it. */
  const isEnvironment = (e: ts.Node): boolean => {
    const node = bare(e);
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken.kind;
      if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken) {
        return isEnvironment(node.left) || isEnvironment(node.right);
      }
      return op === ts.SyntaxKind.AmpersandAmpersandToken && isEnvironment(node.right);
    }
    if (ts.isConditionalExpression(node)) return isEnvironment(node.whenTrue) || isEnvironment(node.whenFalse);
    if (ts.isAwaitExpression(node)) return isEnvironment(node.expression);
    if (ts.isObjectLiteralExpression(node)) {
      return node.properties.some(p => ts.isSpreadAssignment(p) && isEnvironment(p.expression));
    }
    if (!ts.isIdentifier(node) && !ts.isPropertyAccessExpression(node) && !ts.isElementAccessExpression(node)
      && !ts.isCallExpression(node)) return false;
    if (typeNamed(checker.getTypeAtLocation(node), 'ProcessEnv')) return true;
    if (ts.isCallExpression(node)) {
      const declaration = checker.getResolvedSignature(node)?.getDeclaration();
      return declaration !== undefined && returning.has(declaration);
    }
    // `(process as any).env` has no type to go by.
    if ((ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) && propertyName(node) === 'env'
      && typeNamed(checker.getTypeAtLocation(bare(node.expression)), 'Process')) return true;
    const symbol = referredTo(node);
    return symbol !== undefined && (carriers.has(symbol) || (symbol.declarations ?? []).some(d => ts.isGetAccessor(d) && returning.has(d)));
  };
  const propertyName = (node: ts.PropertyAccessExpression | ts.ElementAccessExpression): string | undefined =>
    ts.isPropertyAccessExpression(node) ? node.name.text
      : ts.isStringLiteralLike(node.argumentExpression) ? node.argumentExpression.text : undefined;

  /** The parameter a call gives its argument to, when the function's body is in the source. */
  const parameterOf = (call: ts.CallExpression | ts.NewExpression, arg: ts.Node): ts.ParameterDeclaration | undefined => {
    const declaration = checker.getResolvedSignature(call)?.getDeclaration() as ts.SignatureDeclaration | undefined;
    const body = declaration && (declaration as ts.FunctionLikeDeclaration).body;
    if (!declaration || !body || !sources.has(declaration.getSourceFile())) return undefined;
    const args: readonly ts.Node[] = call.arguments ?? [];
    const at = args.indexOf(arg);
    // After a spread argument the position no longer tells the parameter.
    if (args.slice(0, at).some(ts.isSpreadElement)) return undefined;
    const parameter = declaration.parameters[at];
    return parameter && !parameter.dotDotDotToken ? parameter : undefined;
  };
  /** The property of the expected type an object literal's property is assigned to. */
  const expectedProperty = (property: ts.PropertyAssignment | ts.ShorthandPropertyAssignment): ts.Symbol | undefined => {
    const expected = checker.getContextualType(property.parent);
    return expected && checker.getPropertyOfType(checker.getNonNullableType(expected), property.name.getText());
  };
  /**
   * The function whose result `node` is, when its calls are resolved to it. A
   * callback is called through the type of the parameter that takes it, so what
   * it returns is not followed.
   */
  const returnedBy = (node: ts.Node): ts.Node | undefined => {
    const fn = ts.isArrowFunction(node) ? node : ts.findAncestor(node.parent, ts.isFunctionLike);
    if (!fn || !(ts.isArrowFunction(fn) || ts.isFunctionExpression(fn))) return fn;
    return ts.isVariableDeclaration(fn.parent) && !fn.parent.type ? fn : undefined;
  };

  /** Records where the environment goes from `node`; true when that is new. */
  const carry = (node: ts.Node): boolean => {
    const before = carriers.size + returning.size;
    const add = (symbol: ts.Symbol | undefined): void => { if (symbol && inSource(symbol)) carriers.add(symbol); };
    const bind = (name: ts.BindingName): void => {
      if (ts.isIdentifier(name)) add(symbolOf(name));
      else name.elements.forEach(el => { if (ts.isBindingElement(el) && el.dotDotDotToken) bind(el.name); });
    };
    if (ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node)) {
      if (node.initializer && isEnvironment(node.initializer)) bind(node.name);
    } else if (ts.isPropertyDeclaration(node)) {
      if (node.initializer && isEnvironment(node.initializer)) add(symbolOf(node.name));
    } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      if (isEnvironment(node.right)) add(referredTo(bare(node.left)));
    } else if (ts.isPropertyAssignment(node) ? isEnvironment(node.initializer)
      : ts.isShorthandPropertyAssignment(node) && isEnvironment(node.name)) {
      add(expectedProperty(node as ts.PropertyAssignment | ts.ShorthandPropertyAssignment));
    } else if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      for (const arg of node.arguments ?? []) {
        const parameter = isEnvironment(arg) ? parameterOf(node, arg) : undefined;
        if (parameter) bind(parameter.name);
      }
    } else if (ts.isReturnStatement(node) && node.expression && isEnvironment(node.expression)) {
      const fn = returnedBy(node);
      if (fn) returning.add(fn);
    } else if (ts.isArrowFunction(node) && !ts.isBlock(node.body) && isEnvironment(node.body)) {
      const fn = returnedBy(node);
      if (fn) returning.add(fn);
    }
    return carriers.size + returning.size > before;
  };
  // An environment passed on by a function further down the list is carried on the next pass.
  for (let grew = true; grew;) {
    grew = false;
    for (const node of nodes) if (carry(node)) grew = true;
  }

  /** The names a literal type stands for: one, or each of a union. */
  const literalNames = (type: ts.Type): string[] | undefined => {
    const parts = type.isUnion() ? type.types : [type];
    return parts.length > 0 && parts.every(t => t.isStringLiteral())
      ? parts.map(t => (t as ts.StringLiteralType).value) : undefined;
  };
  /** The names of a list no code can add to: an array literal in place, or a constant with a read-only type. */
  const listNames = (e: ts.Node): string[] | undefined => {
    const node = bare(e);
    if (ts.isArrayLiteralExpression(node)) {
      const names = node.elements.map(el => ts.isSpreadElement(el) ? listNames(el.expression) : literalNames(checker.getTypeAtLocation(el)));
      return names.every(n => n !== undefined) ? names.flat() as string[] : undefined;
    }
    const type = checker.getTypeAtLocation(node);
    if (!ts.isIdentifier(node) || !(checker.isArrayType(type) || checker.isTupleType(type))) return undefined;
    const target = (type as ts.TypeReference).target;
    if (type.getSymbol()?.name !== 'ReadonlyArray' && !(target as ts.TupleType).readonly) return undefined;
    const declaration = symbolOf(node)?.valueDeclaration;
    return declaration && ts.isVariableDeclaration(declaration) && declaration.initializer
      && ts.getCombinedNodeFlags(declaration) & ts.NodeFlags.Const
      ? listNames(declaration.initializer) : undefined;
  };
  /** The names a key stands for, or undefined when the source does not say. */
  const keyNames = (key: ts.Node): string[] | undefined => {
    const literal = literalNames(checker.getTypeAtLocation(key));
    if (literal) return literal;
    const declaration = ts.isIdentifier(bare(key)) ? symbolOf(bare(key))?.valueDeclaration : undefined;
    if (!declaration) return undefined;
    if (ts.isVariableDeclaration(declaration) && ts.isForOfStatement(declaration.parent.parent)
      && ts.getCombinedNodeFlags(declaration) & ts.NodeFlags.Const) {
      return listNames(declaration.parent.parent.expression);
    }
    if (ts.isParameter(declaration) && ts.isFunctionLike(declaration.parent) && declaration.parent.parameters[0] === declaration) {
      const call = declaration.parent.parent;
      if (ts.isCallExpression(call) && call.arguments[0] === declaration.parent
        && ts.isPropertyAccessExpression(call.expression) && ELEMENT_CALLBACKS.has(call.expression.name.text)) {
        return listNames(call.expression.expression);
      }
    }
    return undefined;
  };

  const uses: Use[] = [];
  const report = (node: ts.Node, kind: Use['kind'], names: string[] = []): void => {
    const file = node.getSourceFile();
    let within = '(module)';
    for (let at = node.parent; at; at = at.parent) {
      const name = ts.isFunctionLike(at) || ts.isClassLike(at) ? at.name ?? (ts.isVariableDeclaration(at.parent) ? at.parent.name : undefined) : undefined;
      if (name) { within = name.getText(); break; }
    }
    uses.push({
      kind, names, within,
      file: path.relative(root, file.fileName).split(path.sep).join('/'),
      line: file.getLineAndCharacterOfPosition(node.getStart()).line + 1,
      text: node.getText().replace(/\s+/g, ' '),
    });
  };
  const reportKey = (node: ts.Node, key: ts.Node): void => {
    const names = keyNames(key);
    if (names) report(node, 'name', names);
    else report(node, 'computed');
  };
  /** An access that sets or deletes the variable and does not read it. */
  const isWrite = (node: ts.Node): boolean => {
    let at = node;
    while (bare(at.parent) === bare(node)) at = at.parent;
    return ts.isDeleteExpression(at.parent)
      || (ts.isBinaryExpression(at.parent) && at.parent.left === at && at.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken);
  };
  /** The names a destructuring takes; one with a computed key is a computed read. */
  const reportPattern = (pattern: ts.ObjectBindingPattern): void => {
    for (const el of pattern.elements) {
      if (el.dotDotDotToken) {
        const rest = symbolOf(el.name);
        if (!rest || !carriers.has(rest)) report(el, 'whole');
        continue;
      }
      const key = el.propertyName ?? el.name;
      if (ts.isComputedPropertyName(key)) reportKey(el, key.expression);
      else report(el, 'name', [ts.isStringLiteralLike(key) ? key.text : key.getText()]);
    }
  };
  /** Whether the environment, used as a whole at `node`, is followed from there or goes to a child process. */
  const isFollowed = (node: ts.Node): boolean => {
    const { parent } = node;
    const carried = (symbol: ts.Symbol | undefined): boolean => symbol !== undefined && carriers.has(symbol);
    if (ts.isVariableDeclaration(parent) || ts.isParameter(parent) || ts.isBindingElement(parent)) {
      return parent.initializer === node && (ts.isObjectBindingPattern(parent.name) || carried(symbolOf(parent.name)));
    }
    if (ts.isPropertyDeclaration(parent)) return carried(symbolOf(parent.name));
    if (ts.isBinaryExpression(parent) && parent.right === node && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      return carried(referredTo(bare(parent.left)));
    }
    if (ts.isPropertyAssignment(parent) || ts.isShorthandPropertyAssignment(parent)) {
      const property = expectedProperty(parent);
      const toChild = property?.name === 'env'
        && (property.declarations ?? []).some(d => /[\\/]@types[\\/]node[\\/]child_process\.d\.ts$/.test(d.getSourceFile().fileName));
      return toChild || carried(property);
    }
    if (ts.isCallExpression(parent) || ts.isNewExpression(parent)) return parameterOf(parent, node) !== undefined;
    return (ts.isReturnStatement(parent) || ts.isArrowFunction(parent)) && returnedBy(parent) !== undefined;
  };

  for (const node of nodes) {
    // A destructured parameter or variable of the environment's type or value.
    if ((ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node)) && ts.isObjectBindingPattern(node.name)) {
      const from = ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)
        ? checker.getPropertyOfType(checker.getTypeAtLocation(node.parent), (node.propertyName ?? node.name).getText()) : undefined;
      const declared = !ts.isBindingElement(node) && node.type ? checker.getTypeFromTypeNode(node.type)
        : from && checker.getTypeOfSymbolAtLocation(from, node);
      const passed = ts.isParameter(node) && nodes.some(call =>
        (ts.isCallExpression(call) || ts.isNewExpression(call))
        && (call.arguments ?? []).some(arg => isEnvironment(arg) && parameterOf(call, arg) === node));
      if ((node.initializer && isEnvironment(node.initializer)) || (declared && typeNamed(declared, 'ProcessEnv')) || passed) {
        reportPattern(node.name);
      }
    }
    if (!node.parent || !isExpressionUse(node) || !isEnvironment(node)) continue;
    const { parent } = node;
    // The target of an assignment: what is put there is reported.
    if (ts.isBinaryExpression(parent) && parent.left === node && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) continue;
    // Part of a larger expression that is itself the environment: the larger one is reported.
    if (ts.isSpreadAssignment(parent) || (ts.isExpression(parent) && isEnvironment(parent) && !ts.isCallExpression(parent)
      && !(ts.isConditionalExpression(parent) && parent.condition === node))) continue;
    if (ts.isPropertyAccessExpression(parent)) {
      const member = checker.getSymbolAtLocation(parent.name);
      const inherited = member !== undefined && (member.declarations ?? []).some(d => ts.isInterfaceDeclaration(d.parent) && d.parent.name.text === 'Object');
      if (inherited) report(parent, 'whole');
      else if (!isWrite(parent)) report(parent, 'name', [parent.name.text]);
    } else if (ts.isElementAccessExpression(parent) && parent.expression === node) {
      if (!isWrite(parent)) reportKey(parent, parent.argumentExpression);
    } else if (ts.isBinaryExpression(parent) && parent.right === node && parent.operatorToken.kind === ts.SyntaxKind.InKeyword) {
      reportKey(parent, parent.left);
    } else if (!isFollowed(node)) {
      report(parent, 'whole');
    }
  }
  return uses;
}

/** An expression that is used, and not a name being declared or the name half of an access. */
function isExpressionUse(node: ts.Node): boolean {
  if (!ts.isExpression(node)) return false;
  if (!ts.isIdentifier(node)) return true;
  const { parent } = node;
  if (ts.isShorthandPropertyAssignment(parent)) return parent.name === node;
  if (ts.isPropertyAccessExpression(parent)) return parent.expression === node;
  if (ts.isBindingElement(parent)) return parent.initializer === node;
  if (ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent) || ts.isImportClause(parent)) return false;
  return !ts.isTypeNode(parent) && !ts.isQualifiedName(parent) && (parent as { name?: ts.Node }).name !== node;
}

/** The names the page gives a code span of their own, outside a fence. */
function pageNames(page: string): Set<string> {
  const { lines, blocks } = fencedBlocks(page);
  for (const block of blocks) lines.fill('', block.start, block.start + block.body.length + 2);
  return new Set([...lines.join('\n').matchAll(/`([^`\n]+)`/g)].map(m => m[1]));
}

/** A read of a computed name, by the function it is in and its source. */
interface ComputedRead {
  in: string;
  read: string;
  /** How often the function holds that read. */
  times: number;
  /** The names it stands for, or, where the user chooses the name, what the page's "Names you choose" calls the command. */
  names: readonly string[] | { chosenFor: string };
}

/** The variables of the credential patterns: `verify`, `doctor` and `init` look for each. */
const API_KEY_NAMES: readonly string[] = [...new Set(CREDENTIAL_PATTERNS.map(p => p.envPrefix))];

const COMPUTED_READS: readonly ComputedRead[] = [
  { in: 'src/verify.ts verify', read: 'process.env[envVar]', times: 2, names: API_KEY_NAMES },
  { in: 'src/doctor.ts doctor', read: 'env[v]', times: 3, names: API_KEY_NAMES },
  { in: 'src/doctor.ts quickDiagnosis', read: 'env[v]', times: 2, names: API_KEY_NAMES },
  { in: 'src/doctor.ts fixWindowsProfiles', read: 'env[varName]', times: 1, names: API_KEY_NAMES },
  { in: 'src/setup.ts inEnvironment', read: 'env[name]', times: 2, names: { chosenFor: 'setup' } },
  { in: 'src/vault-core.ts vaultRegister', read: 'process.env[options.envVar]', times: 1, names: { chosenFor: 'vault register' } },
  { in: 'src/vault-core.ts vaultRotate', read: 'process.env[options.envVar]', times: 1, names: { chosenFor: 'vault rotate' } },
  { in: 'src/broker/resolver.ts resolve', read: 'process.env[credentialName]', times: 1, names: { chosenFor: 'broker start' } },
  { in: 'src/phantom/resolver.ts resolveFromEnv', read: 'process.env[ref.path]', times: 1, names: { chosenFor: 'resolveRef' } },
];

/** A use of the environment as a whole, with what becomes of it. */
interface WholeUse { in: string; use: string; reason: string }

const WHOLE_USES: readonly WholeUse[] = [
  {
    in: 'src/git-credential-files.ts readHelperSettings',
    use: "run(['config', '--show-origin', '--null', '--get-regexp', '^credential\\\\..*helper$'], env, home)",
    reason: 'The environment of the `git config` child process.',
  },
  {
    in: 'src/run.ts withoutUnrequested',
    use: 'Object.keys(copy)',
    reason: 'Compares the names with those of stored secrets, which the user chose; the page says so for `run --only`.',
  },
  {
    in: 'src/mcp/program.ts readEnv',
    use: "env: { ...read.context.env, PATH: given.slice('PATH='.length) }",
    reason: 'A copy with the `PATH` an `env` command in a server\'s config gives the command after it: where that command is looked for. No other variable of it is read.',
  },
];

/** One line for each variable the page lacks and each use the lists do not hold, or hold and the source does not. */
function problems(uses: Use[], page: string, computed: readonly ComputedRead[], whole: readonly WholeUse[]): string[] {
  const found: string[] = [];
  const reads = new Map<string, Set<string>>();
  const read = (name: string, use: Use): void => {
    reads.set(name, (reads.get(name) ?? new Set()).add(`${use.file}:${use.line}`));
  };
  for (const use of uses) for (const name of use.names) read(name, use);

  const chosen = page.split(/^## /m).find(section => section.startsWith('Names you choose\n')) ?? '';
  const seen = new Set<unknown>();
  for (const use of uses.filter(u => u.kind === 'computed')) {
    const entry = computed.find(e => e.in === `${use.file} ${use.within}` && e.read === use.text);
    if (!entry) {
      found.push(`${use.file}:${use.line}: \`${use.text}\` in ${use.within} reads a computed name, and COMPUTED_READS does not hold it`);
      continue;
    }
    if (!('chosenFor' in entry.names)) for (const name of entry.names) read(name, use);
    if (seen.has(entry)) continue;
    seen.add(entry);
    const times = uses.filter(u => u.kind === 'computed' && u.file === use.file && u.within === use.within && u.text === use.text);
    if (times.length !== entry.times) {
      found.push(`COMPUTED_READS: \`${entry.read}\` is in ${entry.in} ${times.length} time(s), on line ${times.map(u => u.line).join(', ')}, and the list says ${entry.times}`);
    }
    if ('chosenFor' in entry.names && !pageNames(chosen).has(entry.names.chosenFor)) {
      found.push(`${use.file}:${use.line}: \`${use.text}\` reads a name the user chooses, and "Names you choose" in ${PAGE} does not name \`${entry.names.chosenFor}\``);
    }
  }
  for (const use of uses.filter(u => u.kind === 'whole')) {
    const entry = whole.find(e => e.in === `${use.file} ${use.within}` && e.use === use.text);
    if (entry) seen.add(entry);
    else found.push(`${use.file}:${use.line}: \`${use.text}\` in ${use.within} uses the environment as a whole, and WHOLE_USES does not hold it`);
  }
  for (const entry of computed) if (!seen.has(entry)) found.push(`COMPUTED_READS: \`${entry.read}\` is no longer in ${entry.in}`);
  for (const entry of whole) if (!seen.has(entry)) found.push(`WHOLE_USES: \`${entry.use}\` is no longer in ${entry.in}`);

  const named = pageNames(page);
  for (const [name, places] of reads) {
    if (!named.has(name)) found.push(`${name} is read at ${[...places].join(', ')}, and ${PAGE} does not name it`);
  }
  return found;
}

const { config } = ts.readConfigFile(path.join(REPO_ROOT, 'tsconfig.json'), ts.sys.readFile);
const build = ts.parseJsonConfigFileContent(config, ts.sys, REPO_ROOT);

/** The uses in one source text, compiled as src/sample.ts with the options of the build. */
const parsedFiles = new Map<string, ts.SourceFile | undefined>();
function usesIn(source: string): Use[] {
  const sample = path.join(REPO_ROOT, 'src', 'sample.ts');
  const host = ts.createCompilerHost(build.options);
  const { getSourceFile, fileExists, readFile } = host;
  host.getSourceFile = (file, options) => {
    if (path.resolve(file) === sample) return ts.createSourceFile(file, source, options, true);
    if (!parsedFiles.has(file)) parsedFiles.set(file, getSourceFile(file, options));
    return parsedFiles.get(file);
  };
  host.fileExists = file => path.resolve(file) === sample || fileExists(file);
  host.readFile = file => (path.resolve(file) === sample ? source : readFile(file));
  const program = ts.createProgram([sample], { ...build.options, noEmit: true }, host);
  expect(ts.getPreEmitDiagnostics(program).map(d => ts.flattenDiagnosticMessageText(d.messageText, ' '))).toEqual([]);
  return environmentUses(program, REPO_ROOT, file => path.resolve(file) === sample);
}
const namesIn = (source: string): string[] => usesIn(source).flatMap(u => (u.kind === 'name' ? u.names : [`${u.kind}: ${u.text}`]));

describe('every read of an environment variable is found', () => {
  it.each<[string, string, string[]]>([
    ['a property', 'export const a = process.env.ONE;', ['ONE']],
    ['a string key', "export const a = process.env['ONE'] ?? process['env'].TWO;", ['ONE', 'TWO']],
    ['a cast', 'export const a = (process.env as Record<string, string>).ONE + process.env.TWO!;', ['ONE', 'TWO']],
    ['a cast of process', 'export const a = (process as any).env.ONE;', ['ONE']],
    ['an `in` test', "export const a = 'ONE' in process.env;", ['ONE']],
    ['the process module', "import { env } from 'node:process';\nexport const a = env.ONE;", ['ONE']],
    ['destructuring', "export const { ONE, TWO: b = 'x', 'THREE': c } = process.env;", ['ONE', 'TWO', 'THREE']],
    ['nested destructuring', 'export const { env: { ONE } } = process;', ['ONE']],
    ['the rest of a destructuring', 'const { ONE, ...rest } = process.env;\nexport const a = [ONE, rest.TWO];', ['ONE', 'TWO']],
    ['a constant key', "const KEY = 'ONE';\nexport const a = process.env[KEY];", ['ONE']],
    ['a variable', 'const env: Record<string, string | undefined> = process.env;\nexport const a = env.ONE;', ['ONE']],
    ['a copy', "const env: Record<string, string | undefined> = { ...process.env, TWO: 'x' };\nexport const a = env.ONE;", ['ONE']],
    ['a later assignment', 'let env: Record<string, string | undefined> = {};\nenv = process.env;\nexport const a = env.ONE;', ['ONE']],
    ['a parameter of the type', 'export function f(env: NodeJS.ProcessEnv) { return env.ONE; }', ['ONE']],
    ['a destructured parameter', 'function f({ ONE }: Record<string, string | undefined>) { return ONE; }\nexport const a = f(process.env);', ['ONE']],
    ['a default', 'export function f(env: Record<string, string | undefined> = process.env) { return env.ONE; }', ['ONE']],
    ['an argument, passed on', 'function g(e: Record<string, string | undefined>) { return e.ONE; }\nfunction f(e: Record<string, string | undefined>) { return g(e); }\nexport const a = f(process.env);', ['ONE']],
    ['an option', 'interface O { from: Record<string, string | undefined> }\nfunction f(o: O) { return o.from.ONE; }\nexport const a = f({ from: process.env });', ['ONE']],
    ['a result', 'function f(): Record<string, string | undefined> { return process.env; }\nexport const a = f().ONE;', ['ONE']],
    ['a getter', 'class C { get vars(): Record<string, string | undefined> { return process.env; } }\nexport const a = new C().vars.ONE;', ['ONE']],
    ['a field', 'class C { private e: Record<string, string | undefined>; constructor() { this.e = process.env; } f() { return this.e.ONE; } }\nexport const a = new C();', ['ONE']],
    ['a read that also sets', "process.env.ONE ??= 'x';", ['ONE']],
    ['a loop over a literal list', "for (const n of ['ONE', 'TWO']) console.log(process.env[n]);", ['ONE', 'TWO']],
    ['a loop over a read-only list', "const L: readonly string[] = ['ONE', 'TWO'];\nfor (const n of L) console.log(process.env[n]);", ['ONE', 'TWO']],
    ['a callback over a read-only list', "const K = ['ONE'] as const;\nconst L: readonly string[] = [...K, 'TWO'];\nexport const a = L.find(n => process.env[n]);", ['ONE', 'TWO']],
  ])('%s', (_, source, names) => {
    expect(namesIn(source)).toEqual(names);
  });

  it.each<[string, string, string[]]>([
    ['a name from elsewhere', 'export const f = (n: string) => process.env[n];', ['computed: process.env[n]']],
    ['a computed key of a destructuring', 'export const f = (n: string) => { const { [n]: v } = process.env; return v; };', ['computed: [n]: v']],
    ['a list code can add to', "const L = ['ONE'];\nL.push('TWO');\nexport const a = L.map(n => process.env[n]);", ['computed: process.env[n]']],
    ['the index of a callback', "export const a = ['ONE'].map((_, i) => process.env[i]);", ['computed: process.env[i]']],
    ['the keys', 'export const a = Object.keys(process.env);', ['whole: Object.keys(process.env)']],
    ['a loop over the names', 'for (const n in process.env) console.log(n);', ['whole: for (const n in process.env) console.log(n);']],
    ['a destructuring assignment', 'export let a: string | undefined;\n({ ONE: a } = process.env);', ['whole: { ONE: a } = process.env']],
    ['a callback given the environment', 'export const f = (g: (e: Record<string, string | undefined>) => void) => g(process.env);', ['whole: g(process.env)']],
    ['a callback that returns it', 'const f = (g: () => Record<string, string | undefined>) => g().ONE;\nexport const a = f(() => process.env);', ['whole: () => process.env']],
  ])('reports what it cannot name: %s', (_, source, uses) => {
    expect(namesIn(source)).toEqual(uses);
  });

  it('does not take a write, a delete, the environment of a child process or a comment for a read', () => {
    expect(namesIn([
      "import { spawnSync } from 'node:child_process';",
      "process.env.ONE = 'x';",
      'delete process.env.TWO;',
      "spawnSync('git', [], { env: { ...process.env, THREE: 'x' } });",
      '// process.env.FOUR',
      "export const text = 'process.env.FIVE';",
    ].join('\n'))).toEqual([]);
  });
});

describe('a read the page or the lists do not hold is reported', () => {
  const uses = usesIn([
    'export const a = process.env.ONE;',
    'export const b = process.env.TWO ?? process.env.ONE_MORE;',
    'export function pick(n: string) { return process.env[n]; }',
    'export const c = Object.keys(process.env);',
  ].join('\n'));
  const page = 'The variables `ONE`, `TWO`, `ONE_MORE` and `THREE`.\n\n## Names you choose\n\n- **`pick`** reads any.\n';
  const computed: ComputedRead[] = [{ in: 'src/sample.ts pick', read: 'process.env[n]', times: 1, names: ['THREE'] }];
  const whole: WholeUse[] = [{ in: 'src/sample.ts (module)', use: 'Object.keys(process.env)', reason: 'A sample.' }];

  it('reports nothing while the page names each variable and the lists hold the rest', () => {
    expect(problems(uses, page, computed, whole)).toEqual([]);
  });

  it('names the variable, the file and the line of each read', () => {
    expect(problems([...uses, ...uses.slice(0, 1).map(u => ({ ...u, line: 9 }))], page.replace('`ONE`, ', ''), computed, whole)).toEqual([
      `ONE is read at src/sample.ts:1, src/sample.ts:9, and ${PAGE} does not name it`,
    ]);
    expect(problems(uses, page.replace('`THREE`', 'THREE'), computed, whole)).toEqual([
      `THREE is read at src/sample.ts:3, and ${PAGE} does not name it`,
    ]);
  });

  it('does not take a longer name, a word or a line of printed output for the name', () => {
    const other = page.replace('`ONE`, ', 'ONE, `ONE=1 npx secretless-ai`, ') + '\n```\n  Fix: set `ONE`\n```\n';
    expect(problems(uses, other, computed, whole)).toEqual([`ONE is read at src/sample.ts:1, and ${PAGE} does not name it`]);
  });

  it('reports a computed read the list does not hold, holds a different number of times, or holds for nothing', () => {
    expect(problems(uses, page, [], whole)).toEqual([
      'src/sample.ts:3: `process.env[n]` in pick reads a computed name, and COMPUTED_READS does not hold it',
    ]);
    expect(problems(uses, page, [{ ...computed[0], times: 2 }], whole)).toEqual([
      'COMPUTED_READS: `process.env[n]` is in src/sample.ts pick 1 time(s), on line 3, and the list says 2',
    ]);
    expect(problems(uses, page, [...computed, { ...computed[0], in: 'src/gone.ts pick' }], whole)).toEqual([
      'COMPUTED_READS: `process.env[n]` is no longer in src/gone.ts pick',
    ]);
  });

  it('holds a name the user chooses to the section about such names', () => {
    const chosen = [{ ...computed[0], names: { chosenFor: 'pick' } }];
    expect(problems(uses, page, chosen, whole)).toEqual([]);
    expect(problems(uses, `\`pick\` ${page.replace('**`pick`**', 'It')}`, chosen, whole)).toEqual([
      `src/sample.ts:3: \`process.env[n]\` reads a name the user chooses, and "Names you choose" in ${PAGE} does not name \`pick\``,
    ]);
  });

  it('reports a use of the whole environment the list does not hold, or holds for nothing', () => {
    expect(problems(uses, page, computed, [])).toEqual([
      'src/sample.ts:4: `Object.keys(process.env)` in (module) uses the environment as a whole, and WHOLE_USES does not hold it',
    ]);
    expect(problems(uses, page, computed, [...whole, { ...whole[0], use: 'gone(process.env)' }])).toEqual([
      'WHOLE_USES: `gone(process.env)` is no longer in src/sample.ts (module)',
    ]);
  });
});

describe('docs/environment-variables.md names every environment variable the source reads', () => {
  const page = fs.readFileSync(path.join(REPO_ROOT, PAGE), 'utf-8');
  let uses: Use[];
  beforeAll(() => {
    const built = new Set(build.fileNames.map(file => path.resolve(file)));
    uses = environmentUses(ts.createProgram(build.fileNames, build.options), REPO_ROOT, file => built.has(path.resolve(file)));
  });

  it('looks at every script under src that is not test code', () => {
    const built = new Set(build.fileNames.map(file => path.relative(REPO_ROOT, file).split(path.sep).join('/')));
    const scripts = (fs.readdirSync(path.join(REPO_ROOT, 'src'), { recursive: true }) as string[])
      .map(file => `src/${file.split(path.sep).join('/')}`)
      .filter(file => /\.[cm]?[jt]sx?$/.test(file) && !/\.(?:test|test-support)\.ts$/.test(file));
    // The build does not compile these: tests load them into the CLI they start.
    expect(scripts.filter(file => !built.has(file)).sort()).toEqual(['src/child-starts.preload.cjs', 'src/scan-egress.preload.cjs']);
  });

  it('finds the reads of each form the source has, so the check below is not vacuous', () => {
    const names = new Set(uses.flatMap(u => u.names));
    for (const name of [
      'SECRETLESS_OS_KEYCHAIN', // process.env.NAME
      'SECRETLESS_PROFILE', // env[CONSTANT], in a function given an option
      'XDG_CONFIG_HOME', // env.NAME, in a function given process.env
      ...AUTOMATED_RUN_VARIABLES, // env[name], over a read-only list
      'SSH_CONNECTION', 'AIDER_MODEL',
    ]) expect([...names]).toContain(name);
    expect(API_KEY_NAMES).toContain('ANTHROPIC_API_KEY');
  });

  it('every variable is named on the page, and every other use is in a list', () => {
    expect(problems(uses, page, COMPUTED_READS, WHOLE_USES)).toEqual([]);
  });

  it('a variable taken off the page is reported by name, for each variable', () => {
    for (const name of new Set([...uses.flatMap(u => u.names), ...API_KEY_NAMES])) {
      const found = problems(uses, page.split(`\`${name}\``).join('it'), COMPUTED_READS, WHOLE_USES);
      expect(found).toContainEqual(expect.stringMatching(new RegExp(`^${name} is read at src/[\\w/.-]+:\\d+`)));
    }
  });
});
