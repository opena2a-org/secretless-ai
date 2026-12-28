import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';

/**
 * llm-instructions.md at the root tells a coding assistant, or a person using
 * one, how to build and check this repository and where things are. It is
 * followed literally, so a file it names that has moved, or an npm script it
 * names that was renamed, sends the reader to the wrong place.
 *
 * These tests hold every repository path the page names, in code or as the
 * target of a relative link, to a file or folder that exists, and every
 * `npm run <name>` to a script in package.json. A failure names the line of
 * llm-instructions.md and what was not found there.
 *
 * Asserted elsewhere, and not repeated here:
 *   - the punctuation of the page: scripts/check-docs-prose.mjs reads every
 *     tracked Markdown file, and src/docs-prose.test.ts holds that script;
 *   - the links of README.md, CONTRIBUTING.md and the pages under docs/:
 *     src/readme-budget.test.ts. It does not read this page, so the links
 *     checked here are checked once. It also checks the heading a link's
 *     anchor names; here an anchor is dropped and only the file is checked.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const GUIDE = 'llm-instructions.md';
const GUIDE_PATH = path.join(REPO_ROOT, GUIDE);

/**
 * What the page may name that is not held to a file of the repository. This is
 * the only place a path is let through; each entry says why it is here.
 */
const NOT_CHECKED: Array<{ what: string; why: string; is: (name: string) => boolean }> = [
  {
    what: 'a URL',
    why: 'it names a page on a server, not a file of the clone',
    is: name => /^[a-z][a-z0-9+.-]*:/i.test(name),
  },
  {
    what: 'a placeholder in angle brackets, such as src/<name>.ts',
    why: 'the reader fills it in, so no file has that name',
    is: name => /<[^<>]+>/.test(name),
  },
  {
    what: 'a glob pattern, such as src/**/*.test.ts',
    why: 'it names a set of files, and an empty set is not a moved file',
    is: name => /[*?[\]{}]/.test(name),
  },
  {
    what: 'a path under dist/ or node_modules/',
    why: 'the build or the install creates it, so a fresh clone does not hold it',
    is: name => /^(dist|node_modules)(\/|$)/.test(name),
  },
  {
    what: 'an npm package with a scope, such as @opena2a/credential-patterns',
    why: 'the install puts it under node_modules/; it is not a folder of the repository',
    is: name => /^@[a-z0-9._-]+\/[a-z0-9._-]+$/i.test(name),
  },
  {
    what: "a path under the user's home",
    why: 'it is on the machine of whoever runs the tool, not in the clone',
    is: name => /^(~|\$HOME)(\/|$)/.test(name),
  },
  {
    what: 'an absolute path, such as /usr/bin/security',
    why: 'it names a program or file of the operating system',
    is: name => name.startsWith('/'),
  },
  {
    what: 'the naming patterns of the "Tests" section',
    why: 'name.ts and name.test.ts stand for any source file and its test, and .test-support.ts is a suffix',
    is: name => ['name.ts', 'name.test.ts', '.test-support.ts'].includes(name),
  },
  {
    what: '.secretless-rules.yaml',
    why: "it is a file in the project of a user of the tool, which src/custom-rules.ts reads; this repository has none",
    is: name => name === '.secretless-rules.yaml',
  },
  {
    what: '.env',
    why: "it is the file in a user's project that `secretless-ai import .env` reads; this repository has none",
    is: name => name === '.env',
  },
];

/** The npm commands the page may give that need no script of their own. */
const NPM_WITHOUT_SCRIPT = ['ci', 'install'];

const FENCE = /^\s*(```|~~~)/;

interface Named {
  line: number;
  name: string;
}

/**
 * The code on each line: the whole line inside a fenced block, and each code
 * span outside one. The fences themselves are not code.
 */
function codeOf(text: string): Array<{ line: number; code: string; prose: string }> {
  const out: Array<{ line: number; code: string; prose: string }> = [];
  let inFence = false;
  text.split('\n').forEach((raw, i) => {
    if (FENCE.test(raw)) { inFence = !inFence; return; }
    if (inFence) { out.push({ line: i + 1, code: raw, prose: '' }); return; }
    const spans = [...raw.matchAll(/`([^`]+)`/g)].map(m => m[1]);
    out.push({ line: i + 1, code: spans.join(' '), prose: raw.replace(/`[^`]*`/g, '') });
  });
  return out;
}

/**
 * Whether a word of code is written as a path: it has a slash, or it ends in a
 * file extension. `src/scan.ts`, `src/commands` and `package.json` are; `tsc`,
 * `check:docs` and `>=20.19.0` are not.
 */
function looksLikePath(word: string): boolean {
  return word.includes('/') || /\.[A-Za-z][A-Za-z0-9]*$/.test(word);
}

/**
 * Every path the page names, with its line: each word of code written as a
 * path, and each target of a link. A link to a heading of the page itself
 * names no file. An anchor and a `:line` suffix are dropped, and of
 * `NAME=value` the value is read.
 */
function pathsNamed(text: string): Named[] {
  const out: Named[] = [];
  for (const { line, code, prose } of codeOf(text)) {
    for (const raw of code.split(/\s+/)) {
      const word = raw
        .replace(/^["'(]+|["'),;]+$/g, '')
        .replace(/^[A-Za-z_][A-Za-z0-9_-]*=/, '')
        .replace(/(:\d+)+$/, '');
      if (word && looksLikePath(word)) out.push({ line, name: word });
    }
    const targets = [
      ...[...prose.matchAll(/\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)].map(m => m[1]),
      ...[...prose.matchAll(/^\s*\[[^\]]+\]:\s*(\S+)/g)].map(m => m[1]),
    ];
    for (const target of targets) {
      const file = target.split('#')[0];
      if (file) out.push({ line, name: decodeURIComponent(file) });
    }
  }
  return out;
}

/**
 * Every script the page asks npm to run, with its line: the name after
 * `npm run`, and `test` for `npm test`. Read from code only, so a sentence
 * that says "npm run" names nothing.
 */
function scriptsNamed(text: string): Array<Named & { command: string }> {
  const out: Array<Named & { command: string }> = [];
  for (const { line, code } of codeOf(text)) {
    for (const m of code.matchAll(/\bnpm\s+(run(?:-script)?\s+)?([A-Za-z0-9][A-Za-z0-9:._-]*)/g)) {
      const [command, run, name] = m;
      if (run) out.push({ line, name, command: command.replace(/\s+/g, ' ') });
      else if (name === 'test') out.push({ line, name, command: 'npm test' });
      // `npm ci` and `npm install` are in NPM_WITHOUT_SCRIPT; no other npm command names a script.
    }
  }
  return out;
}

/**
 * Whether a path from the root names a file or folder, with every part spelled
 * as the folder lists it. fs.existsSync alone would accept `SRC/Scan.ts` on a
 * disk that ignores case and refuse it on one that does not.
 */
function existsFromRoot(root: string, name: string): boolean {
  const rel = path.posix.normalize(name).replace(/\/+$/, '');
  if (rel === '.' || rel === '') return true;
  if (rel.startsWith('..')) return false;
  let dir = root;
  for (const part of rel.split('/')) {
    let entries: string[];
    try { entries = fs.readdirSync(dir); } catch { return false; }
    if (!entries.includes(part)) return false;
    dir = path.join(dir, part);
  }
  return true;
}

/** One line for each path the page names that the repository does not hold. */
function missingPaths(text: string, root: string): string[] {
  return pathsNamed(text)
    .filter(({ name }) => !NOT_CHECKED.some(rule => rule.is(name)) && !existsFromRoot(root, name))
    .map(({ line, name }) => `${GUIDE}:${line}: \`${name}\` is not a file or folder of this repository`);
}

/** One line for each script the page names that package.json does not have. */
function missingScripts(text: string, scripts: Record<string, string>): string[] {
  return scriptsNamed(text)
    .filter(({ name }) => !Object.prototype.hasOwnProperty.call(scripts, name))
    .map(({ line, name, command }) =>
      `${GUIDE}:${line}: \`${command}\` names \`${name}\`, which is not a script in package.json ` +
        `(it has: ${Object.keys(scripts).join(', ')})`);
}

const guide = (): string => fs.readFileSync(GUIDE_PATH, 'utf-8');
const packageScripts = (): Record<string, string> =>
  JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')).scripts ?? {};

describe('llm-instructions.md names what the repository has', () => {
  it('the page exists at the root and is not empty', () => {
    expect(fs.existsSync(GUIDE_PATH), `${GUIDE} is not at the root of the repository`).toBe(true);
    expect(guide().trim(), `${GUIDE} is empty`).not.toBe('');
  });

  it('every path it names, in code or as a link, is a file or folder of the repository', () => {
    const named = pathsNamed(guide());
    // Guard against a reader that finds no paths, which would pass any page.
    expect(named.map(p => p.name)).toEqual(expect.arrayContaining(['package.json', 'src/cli.ts', 'src/scan.test.ts']));
    expect(
      missingPaths(guide(), REPO_ROOT),
      `Correct the line of ${GUIDE}, or restore the file it names. A name that is not meant to be a file ` +
        'of the repository goes in NOT_CHECKED in this test, with the reason.',
    ).toEqual([]);
  });

  it('every `npm run <name>` it names is a script in package.json, and `npm test` has a test script', () => {
    const named = scriptsNamed(guide());
    // Guard against a reader that finds no commands, which would pass any page.
    expect(named.map(s => s.command)).toEqual(expect.arrayContaining(['npm run build', 'npm test']));
    expect(
      missingScripts(guide(), packageScripts()),
      `Correct the line of ${GUIDE} to a script package.json has.`,
    ).toEqual([]);
  });
});

describe('what the check reads from a page', () => {
  const page = [
    '# A page',                                                        // 1
    '',                                                                // 2
    'Read [the entry point](src/cli.ts) and `src/no-such-file.ts`.',   // 3
    'See [a moved page](docs/no-such-page.md#a-heading), `src/commands` and [this](#a-page).', // 4
    '',                                                                // 5
    '```bash',                                                         // 6
    'npm ci && npm install',                                           // 7
    'npm run no-such-script   # then `npm test`',                      // 8
    'npx vitest run src/also-missing.test.ts',                         // 9
    '```',                                                             // 10
    '',                                                                // 11
    'Run `npm run build` first; npm run anything is a sentence here.', // 12
    'Not held: <https://example.com/a.html>, `https://example.com/b/c`, `src/<name>.ts`, `src/**/*.ts`,', // 13
    '`dist/cli.js`, `node_modules/vitest`, `@scope/package`, `~/.secretless-ai/store.json`, `$HOME/.zshrc`', // 14
    'and `/usr/bin/security`. A setting such as `OUT=src/not-there.json` names its value.', // 15
  ].join('\n');

  it('reports a path that does not exist with its line, and nothing else', () => {
    expect(missingPaths(page, REPO_ROOT)).toEqual([
      `${GUIDE}:3: \`src/no-such-file.ts\` is not a file or folder of this repository`,
      `${GUIDE}:4: \`docs/no-such-page.md\` is not a file or folder of this repository`,
      `${GUIDE}:9: \`src/also-missing.test.ts\` is not a file or folder of this repository`,
      `${GUIDE}:15: \`src/not-there.json\` is not a file or folder of this repository`,
    ]);
  });

  it('reports a script that package.json does not have with its line, and `npm test` when there is no test script', () => {
    expect(missingScripts(page, { build: 'tsc', test: 'vitest run' })).toEqual([
      `${GUIDE}:8: \`npm run no-such-script\` names \`no-such-script\`, which is not a script in package.json (it has: build, test)`,
    ]);
    expect(missingScripts(page, { build: 'tsc', 'no-such-script': 'true' })).toEqual([
      `${GUIDE}:8: \`npm test\` names \`test\`, which is not a script in package.json (it has: build, no-such-script)`,
    ]);
  });

  it('holds a path to the spelling the folder lists, whatever the disk does with case', () => {
    expect(existsFromRoot(REPO_ROOT, 'src/cli.ts')).toBe(true);
    expect(existsFromRoot(REPO_ROOT, 'src/commands/')).toBe(true);
    expect(existsFromRoot(REPO_ROOT, 'SRC/cli.ts')).toBe(false);
    expect(existsFromRoot(REPO_ROOT, '../outside.md')).toBe(false);
  });
});
