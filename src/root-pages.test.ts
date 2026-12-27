import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';

/**
 * The README's status badge opens STATUS.md, a contributor starts at
 * CONTRIBUTING.md, and a person reporting a vulnerability starts at
 * SECURITY.md. These tests hold what those three pages send a reader to:
 *
 *   - every relative link and image names a file of the repository, and a
 *     fragment names a heading of the page it opens, the page itself included;
 *   - every `npm run <name>` is a script of package.json;
 *   - every path in backticks that begins with a top-level file or folder of
 *     the repository exists.
 *
 * Links to http, https and mailto addresses are left alone: nothing here opens
 * a connection. The links of README.md and docs/ are held by
 * src/readme-budget.test.ts, which also reads the links of CONTRIBUTING.md but
 * not its commands or paths, and llm-instructions.md is held by
 * src/llm-instructions-drift.test.ts.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const PAGES = ['CONTRIBUTING.md', 'SECURITY.md', 'STATUS.md'];

/** Folders at the root that git, the install or the build makes: a clone on GitHub does not show them. */
const NOT_IN_REPOSITORY = ['.git', 'node_modules', 'dist'];

interface Found {
  line: number;
  /** The link target, script name or path, as the page writes it. */
  name: string;
}

interface Markdown {
  /** The text outside fences and comments, code spans kept. Lines stay where they were. */
  prose: string;
  /** The same with code spans blanked too: a link written in one is not a link. */
  withoutCode: string;
  /** The content of each code span and of each line inside a fence. */
  code: Found[];
}

const blank = (text: string): string => text.replace(/[^\n]/g, ' ');
const lineAt = (text: string, index: number): number => text.slice(0, index).split('\n').length;

function read(markdown: string): Markdown {
  const code: Found[] = [];
  let fence: string | null = null;
  const unfenced = markdown
    .split(/\r?\n/)
    .map((line, i) => {
      if (fence !== null) {
        const close = line.match(/^[\s>]*(`{3,}|~{3,})\s*$/);
        if (close && close[1][0] === fence[0] && close[1].length >= fence.length) fence = null;
        else code.push({ line: i + 1, name: line });
        return '';
      }
      const open = line.match(/^[\s>]*(`{3,}(?=[^`]*$)|~{3,})/);
      if (!open) return line;
      fence = open[1];
      return '';
    })
    .join('\n');

  // One pass over spans and comments, so that each hides the other's marks. A span ends with its paragraph.
  const spanOrComment = /(?<!`)(`+)(?!`)((?:(?!\n[ \t]*\n)[\s\S])+?)(?<!`)\1(?!`)|<!--[\s\S]*?-->/g;
  const prose = unfenced.replace(spanOrComment, (all, ticks?: string) => (ticks ? all : blank(all)));
  const withoutCode = unfenced.replace(spanOrComment, (all, ticks: string | undefined, span: string, at: number) => {
    if (ticks) code.push({ line: lineAt(unfenced, at), name: span });
    return blank(all);
  });
  return { prose, withoutCode, code };
}

/** The targets of the links and images of a page, other than web and mail addresses. */
function linksIn({ withoutCode }: Markdown): Found[] {
  const forms = [
    // [text](target "title") and ![image](target)
    /\]\(\s*(<[^<>\n]*>|(?:[^\s()]|\([^\s()]*\))+)(?:\s+(?:"[^"]*"|'[^']*'|\([^()]*\)))?\s*\)/g,
    // [reference]: target, and not a [^footnote]:
    /^ {0,3}\[[^\]^\n][^\]\n]*\]:[ \t]*(<[^<>\n]*>|\S+)/gm,
    // <a href="target"> and <img src="target">
    /<(?:a|img)\s(?:[^>]*\s)?(?:href|src)\s*=\s*["']([^"']+)["']/gi,
  ];
  return forms
    .flatMap(form => [...withoutCode.matchAll(form)])
    .map(m => ({ line: lineAt(withoutCode, m.index!), name: m[1].replace(/^<(.*)>$/, '$1') }))
    .filter(({ name }) => !/^(?:https?|mailto):/i.test(name))
    .sort((a, b) => a.line - b.line);
}

/** The scripts a page asks npm to run. Read from code, so a sentence that says "npm run" names none. */
function scriptsIn({ code }: Markdown): Found[] {
  return code.flatMap(({ line, name }) =>
    [...name.matchAll(/\bnpm\s+run(?:-script)?\s+(?:-\S+\s+)*([A-Za-z0-9][\w:.-]*)/g)].map(m => ({ line, name: m[1] })),
  );
}

const topLevel = (root: string): string[] => fs.readdirSync(root).filter(name => !NOT_IN_REPOSITORY.includes(name));

/**
 * The words of a page's code that begin with a top-level file or folder. Of
 * `NAME=value` the value is read, a `:line` suffix is dropped, and of a glob
 * or a placeholder, such as src/commands/<name>.ts, the folder above it is read.
 */
function pathsIn({ code }: Markdown, root: string): Found[] {
  const top = topLevel(root);
  return code.flatMap(({ line, name }) =>
    name
      .split(/\s+/)
      .map(word =>
        word
          .replace(/^["'(]+|["'),;:.]+$/g, '')
          .replace(/^-*[A-Za-z_][\w-]*=["']?/, '')
          .replace(/^\.\//, '')
          .replace(/#.*$/, '')
          .replace(/(?::\d+)+$/, ''),
      )
      .map(word => {
        const parts = word.split('/');
        const pattern = parts.findIndex(part => /[*?<>{}[\]]/.test(part));
        return (pattern === -1 ? parts : parts.slice(0, pattern)).join('/');
      })
      .filter(word => top.includes(word.split('/')[0]))
      .map(word => ({ line, name: word })),
  );
}

/**
 * Whether a path from the root names a file or folder of the repository, each
 * part spelled as its folder lists it: a macOS disk opens `Security.md` for
 * SECURITY.md, and GitHub does not.
 */
function existsInRepository(root: string, relPath: string): boolean {
  const parts = path.posix.normalize(relPath).split('/').filter(part => part !== '' && part !== '.');
  if (parts.length === 0) return true;
  if (!topLevel(root).includes(parts[0])) return false;
  let dir = root;
  for (const part of parts) {
    if (!fs.statSync(dir).isDirectory() || !fs.readdirSync(dir).includes(part)) return false;
    dir = path.join(dir, part);
  }
  return true;
}

/**
 * GitHub's anchor for a heading: the text as rendered, in lower case, with
 * everything but letters, digits, underscores, hyphens and spaces dropped, and
 * each space made a hyphen.
 */
function headingAnchor(heading: string): string {
  // Markup is not part of the text, but what a code span holds is, as written.
  const rendered = heading
    .split(/(`+[^`]+`+)/)
    .map((piece, i) =>
      i % 2 === 1
        ? piece
        : piece
            .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
            .replace(/<\/?[a-z][^>]*>/gi, '')
            .replace(/(?<![\p{L}\p{N}_])(_{1,3})(?=\S)(.+?)(?<=\S)\1(?![\p{L}\p{N}_])/gu, '$2'),
    )
    .join('')
    .replace(/\[([^\]]*)\](?:\([^)]*\)|\[[^\]]*\])/g, '$1');
  return rendered
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{M}\p{N}\p{Pc}\- ]/gu, '')
    .replace(/ /g, '-');
}

/** The anchors of a page's headings, a repeated one numbered as GitHub numbers it. */
function anchorsIn({ prose }: Markdown): Set<string> {
  const anchors = new Set<string>();
  const lines = prose.split('\n');
  lines.forEach((line, i) => {
    const hashes = line.match(/^ {0,3}#{1,6}[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$/);
    const underlined = /^ {0,3}(?:=+|-+)[ \t]*$/.test(lines[i + 1] ?? '') && /^ {0,3}[^\s#>|=-]/.test(line);
    if (!hashes && !underlined) return;
    const base = headingAnchor(hashes ? hashes[1] : line);
    let anchor = base;
    for (let n = 1; anchors.has(anchor); n++) anchor = `${base}-${n}`;
    anchors.add(anchor);
  });
  return anchors;
}

function decoded(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text; // A stray percent sign is part of the name.
  }
}

/** What is wrong with a link of `page`, whose text is `markdown`; null for a link that resolves. */
function linkFault(page: string, markdown: Markdown, target: string, root: string): string | null {
  const [, rawFile, rawFragment] = target.match(/^([^?#]*)(?:\?[^#]*)?(?:#(.*))?$/s)!;
  const file = decoded(rawFile);
  const fragment = decoded(rawFragment ?? '');
  // GitHub reads a leading slash as the root of the repository.
  const dest = file === '' ? page : path.posix.join(file.startsWith('/') ? '.' : path.posix.dirname(page), file);
  if (file !== '' && !existsInRepository(root, dest)) return `${dest} is not a file or folder of this repository`;
  if (fragment === '') return null;
  if (!dest.endsWith('.md')) {
    // GitHub anchors the lines of a source file, and nothing else in it.
    return /^L\d+(?:-L\d+)?$/.test(fragment) ? null : `${dest} is not a Markdown page, so it has no heading #${fragment}`;
  }
  const opened = file === '' ? markdown : read(fs.readFileSync(path.join(root, dest), 'utf-8'));
  return anchorsIn(opened).has(fragment) ? null : `${dest} has no heading #${fragment}`;
}

/** One line for each link, script and path of a page that leads nowhere. */
function check(page: string, text: string, root: string, scripts: Record<string, string>): string[] {
  const markdown = read(text);
  return [
    ...linksIn(markdown).flatMap(({ line, name }) => {
      const fault = linkFault(page, markdown, name, root);
      return fault === null ? [] : [`${page}:${line}: link ${name}: ${fault}`];
    }),
    ...scriptsIn(markdown)
      .filter(({ name }) => !Object.prototype.hasOwnProperty.call(scripts, name))
      .map(({ line, name }) => `${page}:${line}: npm run ${name}: package.json has no script "${name}"`),
    ...pathsIn(markdown, root)
      .filter(({ name }) => !existsInRepository(root, name))
      .map(({ line, name }) => `${page}:${line}: path ${name}: not a file or folder of this repository`),
  ];
}

const textOf = (page: string): string => fs.readFileSync(path.join(REPO_ROOT, page), 'utf-8');
const packageScripts = (): Record<string, string> => JSON.parse(textOf('package.json')).scripts;

describe('the pages at the root a person is sent to', () => {
  it.each(PAGES)('%s: every link, npm script and repository path leads somewhere', page => {
    const faults = check(page, textOf(page), REPO_ROOT, packageScripts());
    expect(faults, `point each of these at what exists:\n${faults.join('\n')}`).toEqual([]);
  });

  it('finds links, npm scripts and paths in them', () => {
    // Guard against a reader that finds nothing, which would pass any page.
    const pages = PAGES.map(page => read(textOf(page)));
    expect(pages.flatMap(linksIn).length).toBeGreaterThan(0);
    expect(pages.flatMap(scriptsIn).length).toBeGreaterThan(0);
    expect(pages.flatMap(page => pathsIn(page, REPO_ROOT)).length).toBeGreaterThan(0);
  });
});

describe('the check itself, on text with planted faults', () => {
  const scripts = { build: 'tsc' };
  const checkText = (...lines: string[]): string[] => check('PAGE.md', lines.join('\n'), REPO_ROOT, scripts);

  it('reports a link to a missing file, a link to a missing heading and a missing script', () => {
    expect(
      checkText(
        '# A page',
        '',
        'Read [the guide](docs/no-such-page.md), then [signing](CONTRIBUTING.md#no-such-heading).',
        '',
        '```bash',
        'npm run build && npm run no-such-script',
        '```',
      ),
    ).toEqual([
      'PAGE.md:3: link docs/no-such-page.md: docs/no-such-page.md is not a file or folder of this repository',
      'PAGE.md:3: link CONTRIBUTING.md#no-such-heading: CONTRIBUTING.md has no heading #no-such-heading',
      'PAGE.md:6: npm run no-such-script: package.json has no script "no-such-script"',
    ]);
  });

  it('reports each other form of link: an image, a badge, a reference, HTML, and a heading of the page itself', () => {
    const links = checkText(
      '# A page',
      '![image](docs/images/none.png) [![badge](https://example.com/b.svg)](security.md)',
      '[here](#a-page) [nowhere](#another-page) [outside](../elsewhere.md) [built](dist/cli.js)',
      '<img alt="x" src="docs/none.gif"> <a href="/docs/none.md">none</a> [source](src/cli.ts#main)',
      '',
      '[ref]: docs/none.md "Title"',
    ).map(fault => fault.split(': ').slice(0, 2).join(': '));
    expect(links).toEqual([
      'PAGE.md:2: link docs/images/none.png',
      'PAGE.md:2: link security.md',
      'PAGE.md:3: link #another-page',
      'PAGE.md:3: link ../elsewhere.md',
      'PAGE.md:3: link dist/cli.js',
      'PAGE.md:4: link src/cli.ts#main',
      'PAGE.md:4: link docs/none.gif',
      'PAGE.md:4: link /docs/none.md',
      'PAGE.md:6: link docs/none.md',
    ]);
  });

  it('reports a path in backticks that begins at a top-level folder and does not exist', () => {
    expect(
      checkText(
        'Run `OUT=src/none.json npx vitest run src/none.test.ts`, see `src/cli.ts:12` and `.github/`.',
        'A span may',
        'run `over a line,',
        'src/none.ts`. Also `src/no-folder/<name>.ts`, `src/commands/*.ts`, `Name <email>`, `lib/other.ts`.',
      ),
    ).toEqual([
      'PAGE.md:1: path src/none.json: not a file or folder of this repository',
      'PAGE.md:1: path src/none.test.ts: not a file or folder of this repository',
      'PAGE.md:3: path src/none.ts: not a file or folder of this repository',
      'PAGE.md:4: path src/no-folder: not a file or folder of this repository',
    ]);
  });

  it('passes links that resolve, web and mail links, and links inside code or a comment', () => {
    expect(
      checkText(
        '[a](CONTRIBUTING.md#sign-your-work) [b](/SECURITY.md) [c](docs/) [d](src/cli.ts#L1-L3) [e](README.md?plain=1)',
        '[f](http://example.com/x.md) [g](https://example.com/#y) [h](mailto:someone@example.com)',
        'Written as `[i](none.md)`. <!-- [j](none.md) `npm run none` -->',
        'A sentence on what npm run does names no script.',
        '',
        '~~~markdown',
        '[k](none.md)',
        '~~~',
      ),
    ).toEqual([]);
  });

  it('derives the anchors of headings the way GitHub does', () => {
    const page = [
      '# What it does, and why?',
      '## `scan --json` & "more"',
      '## See [the *docs*](docs/README.md) ##',
      '## _Quoted_ snake_case',
      '## Repeated',
      '## Repeated',
      '## Über C#',
      '```bash',
      '# a comment',
      '```',
      'Underlined',
      '----------',
    ].join('\n');
    expect([...anchorsIn(read(page))]).toEqual([
      'what-it-does-and-why',
      'scan---json--more',
      'see-the-docs',
      'quoted-snake_case',
      'repeated',
      'repeated-1',
      'über-c',
      'underlined',
    ]);
  });
});
