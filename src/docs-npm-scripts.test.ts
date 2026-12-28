import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * README.md, docs/install.md and the pages under docs/testing tell a reader
 * how to build and test this repository from source. This test holds the npm
 * scripts they name: every `npm run <name>` and `npm run-script <name>`, and
 * each of `npm test`, `npm start`, `npm stop` and `npm restart`, written in a
 * fenced code block or an inline code span, is a key of `scripts` in
 * package.json. `npm install`, `npm ci`, `npm link` and the like run no script
 * and are not checked.
 *
 * An npm command that is the argument of a secretless-ai command, such as what
 * follows `--` in `secretless-ai run -- npm run dev`, runs in the reader's own
 * project and is skipped. Anything else that should pass is an entry of
 * EXEMPTIONS.
 *
 * The same check for CONTRIBUTING.md, SECURITY.md and STATUS.md is in
 * src/root-pages.test.ts. Its reader is not exported, and it finds only
 * `npm run`, so this file reads the pages itself.
 */

const REPO_ROOT = path.resolve(__dirname, '..');

/** A script name a page may give although package.json lacks it. Each entry is one page and one name. */
interface Exemption { page: string; script: string; reason: string }
const EXEMPTIONS: Exemption[] = [];

/** The .md files under a folder of the repository, as paths from its root; none when the folder is absent. */
function pagesUnder(root: string, folder: string): string[] {
  const dir = path.join(root, folder);
  if (!fs.existsSync(dir)) return [];
  return (fs.readdirSync(dir, { recursive: true }) as string[])
    .filter(name => name.endsWith('.md') && fs.statSync(path.join(dir, name)).isFile())
    .map(name => `${folder}/${name.split(path.sep).join('/')}`)
    .sort();
}

const PAGES = ['README.md', 'docs/install.md', ...pagesUnder(REPO_ROOT, 'docs/testing')];

/** A piece of a page's code: a whole fenced block, or one inline span, and the line it starts on. */
interface Code { line: number; text: string; span: boolean }

/** The fenced blocks and inline code spans of a page. An HTML comment holds none: a reader does not see it. */
function codeIn(markdown: string): Code[] {
  const code: Code[] = [];
  let fence: string | null = null;
  let block: Code | null = null;
  const unfenced = markdown
    .split(/\r?\n/)
    .map((line, i) => {
      if (fence === null) {
        const open = line.match(/^[\s>]*(`{3,}(?=[^`]*$)|~{3,})/);
        if (!open) return line;
        fence = open[1];
        return '';
      }
      const close = line.match(/^[\s>]*(`{3,}|~{3,})\s*$/);
      if (close && close[1][0] === fence[0] && close[1].length >= fence.length) {
        fence = null;
        block = null;
      } else if (block) {
        block.text += `\n${line}`;
      } else {
        code.push((block = { line: i + 1, text: line, span: false }));
      }
      return '';
    })
    .join('\n');

  // One pass over spans and comments, so that each hides the other's marks. A span ends with its paragraph.
  const spanOrComment = /(?<!`)(`+)(?!`)((?:(?!\n[ \t]*\n)[\s\S])+?)(?<!`)\1(?!`)|<!--[\s\S]*?-->/g;
  for (const m of unfenced.matchAll(spanOrComment)) {
    if (m[1]) code.push({ line: unfenced.slice(0, m.index).split('\n').length, text: m[2], span: true });
  }
  return code.sort((a, b) => a.line - b.line);
}

/** A word of a command, or the inside of a quoted string, and where in the text it starts. */
interface Word { at: number; text: string }
interface Command { words: Word[]; quoted: Word[] }

/** The index of the quote that closes the one at `open`, on the same line; -1 when the line has none. */
function closingQuote(text: string, open: number): number {
  for (let i = open + 1; i < text.length && text[i] !== '\n'; i++) {
    if (text[i] === '\\' && text[open] === '"') i++;
    else if (text[i] === text[open]) return i;
  }
  return -1;
}

/**
 * The simple commands of a piece of shell: a line break, `;`, `&`, `|`, a
 * parenthesis or a backtick ends one, a `#` that begins a word starts a
 * comment, and a backslash at the end of a line joins the next line to it.
 */
function commandsIn(text: string): Command[] {
  const commands: Command[] = [];
  let command: Command = { words: [], quoted: [] };
  let word: Word | null = null;
  const endWord = (): void => {
    if (word) command.words.push(word);
    word = null;
  };
  const endCommand = (): void => {
    endWord();
    if (command.words.length > 0) commands.push(command);
    command = { words: [], quoted: [] };
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '\\' && text[i + 1] === '\n') {
      endWord();
      i++;
    } else if (c === ' ' || c === '\t') {
      endWord();
    } else if ('\n;&|()`'.includes(c)) {
      endCommand();
    } else if (c === '#' && word === null) {
      while (i + 1 < text.length && text[i + 1] !== '\n') i++;
    } else {
      word ??= { at: i, text: '' };
      if (c === '\\' && i + 1 < text.length) {
        word.text += text[++i];
        continue;
      }
      // A quote that does not close on its line is an apostrophe.
      const close = c === '"' || c === "'" ? closingQuote(text, i) : -1;
      if (close === -1) {
        word.text += c;
        continue;
      }
      const inside = text.slice(i + 1, close);
      command.quoted.push({ at: i + 1, text: inside });
      word.text += inside;
      i = close;
    }
  }
  endCommand();
  return commands;
}

const SHORTHANDS = ['test', 'start', 'stop', 'restart'];
/** The npm options whose value is the next word. Any other word that starts with a hyphen is an option by itself. */
const OPTIONS_WITH_A_VALUE = ['--prefix', '-C', '-w', '--workspace'];

/** What npm is asked to do by the words that follow it: the command as far as the script's name, and the name. */
function scriptAfterNpm(words: string[]): { command: string; script: string } | null {
  let i = 0;
  const skipOptions = (): void => {
    while (words[i]?.startsWith('-')) i += OPTIONS_WITH_A_VALUE.includes(words[i]) ? 2 : 1;
  };
  skipOptions();
  const subcommand = words[i++];
  if (SHORTHANDS.includes(subcommand)) return { command: `npm ${subcommand}`, script: subcommand };
  if (subcommand !== 'run' && subcommand !== 'run-script') return null;
  skipOptions();
  // `npm run` with no name lists the scripts and runs none.
  return i < words.length ? { command: `npm ${subcommand} ${words[i]}`, script: words[i] } : null;
}

interface Mention { at: number; command: string; script: string }

/**
 * The scripts a piece of shell asks npm to run, each with the place of its
 * `npm`. A quoted string is read as shell too, so `sh -c "npm run build"`
 * names one. In a command that names secretless-ai, what follows that name
 * is secretless-ai's argument and is not read.
 */
function scriptsInShell(text: string, base = 0): Mention[] {
  return commandsIn(text).flatMap(({ words, quoted }) => {
    const program = words.find(word => /(?:^|\/)secretless-ai(?:@\S+)?$/.test(word.text));
    const read = (word: Word): boolean => program === undefined || word.at < program.at;
    return [
      ...words.flatMap((word, i) => {
        if (word.text !== 'npm' || !read(word)) return [];
        const found = scriptAfterNpm(words.slice(i + 1).map(next => next.text));
        return found ? [{ at: base + word.at, ...found }] : [];
      }),
      ...quoted.filter(read).flatMap(inside => scriptsInShell(inside.text, base + inside.at)),
    ].sort((a, b) => a.at - b.at);
  });
}

interface Found { line: number; command: string; script: string }

/** Every npm script the code of a page names, with the line of the page its `npm` is on. */
function scriptsIn(markdown: string): Found[] {
  return codeIn(markdown).flatMap(({ line, text, span }) =>
    // A line break inside a code span is a space: Markdown shows the span on one line.
    scriptsInShell(span ? text.replace(/\n/g, ' ') : text).map(({ at, command, script }) => ({
      line: line + text.slice(0, at).split('\n').length - 1,
      command,
      script,
    })),
  );
}

const has = (scripts: Record<string, string>, name: string): boolean =>
  Object.prototype.hasOwnProperty.call(scripts, name);

/** One line for each script a page names that package.json lacks and no exemption covers. */
function check(page: string, markdown: string, scripts: Record<string, string>, exemptions: Exemption[] = EXEMPTIONS): string[] {
  return scriptsIn(markdown)
    .filter(({ script }) => !has(scripts, script))
    .filter(({ script }) => !exemptions.some(exemption => exemption.page === page && exemption.script === script))
    .map(({ line, command, script }) => `${page}:${line}: ${command}: package.json has no script "${script}"`);
}

const textOf = (page: string): string => fs.readFileSync(path.join(REPO_ROOT, page), 'utf-8');
const packageScripts = (): Record<string, string> => JSON.parse(textOf('package.json')).scripts;

describe('the pages that say how to build and test this repository from source', () => {
  it.each(PAGES)('%s: every npm script it names is a script of package.json', page => {
    const faults = check(page, textOf(page), packageScripts());
    expect(
      faults,
      `name a script package.json has, or remove the line:\n${faults.join('\n')}\npackage.json has: ${Object.keys(packageScripts()).join(', ')}`,
    ).toEqual([]);
  });

  it('finds the scripts of the build from source in docs/install.md', () => {
    // Guard against a reader that finds nothing, which would pass any page.
    expect(PAGES).toContain('docs/install.md');
    expect(scriptsIn(textOf('docs/install.md')).length).toBeGreaterThan(0);
  });

  it('reads every Markdown page under a folder, at any depth, and none when the folder is absent', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'docs-npm-scripts-'));
    try {
      fs.mkdirSync(path.join(root, 'docs', 'testing', 'deeper'), { recursive: true });
      fs.mkdirSync(path.join(root, 'docs', 'empty'));
      for (const name of ['b.md', 'a.md', 'notes.txt', path.join('deeper', 'c.md')]) {
        fs.writeFileSync(path.join(root, 'docs', 'testing', name), '');
      }
      expect(pagesUnder(root, 'docs/testing')).toEqual(['docs/testing/a.md', 'docs/testing/b.md', 'docs/testing/deeper/c.md']);
      expect(pagesUnder(root, 'docs/empty')).toEqual([]);
      expect(pagesUnder(root, 'docs/absent')).toEqual([]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it.each(EXEMPTIONS)('the exemption of "$script" in $page is still needed', ({ page, script }) => {
    expect(PAGES).toContain(page);
    expect(has(packageScripts(), script)).toBe(false);
    expect(scriptsIn(textOf(page)).map(found => found.script)).toContain(script);
  });
});

describe('the check itself, on text built here', () => {
  const scripts = { build: 'tsc', test: 'vitest run' };
  const checkText = (...lines: string[]): string[] => check('PAGE.md', lines.join('\n'), scripts, []);

  it('reports a script package.json does not have, with the page and the line', () => {
    expect(
      checkText(
        '# Build from source',
        '',
        '```bash',
        'npm install',
        'npm run build && npm run no-such-script',
        '```',
      ),
    ).toEqual(['PAGE.md:5: npm run no-such-script: package.json has no script "no-such-script"']);
  });

  it('reports each form: run, run-script, a shorthand, an inline span, an option before the name, a quoted command', () => {
    expect(
      checkText(
        'Run `npm run lint`, then `npm start`. A span may',
        'run `over a line: npm',
        'run-script docs`.',
        '',
        '~~~sh',
        'CI=1 npm --silent run -w packages/core bundle -- --watch   # then npm run commented',
        'npm run \\',
        '  format; npm stop | tee log; (npm restart)',
        'sh -c "npm run build && npm run quoted"',
        '~~~',
        '',
        '- In a list:',
        '',
        '  ```',
        '  npm run indented',
        '  ```',
      ),
    ).toEqual([
      'PAGE.md:1: npm run lint: package.json has no script "lint"',
      'PAGE.md:1: npm start: package.json has no script "start"',
      'PAGE.md:2: npm run-script docs: package.json has no script "docs"',
      'PAGE.md:6: npm run bundle: package.json has no script "bundle"',
      'PAGE.md:7: npm run format: package.json has no script "format"',
      'PAGE.md:8: npm stop: package.json has no script "stop"',
      'PAGE.md:8: npm restart: package.json has no script "restart"',
      'PAGE.md:9: npm run quoted: package.json has no script "quoted"',
      'PAGE.md:15: npm run indented: package.json has no script "indented"',
    ]);
  });

  it('passes a script that exists, an npm command that runs no script, and npm outside code', () => {
    expect(
      checkText(
        'Type npm run nothing in a sentence and no script is named. <!-- `npm run hidden` -->',
        'Use `npm test -- src/cli.test.ts`, `npm run build` or `npm run` to list them.',
        '',
        '```bash',
        'npm ci && npm install -g secretless-ai && npm link',
        'npm run-script build',
        'npm test',
        'pnpm run other; npx vitest run; npm view secretless-ai version; npm exec -- start',
        "echo it's done",
        '```',
      ),
    ).toEqual([]);
  });

  it('skips an npm command that is the argument of a secretless-ai command, and nothing after that command ends', () => {
    expect(
      checkText(
        'Start it with `secretless-ai run -- npm run dev`.',
        '',
        '```bash',
        'npx secretless-ai run --only API_KEY -- npm start',
        'npx --yes secretless-ai@1.2.3 run -- sh -c "npm run serve"',
        'npm run before && secretless-ai run -- npm run dev && npm run after',
        '```',
      ),
    ).toEqual([
      'PAGE.md:6: npm run before: package.json has no script "before"',
      'PAGE.md:6: npm run after: package.json has no script "after"',
    ]);
  });

  it('passes a script an exemption names, on the page it names and no other', () => {
    const exemptions = [{ page: 'PAGE.md', script: 'dev', reason: 'A script of the reader\'s project.' }];
    const text = '`npm run dev` and `npm run lint`';
    expect(check('PAGE.md', text, scripts, exemptions)).toEqual(['PAGE.md:1: npm run lint: package.json has no script "lint"']);
    expect(check('OTHER.md', text, scripts, exemptions)).toHaveLength(2);
  });
});
