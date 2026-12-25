import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

/**
 * A use-case page helps a reader only if docs/USE-CASES.md leads to it and the
 * links it carries open a file. These tests hold both, for the index and for
 * every page under docs/use-cases/. Anchors are not checked: only the file or
 * folder a link names.
 *
 * The same check runs against a small tree with planted faults, which shows
 * that it reports them.
 */

const REPO_ROOT = path.resolve(__dirname, '..');
const INDEX = 'docs/USE-CASES.md';
const PAGES_DIR = 'docs/use-cases';

interface Report {
  /** Pages under docs/use-cases/ that no chain of links from the index reaches. */
  unreachable: string[];
  /** `file: target` for each relative link whose target does not exist. */
  brokenLinks: string[];
}

/** The text with fenced code blocks, HTML comments and inline code removed: a link there is not a link. */
function withoutCode(markdown: string): string {
  let fence: string | null = null;
  const kept = markdown.split(/\r?\n/).map(line => {
    if (fence !== null) {
      const close = line.match(/^[\s>]*(`{3,}|~{3,})\s*$/);
      if (close && close[1][0] === fence[0] && close[1].length >= fence.length) fence = null;
      return '';
    }
    const open = line.match(/^[\s>]*(`{3,}(?=[^`]*$)|~{3,})/);
    if (open) {
      fence = open[1];
      return '';
    }
    return line;
  });
  return kept
    .join('\n')
    .replace(/<!--[\s\S]*?-->/g, '')
    .split(/\n[ \t]*\n/)
    .map(paragraph => paragraph.replace(/(?<!`)(`+)(?!`)[\s\S]*?(?<!`)\1(?!`)/g, 'code'))
    .join('\n\n');
}

/** The targets of the relative links of a Markdown text, as written: inline links, images and reference definitions. */
function relativeLinks(markdown: string): string[] {
  const text = withoutCode(markdown);
  const inline = /\]\(\s*(<[^<>\n]*>|(?:[^\s()]|\([^\s()]*\))+)(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)/g;
  const definition = /^ {0,3}\[[^\]\n]+\]:\s*(<[^<>\n]*>|\S+)/gm;
  return [...text.matchAll(inline), ...text.matchAll(definition)]
    .map(match => match[1].replace(/^<(.*)>$/, '$1'))
    .filter(target => !/^(?:https?:|mailto:|#)/i.test(target));
}

/** The path from the root that a link in `file` names, without its anchor. */
function resolveLink(file: string, target: string): string {
  const withoutAnchor = target.replace(/#.*$/, '');
  let decoded = withoutAnchor;
  try {
    decoded = decodeURIComponent(withoutAnchor);
  } catch {
    // A stray percent sign is part of the name.
  }
  return path.posix.join(path.posix.dirname(file), decoded).replace(/\/$/, '');
}

/**
 * Whether the path names a file or folder inside the root, in the same letter
 * case: a macOS disk opens `Page.md` for `page.md`, and GitHub does not.
 */
function existsInTree(root: string, relPath: string): boolean {
  if (relPath === '.') return true;
  let dir = root;
  for (const name of relPath.split('/')) {
    if (name === '..') return false;
    if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) return false;
    if (!fs.readdirSync(dir).includes(name)) return false;
    dir = path.join(dir, name);
  }
  return fs.existsSync(dir);
}

/** Every .md file under a folder of the root, as paths from the root. */
function markdownFilesUnder(root: string, relDir: string): string[] {
  return fs
    .readdirSync(path.join(root, relDir), { withFileTypes: true })
    .flatMap(entry => {
      const relPath = `${relDir}/${entry.name}`;
      if (entry.isDirectory()) return markdownFilesUnder(root, relPath);
      return entry.name.endsWith('.md') ? [relPath] : [];
    })
    .sort();
}

function checkUseCases(root: string): Report {
  const pages = markdownFilesUnder(root, PAGES_DIR);
  const links = new Map(
    [INDEX, ...pages].map(file => [file, relativeLinks(fs.readFileSync(path.join(root, file), 'utf-8'))]),
  );

  const reached = new Set([INDEX]);
  // A Set visits what is added while it is walked, so this follows each page once.
  for (const file of reached) {
    for (const target of links.get(file)!) {
      const linked = resolveLink(file, target);
      if (links.has(linked)) reached.add(linked);
    }
  }

  return {
    unreachable: pages.filter(page => !reached.has(page)),
    brokenLinks: [...links].flatMap(([file, targets]) =>
      targets
        .filter(target => !existsInTree(root, resolveLink(file, target)))
        .map(target => `${file}: ${target}`),
    ),
  };
}

describe('docs/USE-CASES.md and the pages under docs/use-cases/', () => {
  it('reaches every page from the index', () => {
    const { unreachable } = checkUseCases(REPO_ROOT);
    expect(unreachable, `not reachable from ${INDEX}:\n${unreachable.join('\n')}`).toEqual([]);
  });

  it('links only to files and folders that exist', () => {
    const { brokenLinks } = checkUseCases(REPO_ROOT);
    expect(brokenLinks, `links whose target does not exist:\n${brokenLinks.join('\n')}`).toEqual([]);
  });
});

describe('the check itself, on a tree with planted faults', () => {
  let root: string;

  const write = (relPath: string, ...lines: string[]) => {
    fs.mkdirSync(path.dirname(path.join(root, relPath)), { recursive: true });
    fs.writeFileSync(path.join(root, relPath), lines.join('\n') + '\n');
  };

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'secretless-use-cases-'));
    write('docs/install.md', '# Install');
    write(INDEX, '# Use cases', '', '| [First](use-cases/first.md) | one |');
    write('docs/use-cases/first.md', 'Then [second](second.md#a-part), or [install](../install.md).');
    write('docs/use-cases/second.md', 'Back to [the pages](../use-cases/).');
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('reports nothing when each page is reached, directly or through another page', () => {
    expect(checkUseCases(root)).toEqual({ unreachable: [], brokenLinks: [] });
  });

  it('names a page no reached page links to, also when unreached pages link to each other', () => {
    write('docs/use-cases/island.md', 'See [the other](more/island-two.md) and [first](first.md).');
    write('docs/use-cases/more/island-two.md', 'See [the island](../island.md).');
    expect(checkUseCases(root)).toEqual({
      unreachable: ['docs/use-cases/island.md', 'docs/use-cases/more/island-two.md'],
      brokenLinks: [],
    });
  });

  it('names the file and the target of a link to a missing file', () => {
    write(INDEX, '[First](use-cases/first.md) and [gone](use-cases/gone.md)');
    write(
      'docs/use-cases/second.md',
      '[`code` as text](missing.md#part "Title"), ![image](../images/none.png), [case](First.md),',
      '[outside](../../../elsewhere.md) and [by reference][ref].',
      '',
      '[ref]: ../no-such-page.md',
    );
    expect(checkUseCases(root)).toEqual({
      unreachable: [],
      brokenLinks: [
        'docs/USE-CASES.md: use-cases/gone.md',
        'docs/use-cases/second.md: missing.md#part',
        'docs/use-cases/second.md: ../images/none.png',
        'docs/use-cases/second.md: First.md',
        'docs/use-cases/second.md: ../../../elsewhere.md',
        'docs/use-cases/second.md: ../no-such-page.md',
      ],
    });
  });

  it('skips web and mail links, anchors, and anything inside code', () => {
    write(
      'docs/use-cases/second.md',
      '[a](http://example.com/x.md) [b](https://example.com/y.md) [c](mailto:someone@example.com) [d](#a-part)',
      'Written as `[e](in-a-span.md)`.',
      '',
      '1. A step:',
      '   ````markdown',
      '   ```',
      '   [f](in-a-fence.md)',
      '   ````',
      '',
      '~~~',
      '[g](in-a-tilde-fence.md)',
      '~~~',
    );
    expect(checkUseCases(root)).toEqual({ unreachable: [], brokenLinks: [] });
  });

  it('does not count a link inside a fenced code block as leading to a page', () => {
    write('docs/use-cases/quoted.md', '# Quoted');
    write('docs/use-cases/second.md', '```markdown', '[quoted](quoted.md)', '```');
    expect(checkUseCases(root).unreachable).toEqual(['docs/use-cases/quoted.md']);
  });
});
