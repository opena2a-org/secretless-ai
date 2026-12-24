/**
 * Reading a command line as a POSIX shell would, without starting one, for the
 * tests that run a line the tool prints or a doc shows: fix-lines-runnable.test.ts
 * and readme-walk.test.ts.
 */

export type Words = { words: string[] } | { refused: string };

/**
 * The words a POSIX shell makes of `text`, read to its end or to two spaces.
 * No shell is started. With `to` set to `'end'` two spaces separate words like
 * one, for a line of a doc that pads its words into columns.
 */
export function shellWords(text: string, to: 'two spaces' | 'end' = 'two spaces'): Words {
  const words: string[] = [];
  let word: string | undefined;
  const add = (part: string): void => { word = (word ?? '') + part; };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === ' ' || c === '\t') {
      if (word !== undefined) words.push(word);
      word = undefined;
      if (to === 'two spaces' && text[i + 1] === ' ') break;
      continue;
    }
    if (c === "'") {
      const end = text.indexOf("'", i + 1);
      if (end === -1) return { refused: 'a single quote is not closed' };
      add(text.slice(i + 1, end));
      i = end;
      continue;
    }
    if (c === '"') {
      let part = '';
      let j = i + 1;
      for (; j < text.length && text[j] !== '"'; j++) {
        if (text[j] === '\\' && '$`"\\'.includes(text[j + 1] ?? '')) { part += text[++j]; continue; }
        if (text[j] === '$' || text[j] === '`') return { refused: `a shell expands "${text[j]}" inside double quotes` };
        part += text[j];
      }
      if (j >= text.length) return { refused: 'a double quote is not closed' };
      add(part);
      i = j;
      continue;
    }
    if (c === '\\') {
      if (i + 1 >= text.length) return { refused: 'the line ends in a backslash' };
      add(text[++i]);
      continue;
    }
    if ('|&;<>()'.includes(c)) return { refused: `a shell reads "${c}" as an operator` };
    if ('$`'.includes(c)) return { refused: `a shell expands "${c}"` };
    if ('*?[{}!'.includes(c)) return { refused: `a shell reads "${c}" as a pattern or a history reference` };
    if ((c === '#' || c === '~') && word === undefined) return { refused: `a shell reads "${c}" at the start of a word` };
    add(c);
  }
  if (word !== undefined) words.push(word);
  return { words };
}

/** `line` without the comment a shell drops from it: a `#` that starts a word, outside quotes. */
export function withoutComment(line: string): string {
  let quote = '';
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = '';
    } else if (c === '\\') {
      i++;
    } else if (c === "'" || c === '"') {
      quote = c;
    } else if (c === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i);
    }
  }
  return line;
}
