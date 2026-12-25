/**
 * Reading the sample output in a Markdown page and the output of a command it
 * documents, for the tests that compare the two: docs-sample-output.test.ts
 * and first-run-checklist.test.ts.
 */
import * as fs from 'fs';

/** A fenced block: the 0-based line its fence opens on, the fence's language and the lines inside. */
export interface Block { start: number; language: string; body: string[] }

export function fencedBlocks(text: string): { lines: string[]; blocks: Block[] } {
  const lines = text.split('\n');
  const blocks: Block[] = [];
  let open: Block | null = null;
  lines.forEach((line, i) => {
    if (/^```/.test(line)) {
      if (open) {
        blocks.push(open);
        open = null;
      } else {
        open = { start: i, language: line.slice(3).trim(), body: [] };
      }
    } else if (open) {
      (open as Block).body.push(line);
    }
  });
  return { lines, blocks };
}

/** What a user sees: no colour, the temporary HOME shown as the doc's, no trailing blanks. */
export function normalize(output: string, home?: string): string {
  let text = output.replace(/\x1b\[[0-9;]*m/g, '');
  if (home) {
    for (const form of new Set([fs.realpathSync(home), home])) text = text.split(form).join('/Users/you');
  }
  return text
    .split('\n')
    .map(line => line.replace(/\s+$/, ''))
    .join('\n')
    .replace(/^\n+/, '')
    .replace(/\n+$/, '');
}
