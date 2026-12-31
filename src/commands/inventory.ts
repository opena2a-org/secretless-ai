import * as os from 'os';
import { assistants } from '../assistants';
import { takeInventory } from '../inventory';
import type { Inventory, InventoryChange, InventoryItem } from '../inventory';
import { secretlessHome } from '../mcp/pins';
import { listedName } from '../secret-value';

const MARKS: Record<InventoryChange, string> = {
  new: '+',
  changed: '!',
  unchanged: '=',
  removed: '-',
  'not-compared': '?',
  unreadable: '?',
};

function count(files: InventoryItem[], change: InventoryChange): number {
  return files.filter((item) => item.change === change).length;
}

function printFiles(title: string, files: InventoryItem[]): void {
  console.log(`  ${title}\n`);
  if (files.length === 0) console.log('    none found');
  const names = new Map(assistants().map(({ id, name }) => [id, name]));
  for (const item of files) {
    const why = item.reason === undefined ? '' : ` (${item.reason})`;
    console.log(`    ${MARKS[item.change]} ${listedName(item.path)}: ${item.change}${why}`);
    if (item.kind !== null) console.log(`        ${item.kind}, ${item.assistants.map((id) => names.get(id)).join(', ')}`);
    if (item.sha256 !== null) console.log(`        ${item.sha256}`);
  }
  console.log();
}

function summary(inventory: Inventory) {
  const { files } = inventory;
  return {
    files: files.filter((item) => item.change !== 'removed').length,
    new: count(files, 'new'),
    changed: count(files, 'changed'),
    unchanged: count(files, 'unchanged'),
    removed: count(files, 'removed'),
    unreadable: count(files, 'unreadable'),
  };
}

/** `inventory [--json]`: exit 0 when everything found was hashed, compared and recorded, and 1 otherwise. */
export function runInventory(options: { json: boolean }): number {
  const inventory = takeInventory({ project: process.cwd(), home: os.homedir(), dataDir: secretlessHome() });
  const counts = summary(inventory);
  const exitCode = inventory.problems.length > 0 || counts.unreadable > 0 ? 1 : 0;
  if (options.json) {
    console.log(JSON.stringify({ ...inventory, summary: counts }, null, 2));
    return exitCode;
  }
  console.log('\n  Secretless Inventory: skills and instruction files\n');
  printFiles(`Project: ${listedName(inventory.project)}`, inventory.files.filter((item) => item.scope === 'project'));
  printFiles(`Home: ${listedName(inventory.home)}`, inventory.files.filter((item) => item.scope === 'home'));
  for (const problem of inventory.problems) console.log(`  ? ${listedName(problem)}.`);
  if (inventory.problems.length > 0) console.log();
  console.log(
    `  ${counts.files} file(s): ${counts.new} new, ${counts.changed} changed, ${counts.unchanged} unchanged, ${counts.removed} removed`
    + `${counts.unreadable > 0 ? `, ${counts.unreadable} not readable` : ''}.`,
  );
  console.log(inventory.lastListed === null
    ? '  This project was not listed before.\n'
    : `  Compared with the listing of ${inventory.lastListed}.\n`);
  return exitCode;
}
