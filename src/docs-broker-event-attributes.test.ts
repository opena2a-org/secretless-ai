import * as fs from 'fs';
import * as path from 'path';
import { describe, expect, it } from 'vitest';
import { DECISION_EVENTS_ENV } from './broker/daemon';
import { DECISION_EVENT_TABLE } from './broker/decision-event-table';

/**
 * The pages under docs/ against the event the broker writes for each decision on an agent's call.
 *
 * The event is off until an operator names a file for it, so a page has to name the setting, and
 * whoever reads the file needs each attribute's name on a page. This test holds that both are
 * there. The attribute names are the `attribute` rows of the table the broker writes its events
 * from, and the setting is the environment variable `startDaemon` reads, so there is no second
 * list here. What the one use-case page says of each row of that table is held to the code by
 * src/broker/decision-events.test.ts.
 */

const DOCS = path.join(__dirname, '..', 'docs');

/** The text of every Markdown page under docs/, its folders included. */
const PAGES: string[] = fs
  .readdirSync(DOCS, { recursive: true, encoding: 'utf-8' })
  .filter((name) => name.endsWith('.md'))
  .sort()
  .map((name) => fs.readFileSync(path.join(DOCS, name), 'utf-8'));

const ATTRIBUTES: string[] = DECISION_EVENT_TABLE
  .filter((row) => row.kind === 'attribute')
  .map((row) => String(row.upstream));

/** The name on its own: not as a part of a longer dotted, dashed or underscored name. */
function whole(name: string): RegExp {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`(?<![\\w.-])${escaped}(?![\\w-]|\\.\\w)`, 'g');
}

/** The names of `names` that no page writes. */
function missingFrom(pages: string[], names: string[]): string[] {
  return names.filter((name) => !pages.some((text) => text.search(whole(name)) !== -1));
}

describe('the pages under docs/ name what the broker\'s decision event carries', () => {
  it('the table has attributes and docs/ has pages', () => {
    expect(ATTRIBUTES.length).toBeGreaterThan(0);
    expect(PAGES.length).toBeGreaterThan(0);
  });

  it('every attribute of the event is on a page', () => {
    expect(
      missingFrom(PAGES, ATTRIBUTES),
      'attributes of the decision event no page under docs/ names: say what each holds, ' +
      'in docs/use-cases/broker-decision-events.md',
    ).toEqual([]);
  });

  it('the setting that turns the event on is on a page', () => {
    expect(
      missingFrom(PAGES, [DECISION_EVENTS_ENV]),
      'no page under docs/ names the setting that turns the decision event on: say how to set it, ' +
      'in docs/use-cases/broker-decision-events.md',
    ).toEqual([]);
  });

  it.each([...ATTRIBUTES, DECISION_EVENTS_ENV])('names %s when the pages lose it', (name) => {
    const names = [...ATTRIBUTES, DECISION_EVENTS_ENV];
    const without = PAGES.map((text) => text.replace(whole(name), ''));
    expect(missingFrom(without, names)).toEqual([name]);
    // A longer name that starts or ends with this one does not stand in for it.
    expect(missingFrom([...without, `\`${name}_x\` \`${name}.x\` \`x.${name}\``], names)).toEqual([name]);
  });
});
