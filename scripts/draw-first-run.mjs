#!/usr/bin/env node
/**
 * draw-first-run.mjs: the picture under Quick start in README.md.
 *
 * It runs the README's first command in a new empty folder, then the command
 * the first one's last line names, and draws the end of that run as text in an
 * SVG file. Both run as the built CLI, started with node. HOME is a new empty
 * folder, the environment is built from nothing, the OS key store and
 * telemetry are off, and a connection either command tries to open ends it
 * with exit 97. It needs node and git, and nothing that is not in this
 * repository.
 *
 * Usage:
 *   node scripts/draw-first-run.mjs
 *       Builds dist/ from the source, runs the two commands and writes
 *         docs/images/first-run.svg    the picture
 *         docs/images/first-run.txt    the same lines as text
 *         docs/images/first-run.json   the record: commands, exits, version,
 *                                      commit, files
 *       and the README block between the demo:first-run markers. It refuses
 *       when a source file of the build, or this script, has an uncommitted
 *       change, so the commit the record names holds what was run.
 *
 *   node scripts/draw-first-run.mjs --check [--picture FILE]
 *       Runs the two commands on the build in dist/ and writes nothing. Exits
 *       1, naming each fault, when the picture or its text version differs
 *       from the one this run gives, or when the picture shows an output line
 *       the run did not print. --picture reads another file in place of the
 *       committed picture.
 *
 * The picture is still. It holds no time, no random value and no path of the
 * machine it was drawn on, so the same run gives the same bytes. The time, the
 * version and the commit are in the record.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SELF = 'scripts/draw-first-run.mjs';
const PICTURE = 'docs/images/first-run.svg';
const TEXT = 'docs/images/first-run.txt';
const RECORD = 'docs/images/first-run.json';
const README = 'README.md';
const QUICK_START_CAPTURE = 'docs/captures/quick-start.txt';
const BLOCK_START = '<!-- demo:first-run:start -->';
const BLOCK_END = '<!-- demo:first-run:end -->';
const TOOL = 'secretless-ai';

/** The blocks of output, set apart by blank lines, that the picture shows from the end of the first command. */
const BLOCKS_SHOWN = 3;
const EARLIER_NOT_SHOWN = '[earlier lines not shown]';
const OUTPUT_NOT_SHOWN = '[output not shown]';

/** What the build reads. Tests are not built, so an edit to one does not count. */
const BUILD_SOURCES = [
  'src', 'package.json', 'package-lock.json', 'tsconfig.json', SELF,
  ':(exclude,glob)src/**/*.test.ts', ':(exclude,glob)src/**/*.test-support.ts',
];

class Refusal extends Error {}

const read = file => fs.readFileSync(path.join(ROOT, file), 'utf8');
const sha256 = data => createHash('sha256').update(data).digest('hex');
const pkg = () => JSON.parse(read('package.json'));
const git = (...args) => execFileSync('git', ['-C', ROOT, ...args], { encoding: 'utf8' }).trim();

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

/** The first line of the README's first bash block. */
function firstCommand() {
  const block = read(README).match(/^```bash\n([^\n]+)\n/m);
  if (!block) throw new Refusal(`${README} holds no bash block with a first command`);
  return block[1].trim();
}

/** The words the CLI receives for `npx secretless-ai ...`, a line with nothing a shell would change. */
function argvOf(command) {
  const words = command.split(' ');
  if (words[0] !== 'npx' || words[1] !== TOOL || !/^[\w@ .-]+$/.test(command)) {
    throw new Refusal(`"${command}" is not "npx ${TOOL}" and plain words`);
  }
  return words.slice(2);
}

/**
 * Loaded before the CLI, and before any node it starts: a socket that connects
 * ends the process with exit 97, so a run that finished with exit 0 opened no
 * connection.
 */
const NO_NETWORK = `data:text/javascript,${encodeURIComponent([
  "import net from 'node:net';",
  "import { writeSync } from 'node:fs';",
  'net.Socket.prototype.connect = () => { writeSync(2, "a connection was tried\\n"); process.exit(97); };',
].join('\n'))}`;

/** Run the README's first command in a new empty folder, then the command its last line names in the same one. */
function firstRun() {
  const cli = path.join(ROOT, pkg().bin[TOOL]);
  if (!fs.existsSync(cli)) throw new Refusal(`${pkg().bin[TOOL]} is not built: run npm run build first`);
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'first-run-'));
  try {
    const [project, home, bin, scratch] = ['project', 'home', 'bin', 'tmp'].map(name => path.join(base, name));
    for (const dir of [project, home, bin, scratch]) fs.mkdirSync(dir);
    fs.symlinkSync(process.execPath, path.join(bin, 'node'));
    const env = {
      HOME: home,
      XDG_CONFIG_HOME: path.join(home, '.config'),
      PATH: bin,
      TMPDIR: scratch,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      SECRETLESS_OS_KEYCHAIN: 'off',
      NODE_OPTIONS: `--import=${NO_NETWORK}`,
    };
    const run = command => {
      const outFile = path.join(base, 'output');
      const fd = fs.openSync(outFile, 'w');
      // One file for both streams, so their order is the terminal's.
      const { status } = spawnSync(process.execPath, [cli, ...argvOf(command)], {
        cwd: project, env, stdio: ['ignore', fd, fd], timeout: 60_000,
      });
      fs.closeSync(fd);
      const lines = fs.readFileSync(outFile, 'utf8').split('\n').map(line => line.trimEnd());
      if (status !== 0) throw new Refusal(`\`${command}\` ended with ${status} in an empty folder:\n${lines.join('\n')}`);
      for (const line of lines) {
        if (line.includes(base) || line.includes(fs.realpathSync(base))) throw new Refusal(`\`${command}\` printed a path of this machine: ${line}`);
      }
      while (lines.length > 0 && lines[0] === '') lines.shift();
      while (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
      return { command, lines, exitCode: status };
    };

    const first = run(firstCommand());
    const named = (first.lines[first.lines.length - 1] ?? '').match(/^\s*Next: (\S.*)$/);
    if (!named) throw new Refusal(`the last line of \`${first.command}\` names no next command`);
    return [first, run(named[1])];
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

/** The last `BLOCKS_SHOWN` blocks of an output. */
function lastBlocks(lines) {
  let from = lines.length;
  for (let blocks = 0; from > 0; from--) {
    if (lines[from - 1] === '' && ++blocks === BLOCKS_SHOWN) break;
  }
  return lines.slice(from);
}

/** What the picture and the text version show, top to bottom. */
function shown([first, next]) {
  const tail = lastBlocks(first.lines);
  return [
    { kind: 'command', text: `$ ${first.command}` },
    ...(tail.length < first.lines.length ? [{ kind: 'note', text: EARLIER_NOT_SHOWN }] : []),
    { kind: 'gap' },
    ...tail.map(text => (text === '' ? { kind: 'gap' } : { kind: 'output', text })),
    { kind: 'gap' },
    { kind: 'exit', text: `[exit ${first.exitCode}]` },
    { kind: 'gap' },
    { kind: 'command', text: `$ ${next.command}` },
    { kind: 'note', text: OUTPUT_NOT_SHOWN },
    { kind: 'exit', text: `[exit ${next.exitCode}]` },
  ];
}

// ---------------------------------------------------------------------------
// The picture
// ---------------------------------------------------------------------------

// Units of the viewBox: the picture is 360 wide and its type is 12, so at 360
// points wide the type is 12 points. A character of the usual monospace fonts
// is 0.6 of the type size wide; textLength holds each row to that width in any
// font a viewer has.
const WIDTH = 360;
const TYPE = 12;
const ADVANCE = 7.2;
const COLUMNS = 48;
const MARGIN = 7.2;
const ROW = 17;
const GAP = 9;
const PAD = 12;
/** The width the file asks for on a wide page. */
const SHOWN_WIDTH = 480;

// A card of its own colour with a border, so the text has the same ground on a
// light page and on a dark one.
const CARD = { fill: '#161b22', stroke: '#8b949e' };
const INK = { command: '#ffffff', output: '#e6edf3', note: '#adbac7', exit: '#7ee787' };

const n = value => String(Number(value.toFixed(2)));
const escapeXml = text => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const unescapeXml = text => text.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');

/** A line as rows of at most `COLUMNS` characters, broken at single spaces; a row after the first is set in by four more, so it does not read as a line of its own. */
function rowsOf(line) {
  const indent = line.length - line.trimStart().length;
  const rows = [];
  let at = indent;
  let rest = line.slice(indent);
  while (at + rest.length > COLUMNS) {
    let cut = -1;
    for (let i = 1; i <= COLUMNS - at && i < rest.length - 1; i++) {
      if (rest[i] === ' ' && rest[i - 1] !== ' ' && rest[i + 1] !== ' ') cut = i;
    }
    if (cut === -1) throw new Refusal(`no space to break this line at within ${COLUMNS} characters: ${line}`);
    rows.push({ at, text: rest.slice(0, cut) });
    rest = rest.slice(cut + 1);
    at = indent + 4;
  }
  rows.push({ at, text: rest });
  return rows;
}

/** One `<g>` per line of `items`, one `<text>` per row of it. */
function draw(items) {
  const body = [];
  let y = PAD;
  for (const { kind, text } of items) {
    if (kind === 'gap') { y += GAP; continue; }
    body.push(`  <g class="${kind}" fill="${INK[kind]}">`);
    for (const row of rowsOf(text)) {
      y += ROW;
      body.push(
        `    <text x="${n(MARGIN + row.at * ADVANCE)}" y="${n(y - 4)}" textLength="${n(row.text.length * ADVANCE)}"`
        + ` lengthAdjust="spacingAndGlyphs" xml:space="preserve">${escapeXml(row.text)}</text>`,
      );
    }
    body.push('  </g>');
  }
  const height = y + PAD;
  const commands = items.filter(item => item.kind === 'command').map(item => item.text.slice(2));
  const exits = items.filter(item => item.kind === 'exit').map(item => item.text.slice(6, -1));
  const width = SHOWN_WIDTH;
  const svg = [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${WIDTH} ${height}" width="${width}" height="${n(height * width / WIDTH)}" role="img" aria-labelledby="title">`,
    `  <title id="title">${escapeXml(`In an empty folder ${commands.map((c, i) => `${c} ends with exit ${exits[i]}`).join(', and ')}`)}</title>`,
    `  <rect x="0.5" y="0.5" width="${WIDTH - 1}" height="${height - 1}" rx="6" fill="${CARD.fill}" stroke="${CARD.stroke}"/>`,
    `  <g font-family="Menlo, Consolas, 'DejaVu Sans Mono', 'Liberation Mono', monospace" font-size="${TYPE}">`,
    ...body.map(line => `  ${line}`),
    '  </g>',
    '</svg>',
    '',
  ].join('\n');
  return { svg, width, height: Number(n(height * width / WIDTH)) };
}

/** The lines a picture shows, read back from what it draws: the kind, the indent from x, and the rows joined at the space they were broken at. */
function readPicture(svg) {
  return [...svg.matchAll(/<g class="(\w+)"[^>]*>([\s\S]*?)<\/g>/g)].map(([, kind, inner]) => {
    const rows = [...inner.matchAll(/<text x="([\d.]+)"[^>]*>([^<]*)<\/text>/g)];
    const indent = rows.length === 0 ? 0 : Math.round((Number(rows[0][1]) - MARGIN) / ADVANCE);
    return { kind, text: ' '.repeat(indent) + rows.map(row => unescapeXml(row[2])).join(' ') };
  });
}

/** The same lines as text, each command from its `$` line to its `[exit N]` line. */
const asText = items => `${items.map(item => (item.kind === 'gap' ? '' : item.text)).join('\n')}\n`;

/** What is wrong with a picture and a text version for this run; empty when they are the ones it gives. */
function problems(run, picture, text, pictureName = PICTURE) {
  const found = [];
  const items = shown(run);
  const printed = new Set(run.flatMap(({ lines }) => lines));
  const own = new Set(items.filter(item => item.kind !== 'gap' && item.kind !== 'output').map(item => `${item.kind} ${item.text}`));
  const drawn = readPicture(picture);
  if (drawn.length === 0) found.push(`${pictureName}: no line can be read from it`);
  for (const { kind, text: line } of drawn) {
    if (kind === 'output' ? !printed.has(line) : !own.has(`${kind} ${line}`)) {
      found.push(`${pictureName}: shows ${kind === 'output' ? 'an output line' : `a ${kind} line`} the run did not give: "${line}"`);
    }
  }
  if (picture !== draw(items).svg) found.push(`${pictureName}: differs from the picture this run gives; run node ${SELF}`);
  if (text !== asText(items)) found.push(`${TEXT}: differs from the text this run gives; run node ${SELF}`);
  return found;
}

// ---------------------------------------------------------------------------
// The record and the README block
// ---------------------------------------------------------------------------

/** The caption under the picture; src/tape.test-support.ts writes the same one from the record. */
const caption = record =>
  `Run with ${record.tool} ${record.version} on ${record.ranAtUtc.slice(0, 10)}${record.prerelease ? ' (pre-release build)' : ''}:`
  + ` in an empty folder ${record.commands.map(c => `\`${c.split(' ')[2]}\``).join(' and then ')} exit 0.`;

function writeAll() {
  const changed = git('status', '--porcelain', '--', ...BUILD_SOURCES);
  if (changed !== '') throw new Refusal(`git status reports uncommitted changes to what is built and run; commit them first:\n${changed}`);
  const lines = read(README).split('\n');
  const [from, to] = [lines.indexOf(BLOCK_START), lines.indexOf(BLOCK_END)];
  if (from === -1 || to < from) throw new Refusal(`${README} holds no ${BLOCK_START} ... ${BLOCK_END} block to show the picture in`);

  const commit = git('rev-parse', 'HEAD');
  const { version } = pkg();
  const tags = git('tag', '--points-at', commit).split('\n');
  execFileSync(process.execPath, [path.join(ROOT, 'node_modules/typescript/bin/tsc')], { cwd: ROOT, stdio: 'inherit' });

  const ranAtUtc = `${new Date().toISOString().slice(0, 19)}Z`;
  const run = firstRun();
  const items = shown(run);
  const { svg, width, height } = draw(items);
  const text = asText(items);
  const script = sha256(read(SELF));
  const record = {
    // The keys every recording's sidecar starts with (schema demo-sidecar/2), in its order. The
    // ones a still picture has no value for (a duration, a pace, a narration) are null.
    schema: 'demo-sidecar/2',
    surfaceClass: 'terminal',
    tool: TOOL,
    version,
    // false for a build of the commit the tag v<version> names.
    prerelease: !tags.includes(`v${version}`),
    script: SELF,
    scriptSha256: script,
    recorder: { name: SELF, version: null, container: null },
    commands: run.map(r => r.command),
    steps: run.map((r, i) => ({ id: `s${i + 1}`, title: r.command, anchorFrame: null })),
    fixture: 'a new empty project directory, and a new empty home directory',
    // The script makes the two directories itself, so its digest is the fixture's: see fixtureScript.
    fixtureSha: script,
    fixtureUncommittedChanges: 0,
    ranAtUtc,
    durationSeconds: null,
    outputs: { svg: { path: PICTURE, bytes: Buffer.byteLength(svg), sha256: sha256(svg), width, height }, capture: TEXT },
    capture: TEXT,
    narration: null,
    pace: null,
    exitCodes: run.map(r => r.exitCode),
    meteredCostUsd: 0,
    // The keys below are this repository's own.
    commit,
    builtFromCommit: commit,
    quickStartCaptureSha256: sha256(read(QUICK_START_CAPTURE)),
    fixtureScript: SELF,
    keychain: 'off',
    network: 'refused',
    // The lines the picture leaves out are marked in it.
    edits: ['hard cuts and labelled skips'],
    columns: COLUMNS,
    environment: { telemetry: 'off', runAs: 'the built CLI, started with node' },
  };
  fs.writeFileSync(path.join(ROOT, PICTURE), svg);
  fs.writeFileSync(path.join(ROOT, TEXT), text);
  fs.writeFileSync(path.join(ROOT, RECORD), `${JSON.stringify(record, null, 2)}\n`);
  lines.splice(from, to - from + 1,
    BLOCK_START,
    `![${TOOL} init, then status, in an empty folder](${PICTURE})`,
    caption(record),
    `[Text version](${TEXT}) · [How it was made](${RECORD})`,
    BLOCK_END);
  fs.writeFileSync(path.join(ROOT, README), lines.join('\n'));
  console.log(`wrote ${PICTURE}, ${TEXT}, ${RECORD} and the block in ${README}, from commit ${commit}`);
}

function main(args) {
  if (args.length === 0) { writeAll(); return 0; }
  const known = args[0] === '--check' && (args.length === 1 || (args.length === 3 && args[1] === '--picture'));
  if (!known) {
    console.error(`usage: node ${SELF} [--check [--picture FILE]]`);
    return 2;
  }
  const picture = args[2] === undefined ? read(PICTURE) : fs.readFileSync(args[2], 'utf8');
  const found = problems(firstRun(), picture, read(TEXT), args[2] === undefined ? PICTURE : 'the picture given');
  for (const problem of found) console.error(problem);
  if (found.length === 0) console.log(`${PICTURE} and ${TEXT} are what this run gives`);
  return found.length === 0 ? 0 : 1;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (err) {
  if (!(err instanceof Refusal)) throw err;
  console.error(`${path.basename(SELF)}: ${err.message}`);
  process.exitCode = 1;
}
