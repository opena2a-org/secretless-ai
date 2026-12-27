import { describe, it, expect } from 'vitest';
import { spawnSync } from 'child_process';
import { createHash } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { admitsVersion, isUnpublishedPrevious, recordingRange } from './recording-version.test-support';
import { defaultTranscriptDir } from './transcript';
import {
  REPO_ROOT, typedCommands, tapeSteps, tapeSeconds, typingSpeedMs, DEMO_START, DEMO_END, demoCaption,
  FIRST_RUN_START, FIRST_RUN_END, FIRST_RUN_RECORD, firstRunCaption,
} from './tape.test-support';
import { closingCommand, firstScreenEnd, pageCommands } from './readme-walk.test-support';
import { CREDENTIAL_PATTERNS } from './patterns';

/**
 * A recording is a rendered file: nobody reads a diff of a GIF, and nothing in
 * the picture says which build drew it. The render script writes a sidecar
 * beside the recording that names the build, the fixture, the commands and the
 * files, and these tests hold that sidecar to the repository. An edit to the
 * tape or the fixture that is not followed by a render fails here. So does a
 * change to the quick-start capture, once a render has recorded that file's
 * hash. The version the sidecar names may be the one in package.json, the last
 * release before it, or one between the two, so the recording is at most one
 * release behind.
 *
 * The recording is also held to a pace a viewer can follow: typing they can
 * read, a pause before each command runs, each screen held for the time its
 * output and its spoken sentence take, and a terminal small enough to stay
 * legible in a README column. docs/vhs/README.md shows it, with a caption the
 * render script writes from the sidecar.
 *
 * The README's Quick start shows a still picture of a first run in an empty
 * folder, drawn by a script that needs no container. The second half of this
 * file holds that picture and its record to what the recording is held to, and
 * draws the picture again.
 *
 *   docs/vhs/record-init.sh         renders the tape and writes the sidecar
 *   scripts/draw-first-run.mjs      draws the picture and writes its record
 */

const SIDECAR = 'docs/vhs/init.json';
const TAPE = 'docs/vhs/init.tape';
const CAPTURE = 'docs/vhs/init-capture.txt';
const NARRATION = 'docs/vhs/init.narration.json';
const RECORDING = 'docs/vhs/init.gif';
const FIXTURE_SCRIPT = 'docs/vhs/setup-fixture.sh';
const VHS_PATCH = 'docs/vhs/docker/vhs-0.12.0-render-context.patch';
const RENDER_SCRIPT = 'docs/vhs/record-init.sh';
/** What `init` prints, in full: the README links it, and the recording shows the same command. */
const QUICK_START_CAPTURE = 'docs/captures/quick-start.txt';
const README = 'README.md';
/** The page that shows the recording, and its image line; docs/vhs/record-init.sh writes the same line. */
const RECORDING_PAGE = 'docs/vhs/README.md';
const IMAGE_LINE = '![secretless-ai init sets up a project, then verify checks it](init.gif)';

/** The keys every recording's sidecar starts with (schema demo-sidecar/2), in this order; this repository's own keys follow them. */
const SCHEMA_KEYS = [
  'schema', 'surfaceClass', 'tool', 'version', 'prerelease', 'script', 'scriptSha256', 'recorder',
  'commands', 'steps', 'fixture', 'fixtureSha', 'fixtureUncommittedChanges', 'ranAtUtc', 'durationSeconds',
  'outputs', 'capture', 'narration', 'pace', 'exitCodes', 'meteredCostUsd',
];

const read = (file: string) => fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8');
const bytes = (file: string) => fs.statSync(path.join(REPO_ROOT, file)).size;
const sha256 = (file: string) => createHash('sha256').update(fs.readFileSync(path.join(REPO_ROOT, file))).digest('hex');
const sidecar = () => JSON.parse(read(SIDECAR));
const narration = () => JSON.parse(read(NARRATION)) as { steps: Array<{ id: string; text: string }>; [key: string]: unknown };
const wordCount = (text: string) => text.split(/\s+/).filter(Boolean).length;

/** The lines of `page` from `startMarker` to `endMarker`, both included; each is there once. */
function blockOf(page: string, startMarker: string, endMarker: string): string[] {
  const lines = read(page).split('\n');
  expect(lines.filter(line => line === startMarker), `${page} holds ${startMarker} once`).toHaveLength(1);
  expect(lines.filter(line => line === endMarker), `${page} holds ${endMarker} once`).toHaveLength(1);
  const start = lines.indexOf(startMarker);
  const end = lines.indexOf(endMarker);
  expect(end, `${endMarker} follows ${startMarker}`).toBeGreaterThan(start);
  return lines.slice(start, end + 1);
}

/** The block of docs/vhs/README.md that shows the recording. */
const demoBlock = (): string[] => blockOf(RECORDING_PAGE, DEMO_START, DEMO_END);

/** What each typed command printed in the text capture, between its `$` line and its `[exit N]` line, in order. */
function captureBlocks(file = CAPTURE): string[][] {
  const blocks: string[][] = [];
  let block: string[] | null = null;
  for (const line of read(file).split('\n')) {
    if (line.startsWith('$ ')) block = [];
    else if (block && /^\[exit \d+\]$/.test(line)) {
      blocks.push(block);
      block = null;
    } else if (block) block.push(line);
  }
  return blocks;
}

/** The `Type@<speed>` overrides a tape shows on screen, in milliseconds; a hidden one is not seen. */
function shownTypingOverridesMs(tape: string): number[] {
  const speeds: number[] = [];
  let hidden = false;
  for (const line of tape.split('\n')) {
    if (/^Hide\b/.test(line)) hidden = true;
    else if (/^Show\b/.test(line)) hidden = false;
    else if (!hidden) {
      const speed = line.match(/^Type@(\S+)\s/);
      if (speed) speeds.push(Math.round(tapeSeconds(speed[1]) * 1000));
    }
  }
  return speeds;
}

/** Whether a tape hides anything after the first command it shows: a cut from one screen to the next. */
function hidesAfterFirstCommand(tape: string): boolean {
  let hidden = false;
  let shown = false;
  for (const line of tape.split('\n')) {
    if (/^Hide\b/.test(line)) {
      if (shown) return true;
      hidden = true;
    } else if (/^Show\b/.test(line)) hidden = false;
    else if (!hidden && /^Type(?:@\S+)?\s/.test(line)) shown = true;
  }
  return false;
}

/**
 * What a recording never shows: a path under a home directory, which names the
 * machine and often the person it was rendered on, or a numbered phase. Each
 * path pattern is put together from parts so this file does not hold the text
 * it looks for.
 */
const under = (directory: string) => `${directory}/`;
const MACHINE_WORDS = new RegExp([under('/Users'), under('/home'), under('~'), 'phase [0-9]'].join('|'));

/**
 * The lines of the tool's own output that write a directory under the home
 * directory in its shell shorthand, in the same words on every machine:
 * `verify` states its scope above every result, and `init` names the
 * directory Claude Code keeps its transcripts in when that directory does not
 * exist yet, as in a new home. Each is read from the source that prints it,
 * so the capture may carry those lines as printed and no other, and the
 * allowance ends when a line does.
 */
function homeShorthandLines(): string[] {
  const scope = read('src/commands/core.ts').match(/c\.dim\('(Scope: [^']+)'\)/);
  expect(scope, 'runVerify prints its scope').not.toBeNull();
  const watcher = read('src/commands/transcript.ts').match(
    /console\.log\(`\s*(Transcript watcher not installed: no transcript directory yet\. Claude Code creates )\$\{displayDir\(dirs\[0\]\)\}( at its first session\.)`\)/,
  );
  expect(watcher, 'init names the transcript directory it did not find').not.toBeNull();
  const transcripts = ['~', ...path.relative(os.homedir(), defaultTranscriptDir({})).split(path.sep)].join('/');
  return [scope![1], `${watcher![1]}${transcripts}${watcher![2]}`];
}

/**
 * What is wrong with the quick-start capture's hash in the sidecar under
 * `root`, or null. The render records the hash of the capture it started
 * beside, so a capture that changed since then means the recording can show
 * output the tool no longer prints. A sidecar rendered before the script
 * recorded the hash has no such field and is not held to it.
 */
function staleQuickStartCapture(root: string): string | null {
  const recorded = JSON.parse(fs.readFileSync(path.join(root, SIDECAR), 'utf-8')).quickStartCaptureSha256;
  if (recorded === undefined) return null;
  const current = createHash('sha256').update(fs.readFileSync(path.join(root, QUICK_START_CAPTURE))).digest('hex');
  return recorded === current ? null : `${QUICK_START_CAPTURE} changed after the render: run ${RENDER_SCRIPT}`;
}

describe('the recorded walkthrough and its sidecar', () => {
  /** The versions the committed recording may show. */
  const admitted = () => recordingRange(JSON.parse(read('package.json')).version, read('CHANGELOG.md'));

  it('names a version no older than the last release and no newer than package.json', () => {
    // The sidecar's version is what the installed build reported inside the
    // render container. A release can raise package.json before a render, and
    // a second release without one fails here.
    const { version } = sidecar();
    const range = admitted();
    expect(
      admitsVersion(range, version),
      `${SIDECAR} names ${version}, outside ${range.previous} to ${range.current}: run ${RENDER_SCRIPT}`,
    ).toBe(true);
  });

  it('shows the published package when it names the last release', () => {
    const s = sidecar();
    const range = admitted();
    expect(
      isUnpublishedPrevious(range, s),
      `${SIDECAR} names ${s.version}, the last release before ${range.current}, and does not show the published package: run ${RENDER_SCRIPT}`,
    ).toBe(false);
  });

  it('admits the versions from the last dated CHANGELOG heading below package.json up to package.json, in number order', () => {
    const changelog = (...versions: string[]) =>
      ['# Changelog', '## [Unreleased]', ...versions.map(version => `## [${version}] - 2026-01-02`)].join('\n\n');
    const verdicts = (current: string, headings: string[], versions: string[]) => {
      const range = recordingRange(current, changelog(...headings));
      return versions.map(version => `${version} ${admitsVersion(range, version) ? 'admitted' : 'refused'}`);
    };

    // The release commit, with the recording of the build before it.
    expect(verdicts('0.24.0', ['0.24.0', '0.23.0'], ['0.22.1', '0.23.0', '0.23.1', '0.24.0', '0.24.1']))
      .toEqual(['0.22.1 refused', '0.23.0 admitted', '0.23.1 admitted', '0.24.0 admitted', '0.24.1 refused']);
    // package.json raised, and no heading for it yet.
    expect(verdicts('0.23.1', ['0.23.0', '0.22.1'], ['0.22.1', '0.23.0', '0.23.1']))
      .toEqual(['0.22.1 refused', '0.23.0 admitted', '0.23.1 admitted']);
    // A recording left two releases behind.
    expect(verdicts('0.25.0', ['0.25.0', '0.24.0', '0.23.0'], ['0.23.1', '0.24.0']))
      .toEqual(['0.23.1 refused', '0.24.0 admitted']);
    // 10 is above 9, which it is not as text, in the bounds and among the headings.
    expect(verdicts('0.10.0', ['0.9.0'], ['0.9.0', '0.10.0'])).toEqual(['0.9.0 admitted', '0.10.0 admitted']);
    expect(recordingRange('0.11.0', changelog('0.9.0', '0.10.0')).previous).toBe('0.10.0');
    // A text that is not a version is in no range.
    expect(verdicts('0.24.0', ['0.23.0'], ['', 'unknown', '0.23'])).toEqual([' refused', 'unknown refused', '0.23 refused']);
  });

  it('has no range to admit without a dated CHANGELOG heading below package.json', () => {
    expect(() => recordingRange('0.24.0', '## [Unreleased]\n\n## [0.24.0] - 2026-01-02\n')).toThrow('CHANGELOG.md');
    expect(() => recordingRange('0.24.0', '## [0.23.0]\n\n## [0.22.0] - TBD\n'), 'headings without a date').toThrow('CHANGELOG.md');
    expect(() => recordingRange('next', '## [0.23.0] - 2026-01-02\n')).toThrow('package.json');
  });

  it('can tell the published package of the last release from another build of it', () => {
    const range = recordingRange('0.24.0', '## [0.24.0] - 2026-01-03\n\n## [0.23.0] - 2026-01-02\n');
    const npmIntegrity = 'sha512-of-the-package';
    expect(isUnpublishedPrevious(range, { version: '0.23.0', prerelease: false, npmIntegrity })).toBe(false);
    expect(isUnpublishedPrevious(range, { version: '0.23.0', prerelease: true, npmIntegrity }), 'a pre-release').toBe(true);
    expect(isUnpublishedPrevious(range, { version: '0.23.0', prerelease: false }), 'no integrity').toBe(true);
    // A build after the last release may be a pack of a commit.
    expect(isUnpublishedPrevious(range, { version: '0.23.1', prerelease: true })).toBe(false);
    expect(isUnpublishedPrevious(range, { version: '0.24.0', prerelease: true })).toBe(false);
  });

  it('lists the commands the tape types on screen, in order', () => {
    const typed = typedCommands(read(TAPE));
    expect(typed.length).toBeGreaterThan(0);
    expect(sidecar().commands).toEqual(typed);
  });

  it('pairs each typed command with its output in the text capture', () => {
    const capture = read(CAPTURE).split('\n');
    expect(capture.filter(line => line.startsWith('$ ')).map(line => line.slice(2))).toEqual(sidecar().commands);
    expect(capture.filter(line => /^\[exit \d+\]$/.test(line)).map(line => Number(line.slice(6, -1)))).toEqual(sidecar().exitCodes);
  });

  it('can tell a home-directory path and a numbered phase from ordinary output', () => {
    // Pinned in both directions before the real files are read.
    for (const line of [`cd ${under('/Users')}name/project`, `${under('/home')}name`, `ls ${under('~')}project`, 'phase 2']) {
      expect(MACHINE_WORDS.test(line), line).toBe(true);
    }
    for (const line of ['    + .claude/settings.json (99 deny patterns)', 'export HOME=/work/new-home', '$ npx secretless-ai init']) {
      expect(MACHINE_WORDS.test(line), line).toBe(false);
    }
    const printed = homeShorthandLines();
    expect(printed).toHaveLength(2);
    for (const line of printed) expect(MACHINE_WORDS.test(line), line).toBe(true);
  });

  it('shows no home-directory path and no numbered phase in the tape, the text capture, the narration or the block of the page that shows it', () => {
    const offenders: string[] = [];
    const check = (file: string, lines: string[], printedByTheTool: string[] = []): void => {
      lines.forEach((line, i) => {
        if (MACHINE_WORDS.test(line) && !printedByTheTool.includes(line.trim())) offenders.push(`${file}:${i + 1}: ${line.trim()}`);
      });
    };
    check(TAPE, read(TAPE).split('\n'));
    check(CAPTURE, read(CAPTURE).split('\n'), homeShorthandLines());
    check(NARRATION, narration().steps.map(step => step.text));
    check(RECORDING_PAGE, demoBlock());
    expect(offenders).toEqual([]);
  });

  it('is shown on docs/vhs/README.md between the demo:init markers, captioned from its sidecar, with links to the text version and the sidecar', () => {
    // The caption names the build the recording shows and the day it was
    // rendered. The render script writes it from the sidecar, whose version is
    // held above to the range from the last release to package.json, so the
    // caption is at most one release behind.
    const block = demoBlock();
    expect(block).toHaveLength(5);
    expect(block[1]).toBe(IMAGE_LINE);
    expect(block[2]).toBe(demoCaption(sidecar()));
    expect(block[3]).toContain('](init-capture.txt)');
    expect(block[3]).toContain('](init.json)');
    // Shown there once, and on the README nowhere: its second command exits 1.
    const page = read(RECORDING_PAGE);
    expect(page.split('\n').filter(line => line.includes('(init.gif)'))).toEqual([IMAGE_LINE]);
    expect(read(README)).not.toContain(RECORDING);
    expect(sidecar().exitCodes).toEqual([0, 1]);
    expect(page).toContain("a project that already holds one assistant's folder, an empty `.claude/`, where `verify` ends with exit 1");
  });

  it('has a render script that says it needs a container service', () => {
    expect(read(RENDER_SCRIPT).split('\n').filter(line => line.includes('needs a running container service'))).toHaveLength(1);
  });

  it('captions a recording with the tool, the version and the date of its render, and a pre-release build as one', () => {
    // Pinned in both directions, so the README test above cannot pass on a
    // caption that drops the pre-release note or keeps it after a release.
    const render = { tool: 'secretless-ai', version: '1.2.3', ranAtUtc: '2026-01-02T03:04:05Z' };
    expect(demoCaption({ ...render, prerelease: false })).toBe('Recorded with secretless-ai 1.2.3 on 2026-01-02');
    expect(demoCaption({ ...render, prerelease: true })).toBe('Recorded with secretless-ai 1.2.3 on 2026-01-02 (pre-release build)');
  });

  it('keeps the recording that the README published with 0.23.0 embeds', () => {
    // The README published with 0.23.0 embeds this file by a path relative to
    // the repository:
    //   npm view secretless-ai@0.23.0 readme | grep -n secretless-ai-demo.gif
    // It can go once a version whose README does not embed it is published,
    // which is when this prints 0:
    //   npm view secretless-ai readme | grep -c secretless-ai-demo.gif
    expect(fs.existsSync(path.join(REPO_ROOT, 'docs/secretless-ai-demo.gif'))).toBe(true);
  });

  it('was rendered from the tape, the fixture and the patch the repository carries', () => {
    const s = sidecar();
    expect(s.tape).toBe(TAPE);
    expect(s.tapeSha256, `${TAPE} changed after the render: run docs/vhs/record-init.sh`).toBe(sha256(TAPE));
    expect(s.fixtureScript).toBe(FIXTURE_SCRIPT);
    expect(s.fixtureSha, `${FIXTURE_SCRIPT} changed after the render: run docs/vhs/record-init.sh`).toBe(sha256(FIXTURE_SCRIPT));
    expect(s.fixtureUncommittedChanges).toBe(0);
    expect(s.vhsPatchSha256).toBe(sha256(VHS_PATCH));
    expect(s.environment.vhs.patchSha256).toBe(s.vhsPatchSha256);
    // The GIF the README shows, by its digest, at the size the render measured.
    expect(s.outputs.gif).toEqual({
      path: RECORDING,
      bytes: bytes(RECORDING),
      sha256: sha256(RECORDING),
      width: s.renderedPixelSize.width,
      height: s.renderedPixelSize.height,
      frames: s.gifFrames,
    });
    // At most 1200 px wide, so a README column scales it down and never crops it.
    expect(s.outputs.gif.width).toBeLessThanOrEqual(1200);
    expect(s.outputs.capture).toBe(CAPTURE);
  });

  it('was rendered beside the quick-start capture the repository carries, when it records that hash', () => {
    expect(staleQuickStartCapture(REPO_ROOT)).toBeNull();
  });

  it('can tell a quick-start capture that changed after the render from one that did not', () => {
    // Pinned on copies in a temporary directory, so it holds whether or not
    // the committed sidecar records the hash yet.
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'recording-sidecar-'));
    try {
      for (const file of [SIDECAR, QUICK_START_CAPTURE]) {
        fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
        fs.copyFileSync(path.join(REPO_ROOT, file), path.join(root, file));
      }
      const { quickStartCaptureSha256: _recorded, ...withoutHash } = sidecar();
      const writeSidecar = (fields: object) => fs.writeFileSync(path.join(root, SIDECAR), JSON.stringify({ ...withoutHash, ...fields }));

      writeSidecar({ quickStartCaptureSha256: sha256(QUICK_START_CAPTURE) });
      expect(staleQuickStartCapture(root), 'the hash matches').toBeNull();

      fs.appendFileSync(path.join(root, QUICK_START_CAPTURE), 'a line init prints now\n');
      expect(staleQuickStartCapture(root), 'the capture changed after the render')
        .toBe('docs/captures/quick-start.txt changed after the render: run docs/vhs/record-init.sh');

      writeSidecar({ quickStartCaptureSha256: '' });
      expect(staleQuickStartCapture(root), 'an empty hash is not a missing one').not.toBeNull();

      writeSidecar({});
      expect(staleQuickStartCapture(root), 'a sidecar from before the hash was recorded').toBeNull();
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('starts with the keys of the demo-sidecar/2 schema, in its order', () => {
    const s = sidecar();
    expect(Object.keys(s).slice(0, SCHEMA_KEYS.length)).toEqual(SCHEMA_KEYS);
    expect(s.schema).toBe('demo-sidecar/2');
    expect(s.surfaceClass).toBe('terminal');
    expect(s.script).toBe(TAPE);
    expect(s.scriptSha256, `${TAPE} changed after the render: run docs/vhs/record-init.sh`).toBe(sha256(TAPE));
    expect(s.recorder).toEqual({ name: 'vhs', version: s.environment.vhs.version, container: 'docs/vhs/docker/Dockerfile' });
    expect(s.capture).toBe(CAPTURE);
    expect(s.narration).toBe(NARRATION);
    expect(Object.keys(s.outputs)).toEqual(['gif', 'mp4', 'webm', 'frames', 'capture']);
  });

  it('says whether the build it shows is a release, and never calls the published package a pre-release', () => {
    // The README caption says "pre-release build" from this field.
    const s = sidecar();
    expect(typeof s.prerelease).toBe('boolean');
    if (s.npmIntegrity) expect(s.prerelease).toBe(false);
  });

  it('holds the digest of the tape under scriptSha256 and tapeSha256, the two fields that name the tape, and under no other field', () => {
    // A digest is read as the digest of the file its field names, so the
    // tape's digest under another name says that file is the tape.
    const tapeDigest = sha256(TAPE);
    const holders: string[] = [];
    const walk = (value: unknown, at: string): void => {
      if (value === tapeDigest) holders.push(at);
      else if (value && typeof value === 'object') {
        for (const [key, inner] of Object.entries(value)) walk(inner, at ? `${at}.${key}` : key);
      }
    };
    walk(sidecar(), '');
    expect(holders).toEqual(['scriptSha256', 'tapeSha256']);
    expect([sidecar().script, sidecar().tape]).toEqual([TAPE, TAPE]);
  });

  it('names one build: the published package by its integrity, or the commit it was packed from', () => {
    const s = sidecar();
    expect(s.tool).toBe('secretless-ai');
    expect([s.npmIntegrity, s.packedFromCommit].filter(Boolean)).toHaveLength(1);
    if (s.npmIntegrity) expect(s.npmIntegrity).toMatch(/^sha512-/);
    else expect(s.packedFromCommit).toMatch(/^[0-9a-f]{40}$/);
  });

  it('names the commit the render started from, whichever build it shows, and a packed build was packed from it', () => {
    // A render of the published package names no packed commit, so without
    // this field nothing in the sidecar says which checkout ran the tape.
    const s = sidecar();
    expect(s.commit).toMatch(/^[0-9a-f]{40}$/);
    if (s.packedFromCommit) expect(s.packedFromCommit).toBe(s.commit);
  });

  it('records the terminal the tape sets, 100 to 120 columns by 24 to 30 rows, on a host named laptop with no keychain', () => {
    const s = sidecar();
    const set = (name: string) => Number(read(TAPE).match(new RegExp(`^Set ${name} (\\d+)$`, 'm'))![1]);
    expect([s.columns, s.rows, s.framerate]).toEqual([set('Columns'), set('Rows'), set('Framerate')]);
    // 40 rows at font 14 render 774 px tall, and a README column scales that
    // down until the type is under 10 px; 28 rows keep it legible.
    expect([s.columns, s.rows, s.framerate]).toEqual([110, 28, 10]);
    expect(s.columns).toBeGreaterThanOrEqual(100);
    expect(s.columns).toBeLessThanOrEqual(120);
    expect(s.rows).toBeGreaterThanOrEqual(24);
    expect(s.rows).toBeLessThanOrEqual(30);
    expect(s.hostname).toBe('laptop');
    expect(s.keychain).toBe('none');
    expect(s.fixturePath).not.toMatch(MACHINE_WORDS);
    expect(s.fixtureHome).not.toMatch(MACHINE_WORDS);
  });

  it('stays inside the budgets: a minute of wall clock, 3.0 MB of GIF, 1.5 MB of MP4, no metered spend', () => {
    const s = sidecar();
    expect(s.wallClockSeconds).toBeGreaterThan(0);
    expect(s.wallClockSeconds).toBeLessThanOrEqual(60);
    expect(s.durationSeconds).toBeGreaterThan(0);
    expect(s.durationSeconds).toBeLessThanOrEqual(s.wallClockSeconds);
    expect(s.outputs.gif.bytes).toBeLessThanOrEqual(3_000_000);
    expect(s.outputs.mp4.bytes).toBeGreaterThan(0);
    expect(s.outputs.mp4.bytes).toBeLessThanOrEqual(1_500_000);
    expect(s.meteredCostUsd).toBe(0);
    expect(s.gifsicle).toContain('-O3 --lossy=40');
  });

  it('keeps the MP4 out of the repository and says which file it was', () => {
    const s = sidecar();
    expect(s.outputs.mp4.path.startsWith('docs/vhs/out/')).toBe(true);
    expect(s.outputs.mp4.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(read('.gitignore').split('\n')).toContain('docs/vhs/out/');
  });

  it('gives a web page an MP4 that plays before it has all arrived, and a VP9 WebM, neither of them committed', () => {
    // faststart: the MP4's index (moov) comes before its media (mdat), so a
    // <video> element starts playing while the file downloads. The WebM is
    // the element's second source.
    const s = sidecar();
    expect(s.outputs.mp4.faststart).toBe(true);
    expect(s.outputs.webm).toEqual({
      path: 'docs/vhs/out/init.webm',
      bytes: expect.any(Number),
      sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
      committed: false,
    });
    expect(s.outputs.webm.bytes).toBeGreaterThan(0);
  });

  it('says how the recording differs from a plain run, in the words agreed for that and no others', () => {
    const allowed = ['setup not shown', 'waits shortened', 'hard cuts and labelled skips'];
    const s = sidecar();
    expect(Array.isArray(s.edits)).toBe(true);
    expect(s.edits.filter((edit: string) => !allowed.includes(edit))).toEqual([]);
    // The tape hides its setup, so the sidecar has to say so.
    expect(/^Hide\b/m.test(read(TAPE))).toBe(s.edits.includes('setup not shown'));
    // A Hide after the first command shown cuts from one screen to the next
    // without showing how, so the sidecar has to say that too.
    expect(hidesAfterFirstCommand(read(TAPE))).toBe(s.edits.includes('hard cuts and labelled skips'));
  });

  it('can tell a cut after the first command from a hidden setup, and reads a tape duration in its units', () => {
    // Pinned in both directions before the real tape is read.
    const setupOnly = ['Hide', 'Type "cd /work/project && clear"', 'Enter', 'Show', 'Type "npx secretless-ai init"', 'Enter'];
    expect(hidesAfterFirstCommand(setupOnly.join('\n'))).toBe(false);
    expect(hidesAfterFirstCommand([...setupOnly, 'Hide', 'Type "clear"', 'Enter', 'Show'].join('\n'))).toBe(true);
    expect([tapeSeconds('800ms'), tapeSeconds('9.5s'), tapeSeconds('2'), tapeSeconds('1m')]).toEqual([0.8, 9.5, 2, 60]);
  });

  it('reads the steps of a tape: the command each types, its pause before Enter, its anchor frame and its hold', () => {
    const tape = [
      'Set TypingSpeed 120ms',
      'Hide',
      'Type@10ms "cd /work/project && clear"',
      'Enter',
      'Show',
      'Sleep 1s',
      '# step: s1',
      'Type "npx secretless-ai init"',
      'Sleep 800ms',
      'Enter',
      'Wait',
      'Screenshot docs/vhs/init-s1.png',
      'Sleep 9.5s',
      'Hide',
      'Type@10ms "clear"',
      'Enter',
      'Sleep 300ms',
      'Show',
      '# step: s2',
      'Type "npx secretless-ai verify"',
      'Enter',
      'Sleep 2s',
      'Sleep 500ms',
    ].join('\n');
    expect(tapeSteps(tape)).toEqual([
      { id: 's1', command: 'npx secretless-ai init', preEnterMs: 800, anchorFrame: 'docs/vhs/init-s1.png', holdSeconds: 9.5 },
      { id: 's2', command: 'npx secretless-ai verify', preEnterMs: null, anchorFrame: null, holdSeconds: 2.5 },
    ]);
    expect(typingSpeedMs(tape)).toBe(120);
    expect(shownTypingOverridesMs(tape)).toEqual([]);
    expect(shownTypingOverridesMs('Type@40ms "npx secretless-ai init"')).toEqual([40]);
  });

  it('names its steps alike in the tape, the narration and the sidecar, each typing one command and taking an anchor frame the repository carries', () => {
    const tape = read(TAPE);
    const steps = tapeSteps(tape);
    const s = sidecar();
    const ids = steps.map(step => step.id);
    expect(ids.length).toBeGreaterThan(0);
    expect(new Set(ids).size).toBe(ids.length);
    // Every command the tape types on screen is a step of its own.
    expect(steps.map(step => step.command)).toEqual(typedCommands(tape));
    expect(narration().steps.map(step => step.id)).toEqual(ids);
    expect(s.steps).toEqual(steps.map(step => ({ id: step.id, title: step.command, anchorFrame: step.anchorFrame })));
    for (const step of s.steps) {
      expect(step.anchorFrame, step.id).toMatch(/^docs\/vhs\/[a-z0-9-]+\.png$/);
      expect(fs.existsSync(path.join(REPO_ROOT, step.anchorFrame)), step.anchorFrame).toBe(true);
    }
    expect(s.outputs.frames).toEqual(s.steps.map((step: { anchorFrame: string }) => step.anchorFrame));
  });

  it('carries a narration for each step, written for the version the recording shows', () => {
    // The narration sizes each hold now, and is the text of the audio later.
    const n = narration();
    expect(n.schema).toBe('demo-narration/1');
    expect(n.tool).toBe('secretless-ai');
    expect(n.version).toBe(sidecar().version);
    expect(n.wordsPerMinute).toBe(150);
    for (const step of n.steps) expect(wordCount(step.text), step.id).toBeGreaterThan(0);
  });

  it('records the pace the tape sets, at a speed a viewer can read and with a pause before each command runs', () => {
    const tape = read(TAPE);
    const steps = tapeSteps(tape);
    const typed = typedCommands(tape);
    const pace = sidecar().pace;
    expect(pace).toEqual({
      typingSpeedMs: typingSpeedMs(tape),
      preEnterHoldMs: Math.min(...steps.map(step => step.preEnterMs ?? 0)),
      minHoldSeconds: Math.min(...steps.map(step => step.holdSeconds)),
      maxLineChars: Math.max(...typed.map(line => line.length)),
    });
    // 100 to 140 ms a character: the viewer reads a command as it appears.
    // A speed set on one typed line is held to the same range; hidden typing
    // is not seen.
    for (const speed of [pace.typingSpeedMs, ...shownTypingOverridesMs(tape)]) {
      expect(speed).toBeGreaterThanOrEqual(100);
      expect(speed).toBeLessThanOrEqual(140);
    }
    // 600 to 1000 ms after the last character, so the whole command is seen
    // before it runs.
    for (const step of steps) {
      expect(step.preEnterMs, `${step.id}: the Sleep before Enter`).not.toBeNull();
      expect(step.preEnterMs!, step.id).toBeGreaterThanOrEqual(600);
      expect(step.preEnterMs!, step.id).toBeLessThanOrEqual(1000);
    }
    // A typed line a viewer can take in at once.
    expect(pace.maxLineChars).toBeLessThanOrEqual(72);
  });

  it('holds each step on screen for the time its output and its spoken sentence take, and for at most 12 s', () => {
    // At least 3 s, 1 s for every 4 lines the step prints, and the step's
    // sentence at the narration's words a minute plus 0.5 s, so the audio can
    // be added later without a new render. Past 12 s a screen is too much to
    // take in, and the step shows less instead.
    const steps = tapeSteps(read(TAPE));
    const blocks = captureBlocks();
    const n = narration();
    expect(blocks).toHaveLength(steps.length);
    const wordsPerSecond = (n.wordsPerMinute as number) / 60;
    const outOfRange = steps.flatMap((step, i) => {
      const needed = Math.max(3, blocks[i].length / 4, wordCount(n.steps[i].text) / wordsPerSecond + 0.5);
      return step.holdSeconds >= needed && step.holdSeconds <= 12
        ? []
        : [`${step.id}: holds ${step.holdSeconds} s; needs ${needed.toFixed(2)} s to 12 s`];
    });
    expect(outOfRange).toEqual([]);
  });

  it('is at most 45 s long, as the first recording a reader meets', () => {
    expect(sidecar().durationSeconds).toBeLessThanOrEqual(45);
  });

  it('carries every field a reader of a sidecar looks for', () => {
    const s = sidecar();
    const fields = [
      'tape', 'tapeSha256', 'commands', 'tool', 'version', 'commit', 'ranAtUtc',
      'fixture', 'fixtureSha', 'fixtureUncommittedChanges', 'fixturePath', 'hostname',
      'columns', 'rows', 'framerate', 'gifsicle', 'gifFrames', 'gifFullScreenFrames',
      'renderedPixelSize', 'outputs', 'durationSeconds', 'wallClockSeconds',
      'meteredCostUsd', 'vhsPatchSha256', 'edits', 'keychain',
    ];
    expect(fields.filter(field => s[field] === undefined)).toEqual([]);
    expect(s.ranAtUtc).toMatch(/^20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    expect(Array.isArray(s.outputs.frames)).toBe(true);
    for (const frame of s.outputs.frames) expect(fs.existsSync(path.join(REPO_ROOT, frame)), frame).toBe(true);
  });
});

const DRAW_SCRIPT = 'scripts/draw-first-run.mjs';
const PICTURE = 'docs/images/first-run.svg';
const PICTURE_TEXT = 'docs/images/first-run.txt';
/** The image line of the README block; scripts/draw-first-run.mjs writes the same line. */
const PICTURE_LINE = `![secretless-ai init, then status, in an empty folder](${PICTURE})`;
const DRAW_AGAIN = `run node ${DRAW_SCRIPT}`;

/** Run the drawing script and return its exit code and what it printed. */
function drawScript(...args: string[]): { status: number | null; stdout: string; stderr: string } {
  return spawnSync(process.execPath, [path.join(REPO_ROOT, DRAW_SCRIPT), ...args], { cwd: REPO_ROOT, encoding: 'utf-8' });
}

describe('the picture of a first run under Quick start and its record', () => {
  const record = () => JSON.parse(read(FIRST_RUN_RECORD));
  const picture = () => read(PICTURE);
  const admitted = () => recordingRange(JSON.parse(read('package.json')).version, read('CHANGELOG.md'));

  /**
   * The lines the picture draws, by the class of their group: a line's rows
   * joined at the space each was broken at, its indent left out. Read here and
   * not by the drawing script, so the two cannot be wrong in the same way.
   */
  function drawnLines(kind: string): string[] {
    const text = (row: string) => row.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
    return picture().split('<g class="').slice(1)
      .filter(group => group.startsWith(`${kind}"`))
      .map(group => [...group.slice(0, group.indexOf('</g>')).matchAll(/>([^<>\n]+)<\/text>/g)].map(m => text(m[1])).join(' '));
  }

  describe.skipIf(process.platform === 'win32')('drawn again', () => {
    it('is, byte for byte, what a run of the built command gives now', () => {
      const r = drawScript('--check');
      expect(r.stderr).toBe('');
      expect(r.status).toBe(0);
    });

    it('fails on a picture with an output line the run did not print, on one that differs elsewhere, and names each', () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'first-run-planted-'));
      try {
        const planted = (from: string, to: string) => {
          expect(picture().split(from), from).toHaveLength(2);
          const file = path.join(dir, 'planted.svg');
          fs.writeFileSync(file, picture().replace(from, to));
          return drawScript('--check', '--picture', file);
        };
        const line = planted('>Status: secretless-ai status<', '>Status: every key is safe<');
        expect(line.status).toBe(1);
        expect(line.stderr).toContain('shows an output line the run did not give: "    Status: every key is safe"');
        expect(line.stderr).toContain('differs from the picture this run gives');

        const part = planted('>creates ', '>');
        expect(part.status).toBe(1);
        expect(part.stderr, 'a line with a word left out is not a whole line').toContain('shows an output line the run did not give: "  Transcript watcher');

        const colour = planted('fill="#161b22"', 'fill="#161b23"');
        expect(colour.status).toBe(1);
        expect(colour.stderr.trim()).toBe(`the picture given: differs from the picture this run gives; ${DRAW_AGAIN}`);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });

    it('is drawn from a run that is ended at the first connection it tries to open', () => {
      // The guard is read from the script and put on a process that connects.
      const source = read(DRAW_SCRIPT);
      expect(source).toContain('NODE_OPTIONS: `--import=${NO_NETWORK}`,');
      const guard = source.match(/const NO_NETWORK = `data:text\/javascript,\$\{encodeURIComponent\(\[([\s\S]*?)\]\.join/);
      expect(guard).not.toBeNull();
      const lines = [...guard![1].matchAll(/^ {2}(["'])(.*)\1,$/gm)].map(m => m[2].replace(/\\\\/g, '\\'));
      expect(lines).toHaveLength(3);
      const r = spawnSync(process.execPath, [
        `--import=data:text/javascript,${encodeURIComponent(lines.join('\n'))}`, '-e', "require('net').connect(9, '127.0.0.1')",
      ], { encoding: 'utf-8' });
      expect(r.stderr).toContain('a connection was tried');
      expect(r.status).toBe(97);
    });
  });

  it('shows the first command of the README, the last lines the quick-start capture holds, and the command they end on, each with exit 0', () => {
    const capture = read(QUICK_START_CAPTURE).split('\n').map(line => line.trim()).filter(Boolean);
    const output = drawnLines('output');
    expect(output.length).toBeGreaterThan(3);
    expect(output).toEqual(capture.slice(-output.length));

    const first = pageCommands(read(README))[0].command;
    const next = closingCommand(output.join('\n'));
    expect(record().commands).toEqual([first, next]);
    expect(drawnLines('command')).toEqual([`$ ${first}`, `$ ${next}`]);
    expect(record().exitCodes).toEqual([0, 0]);
    expect(drawnLines('exit')).toEqual(['[exit 0]', '[exit 0]']);
    // Nothing else is drawn but the two marks for lines left out.
    expect(drawnLines('note')).toEqual(['[earlier lines not shown]', '[output not shown]']);
    expect(picture().match(/<text /g)!.length).toBe(picture().match(/<\/text>/g)!.length);
    expect(picture().match(/<g class="(\w+)"/g)!.length).toBe(output.length + 6);
  });

  it('pairs each command with its lines and its exit in the text version', () => {
    const lines = read(PICTURE_TEXT).split('\n');
    expect(lines.filter(line => line.startsWith('$ ')).map(line => line.slice(2))).toEqual(record().commands);
    expect(lines.filter(line => /^\[exit \d+\]$/.test(line)).map(line => Number(line.slice(6, -1)))).toEqual(record().exitCodes);
    const [init, status] = captureBlocks(PICTURE_TEXT).map(block => block.map(line => line.trim()).filter(Boolean));
    expect(init).toEqual(['[earlier lines not shown]', ...drawnLines('output')]);
    expect(status).toEqual(['[output not shown]']);
  });

  it('is shown under Quick start of the README, on its first screen, captioned from its record, with links to the text version and the record', () => {
    const block = blockOf(README, FIRST_RUN_START, FIRST_RUN_END);
    expect(block).toHaveLength(5);
    expect(block[1]).toBe(PICTURE_LINE);
    expect(block[2]).toBe(firstRunCaption(record()));
    expect(block[3]).toContain(`](${PICTURE_TEXT})`);
    expect(block[3]).toContain(`](${FIRST_RUN_RECORD})`);

    const lines = read(README).split('\n');
    const quickStart = lines.indexOf('## Quick start');
    const nextHeading = lines.findIndex((line, i) => i > quickStart && /^#{1,6} /.test(line));
    expect(quickStart).toBeGreaterThan(-1);
    expect(lines.indexOf(FIRST_RUN_START)).toBeGreaterThan(quickStart);
    expect(lines.indexOf(FIRST_RUN_END), 'no heading stands between Quick start and the picture').toBeLessThan(nextHeading);
    expect(lines.indexOf(FIRST_RUN_END) + 1).toBeLessThan(firstScreenEnd(read(README)));
    // Shown there, and linked from nowhere else on the page.
    expect(lines.filter(line => line.includes(`(${PICTURE})`))).toEqual([PICTURE_LINE]);
  });

  it('is captioned with the tool, the version, the date of the run and what it shows, and a pre-release build as one', () => {
    const run = { tool: 'secretless-ai', version: '1.2.3', ranAtUtc: '2026-01-02T03:04:05Z', commands: ['npx secretless-ai init', 'npx secretless-ai status'] };
    expect(firstRunCaption({ ...run, prerelease: false }))
      .toBe('Run with secretless-ai 1.2.3 on 2026-01-02: in an empty folder `init` and then `status` exit 0.');
    expect(firstRunCaption({ ...run, prerelease: true }))
      .toBe('Run with secretless-ai 1.2.3 on 2026-01-02 (pre-release build): in an empty folder `init` and then `status` exit 0.');
  });

  it('names a version no older than the last release and no newer than package.json, and never an unpublished build of the last release', () => {
    const range = admitted();
    const { version } = record();
    expect(admitsVersion(range, version), `${FIRST_RUN_RECORD} names ${version}, outside ${range.previous} to ${range.current}: ${DRAW_AGAIN}`).toBe(true);
    expect(isUnpublishedPrevious(range, record()), `${FIRST_RUN_RECORD} names ${version}, the last release before ${range.current}: ${DRAW_AGAIN}`).toBe(false);
  });

  it('says which script made it and from which commit, and the record matches the files the repository carries', () => {
    const s = record();
    expect(s.tool).toBe('secretless-ai');
    expect(s.script).toBe(DRAW_SCRIPT);
    expect(s.scriptSha256, `${DRAW_SCRIPT} changed after the picture: ${DRAW_AGAIN}`).toBe(sha256(DRAW_SCRIPT));
    // The script makes the fixture, two empty directories, so the digest is held under these two fields and no other.
    expect([s.fixtureScript, s.fixtureSha]).toEqual([DRAW_SCRIPT, s.scriptSha256]);
    expect(Object.keys(s).filter(key => s[key] === s.scriptSha256)).toEqual(['scriptSha256', 'fixtureSha']);
    expect(s.fixture).toBe('a new empty project directory, and a new empty home directory');
    expect(s.fixtureUncommittedChanges).toBe(0);
    // One build, of the commit the script started from.
    expect(s.commit).toMatch(/^[0-9a-f]{40}$/);
    expect(s.builtFromCommit).toBe(s.commit);
    expect(s.npmIntegrity).toBeUndefined();
    expect(typeof s.prerelease).toBe('boolean');

    const [, width, height] = picture().match(/^<svg [^>]*width="([\d.]+)" height="([\d.]+)"/)!;
    expect(s.outputs).toEqual({
      svg: { path: PICTURE, bytes: bytes(PICTURE), sha256: sha256(PICTURE), width: Number(width), height: Number(height) },
      capture: PICTURE_TEXT,
    });
    expect(s.capture).toBe(PICTURE_TEXT);
    expect(s.quickStartCaptureSha256, `${QUICK_START_CAPTURE} changed after the picture: ${DRAW_AGAIN}`).toBe(sha256(QUICK_START_CAPTURE));
  });

  it('has a record with the keys of the demo-sidecar/2 schema, in its order, null where a still picture has no value', () => {
    const s = record();
    expect(Object.keys(s).slice(0, SCHEMA_KEYS.length)).toEqual(SCHEMA_KEYS);
    expect(s.schema).toBe('demo-sidecar/2');
    expect(s.surfaceClass).toBe('terminal');
    expect(Object.keys(s).filter(key => s[key] === null)).toEqual(['durationSeconds', 'narration', 'pace']);
    expect(s.recorder).toEqual({ name: DRAW_SCRIPT, version: null, container: null });
    expect(s.steps).toEqual(s.commands.map((title: string, i: number) => ({ id: `s${i + 1}`, title, anchorFrame: null })));
    expect(s.ranAtUtc).toMatch(/^20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    expect(s.meteredCostUsd).toBe(0);
    expect([s.keychain, s.network, s.environment.telemetry]).toEqual(['off', 'refused', 'off']);
    // The picture marks the lines it leaves out, and the record says so.
    expect(s.edits).toEqual(['hard cuts and labelled skips']);
  });

  it('is still, fetches nothing, runs nothing and stays small', () => {
    const svg = picture();
    // Every element and every attribute is one of these, so no script, style, link, image, font or animation can be in it.
    expect(new Set([...svg.matchAll(/<([a-zA-Z][\w:-]*)/g)].map(m => m[1]))).toEqual(new Set(['svg', 'title', 'rect', 'g', 'text']));
    const attributes = new Set([...svg.matchAll(/<[a-zA-Z][^>]*>/g)].flatMap(([tag]) => [...tag.matchAll(/\s([\w:-]+)="/g)].map(m => m[1])));
    expect([...attributes].sort()).toEqual([
      'aria-labelledby', 'class', 'fill', 'font-family', 'font-size', 'height', 'id', 'lengthAdjust', 'role', 'rx', 'stroke',
      'textLength', 'viewBox', 'width', 'x', 'xml:space', 'xmlns', 'y',
    ]);
    // The one address is the name of the format.
    expect(svg.match(/\w+:\/\/[^"\s]*/g)).toEqual(['http://www.w3.org/2000/svg']);
    expect(svg).not.toContain('url(');
    expect(bytes(PICTURE)).toBeLessThanOrEqual(20_000);
    expect(record().outputs.svg.width).toBeLessThanOrEqual(1200);
  });

  it('has type of 12 points or more when it is 360 points wide, inside a card of its own that covers it', () => {
    const svg = picture();
    const [, width, height] = svg.match(/viewBox="0 0 (\d+) (\d+)"/)!.map(Number);
    const sizes = [...svg.matchAll(/font-size="([\d.]+)"/g)].map(m => Number(m[1]));
    expect(sizes.length).toBeGreaterThan(0);
    for (const size of sizes) expect(size * 360 / width).toBeGreaterThanOrEqual(12);
    const [, x, y, w, h, fill] = svg.match(/<rect x="([\d.]+)" y="([\d.]+)" width="(\d+)" height="(\d+)" rx="6" fill="(#[0-9a-f]{6})"/)!;
    expect([Number(x) * 2 + Number(w), Number(y) * 2 + Number(h)]).toEqual([width, height]);

    // Every row starts and ends on the card, and its ink stands out from it.
    for (const [, at, base, length] of svg.matchAll(/<text x="([\d.]+)" y="(\d+)" textLength="([\d.]+)"/g)) {
      expect(Number(at) + Number(length)).toBeLessThanOrEqual(width);
      expect(Number(base)).toBeLessThan(height);
    }
    const light = (colour: string) => {
      const [red, green, blue] = [1, 3, 5].map(i => parseInt(colour.slice(i, i + 2), 16) / 255)
        .map(v => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
      return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
    };
    const inks = [...svg.matchAll(/<g class="\w+" fill="(#[0-9a-f]{6})">/g)].map(m => m[1]);
    expect(inks.length).toBeGreaterThan(0);
    for (const ink of inks) expect((light(ink) + 0.05) / (light(fill) + 0.05), ink).toBeGreaterThanOrEqual(7);
  });

  it('shows no path of a machine, no time, no numbered phase and no credential, in the picture, its text, its record or the README block', () => {
    const allowed = homeShorthandLines();
    const printed = (lines: string[]) => lines.filter(line => MACHINE_WORDS.test(line) && !allowed.includes(line.trim()));
    expect(printed(['command', 'output', 'note', 'exit'].flatMap(drawnLines))).toEqual([]);
    expect(printed(read(PICTURE_TEXT).split('\n'))).toEqual([]);
    expect(printed(read(FIRST_RUN_RECORD).split('\n'))).toEqual([]);
    expect(printed(blockOf(README, FIRST_RUN_START, FIRST_RUN_END))).toEqual([]);
    for (const file of [PICTURE, PICTURE_TEXT]) expect(read(file), file).not.toMatch(/20\d{2}-\d{2}|\d{1,2}:\d{2}/);
    for (const file of [PICTURE, PICTURE_TEXT, FIRST_RUN_RECORD]) {
      expect(CREDENTIAL_PATTERNS.filter(p => new RegExp(p.regex.source).test(read(file))).map(p => p.id), file).toEqual([]);
    }
  });
});
