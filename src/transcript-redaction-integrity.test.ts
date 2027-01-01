// What `clean` leaves of a transcript it redacts. It rewrites a file the person
// did not write and cannot easily rebuild, and it keeps no backup, so it has to
// take the value out, in each form the value has in such a file, and change
// nothing else.
//
// The command is the one docs/use-cases/transcript-credential.md names,
// `secretless-ai clean`, run as the built CLI over transcripts made here in a
// temporary home, with the OS keychain off. The watcher is not started.
//
// Held elsewhere, and not repeated:
// - redact.test.ts: a value longer than its pattern is replaced to its end;
// - transcript.test.ts and commands/transcript.clean-abort.test.ts: a file that
//   changes while it is read is left as it is;
// - transcript-not-read.test.ts: what `clean` says of a file it cannot read.
//
// An expected failure (`it.fails`) is damage `clean` does today, or a value it
// leaves; its comment states the fault. The run it looks at is made and checked
// in a `beforeAll`, outside the case, so the one assertion in the case is all
// that can fail. Once `clean` is corrected the case fails, and `it.fails`
// becomes `it`.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { leaksAny } from './redact';

const CLI_PATH = path.resolve(__dirname, '..', 'dist', 'cli.js');
const CHILD_TIMEOUT_MS = 120_000;
const HOOK_TIMEOUT_MS = 240_000;

/** A run of a value's characters this long, in any file, is a copy of it. */
const COPY_RUN = 8;

const MARKER = /\[REDACTED:[a-z0-9-]+\]/g;

// Every value is made here, when the test runs, and is the same in every run.
// Each place a value is put in gets one of its own, so a value that is left
// names the place.
const letters = (label: string, length: number): string =>
  crypto.createHash('sha512').update(label).digest('base64').replace(/[^A-Za-z0-9]/g, '').slice(0, length);
const githubToken = (label: string): string => ['gh', 'p_', letters(label, 36)].join('');

/** `text` as a JSON string with every character written as a `\u` escape. */
const allEscaped = (text: string): string =>
  `"${[...text].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')}"`;

/** One line of a transcript as it is written, with the values on it. */
interface Line { what: string; text: string; values: string[] }

const line = (what: string, entry: unknown, ...values: string[]): Line => ({ what, text: JSON.stringify(entry), values });

const userText = (text: string): object => ({
  parentUuid: null,
  isSidechain: false,
  type: 'user',
  message: { role: 'user', content: text },
  cwd: '/home/work/my-app',
  version: '2.0.0',
  timestamp: '2026-12-31T07:32:20.096Z',
});

const toolOutput = (text: string, stdout: string): object => ({
  type: 'user',
  message: {
    role: 'user',
    content: [
      { type: 'text', text: 'ran it' },
      { type: 'tool_result', tool_use_id: 'toolu_1', is_error: false, content: [{ type: 'text', text }] },
    ],
  },
  toolUseResult: { stdout, stderr: '', interrupted: false, exitCode: 0, durationMs: 12.5, notes: [null, true, ''] },
});

const noCredential = {
  first: line('a prompt', userText('Deploy the app, with "quotes" and\na second line')),
  // Equal after parsing is not enough for a line with no credential: none of
  // this is how JSON.stringify would write it.
  otherWriter: {
    what: 'a line another writer wrote',
    text: '{ "type" : "summary",  "summary":"caf\\u00e9 \\/ na\u00efve", "ratio": 1.0, "count": 1e3, "count": 2 }\r',
    values: [],
  } as Line,
  reference: line('a reference to a variable', toolOutput('export TOKEN=$DEPLOY_TOKEN', 'café ✓ 日本')),
  last: line('the last line', { type: 'summary', summary: 'Deployed', leafUuid: 'leaf-1' }),
};

const plain = githubToken('plain');
const quoted = githubToken('quoted');
const nestedText = githubToken('nested text');
const nestedStdout = githubToken('nested stdout');
const jsonInText = githubToken('json in text');
const twiceInString = githubToken('twice in one string');
const twiceOnLine = githubToken('twice on one line');
const unicodeEscaped = githubToken('unicode escaped');
const lastLine = githubToken('last line');
// JSON writes a backslash and a control character escaped, and some writers
// a letter outside ASCII.
const needsEscapes = [letters('a', 9), '\\', letters('b', 9), '\u0001', letters('c', 9), 'é', letters('d', 9)].join('');

/** A transcript with the value in each form, among lines that hold none. Its last line has no newline and no value. */
const FORMS: Line[] = [
  noCredential.first,
  line('plain inside a string', userText(`Deploy with token ${plain} please`), plain),
  noCredential.otherWriter,
  line(
    'inside a string with escaped quotes and newlines',
    userText(`He said "use this":\n\t"${quoted}"\nand then "go"\r\n\\ end`),
    quoted,
  ),
  line(
    'inside nested tool output',
    toolOutput(`$ cat config\ntoken: ${nestedText}\n`, `token: ${nestedStdout}\n`),
    nestedText,
    nestedStdout,
  ),
  line(
    'inside JSON that is itself the text of tool output',
    toolOutput(JSON.stringify({ note: 'say "hi"\n', token: jsonInText, next: { n: 1 } }, null, 2), ''),
    jsonInText,
  ),
  noCredential.reference,
  line('twice in one string', userText(`${twiceInString} and again ${twiceInString}.`), twiceInString),
  line('in two strings of one line', toolOutput(`a ${twiceOnLine} b`, `c ${twiceOnLine} d`), twiceOnLine),
  line(
    'a value with characters JSON writes escaped',
    userText(`PATH=/usr/bin\nDB_PASSWORD=${needsEscapes}\nHOME=/home/work`),
    needsEscapes,
  ),
  {
    what: 'a value written with \\u escapes only',
    text: `{"type":"user","message":{"role":"user","content":${allEscaped(`use ${unicodeEscaped} now`)}},"n":7}`,
    values: [unicodeEscaped],
  },
  noCredential.last,
];

/** A second transcript, whose last line has no newline and holds a value. */
const VALUE_LAST: Line[] = [
  noCredential.first,
  line('the last line', userText(`last words: ${lastLine}`), lastLine),
];

const textOf = (lines: readonly Line[]): string => lines.map((l) => l.text).join('\n');
const numbered = (lines: readonly Line[]): Array<Line & { index: number }> => lines.map((l, index) => ({ ...l, index }));

interface Ran { code: number | null; output: string }

/** A temporary home with the transcripts given, by file name, and nothing else. */
class Home {
  readonly root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'redaction-integrity-')));
  readonly transcripts = path.join(this.root, '.claude', 'projects', '-home-work-my-app');
  private readonly work = path.join(this.root, 'work');
  private readonly tmp = path.join(this.root, 'tmp');

  constructor(files: Record<string, string | Buffer>, mode = 0o600) {
    for (const dir of [this.transcripts, this.work, this.tmp]) fs.mkdirSync(dir, { recursive: true });
    for (const [name, content] of Object.entries(files)) {
      fs.writeFileSync(this.file(name), content);
      // Set apart from the write, where the umask would take bits from it.
      fs.chmodSync(this.file(name), mode);
    }
  }

  file(name: string): string { return path.join(this.transcripts, name); }
  bytes(name: string): Buffer { return fs.readFileSync(this.file(name)); }
  text(name: string): string { return this.bytes(name).toString('utf-8'); }
  mode(name: string): string { return (fs.statSync(this.file(name)).mode & 0o7777).toString(8); }
  remove(): void { fs.rmSync(this.root, { recursive: true, force: true }); }

  /** Runs `secretless-ai clean` and waits for it to end. */
  clean(): Ran {
    const env: NodeJS.ProcessEnv = { ...process.env };
    for (const name of Object.keys(env)) {
      if (name.startsWith('SECRETLESS_') || name === 'CLAUDE_CONFIG_DIR') delete env[name];
    }
    const ran = spawnSync(process.execPath, [CLI_PATH, 'clean'], {
      cwd: this.work,
      encoding: 'utf-8',
      timeout: CHILD_TIMEOUT_MS,
      env: {
        ...env,
        HOME: this.root,
        USERPROFILE: this.root,
        // A temporary file made outside the transcript's folder is under the home too.
        TMPDIR: this.tmp,
        TEMP: this.tmp,
        TMP: this.tmp,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        SECRETLESS_OS_KEYCHAIN: 'off',
      },
    });
    return { code: ran.status, output: `${ran.stdout}${ran.stderr}` };
  }

  /** Runs `clean`, which has to find something and replace all it found. */
  redact(): Ran {
    const ran = this.clean();
    expect(ran.code, ran.output).toBe(0);
    const found = /Found: +(\d+) credential/.exec(ran.output)?.[1];
    expect(found, ran.output).toBeDefined();
    expect(ran.output).toMatch(new RegExp(`Redacted: ${found}\\n`));
    return ran;
  }

  /** Every file under the home, by its path in it. */
  files(): Array<{ name: string; content: string }> {
    return fs.readdirSync(this.root, { recursive: true, withFileTypes: true })
      .filter((entry) => !entry.isDirectory())
      .map((entry) => path.join(entry.parentPath, entry.name))
      .map((file) => ({ name: path.relative(this.root, file), content: fs.readFileSync(file, 'utf-8') }));
  }
}

/** The strings of a parsed line, each with the keys that lead to it. */
function stringsOf(value: unknown, at: string[] = []): Array<{ at: string[]; text: string }> {
  if (typeof value === 'string') return [{ at, text: value }];
  if (value === null || typeof value !== 'object') return [];
  return Object.entries(value).flatMap(([key, inner]) => stringsOf(inner, [...at, key]));
}

/** The lines of a transcript as written, and under each its strings as a reader gets them. */
function asWrittenAndRead(transcript: string): string {
  return transcript.split('\n').flatMap((text) => {
    try {
      return [text, ...stringsOf(JSON.parse(text)).map((s) => s.text)];
    } catch {
      return [text];
    }
  }).join('\n');
}

/** Whether any four characters in a row of `value` are left in the transcript, as written or as read. */
const isLeftIn = (transcript: string, value: string): boolean => leaksAny(asWrittenAndRead(transcript), [value]);

/** Whether `content` holds the value or a piece of it. */
function holdsCopy(content: string, value: string): boolean {
  const read = asWrittenAndRead(content);
  for (let i = 0; i + COPY_RUN <= value.length; i++) {
    if (read.includes(value.slice(i, i + COPY_RUN))) return true;
  }
  return false;
}

/** Where the strings of the line that hold one of its values are. */
const placesOf = ({ text, values }: Line): string[][] =>
  stringsOf(JSON.parse(text)).filter((s) => values.some((v) => s.text.includes(v))).map((s) => s.at);

const stringAt = (parsed: unknown, at: readonly string[]): unknown =>
  at.reduce<unknown>((value, key) => (value as Record<string, unknown>)[key], parsed);

/** The line parsed, without the strings at `places`, written out to be compared. */
function everythingBut(text: string, places: readonly string[][]): string {
  const parsed: unknown = JSON.parse(text);
  for (const at of places) {
    const holder = stringAt(parsed, at.slice(0, -1)) as Record<string, unknown>;
    holder[at[at.length - 1]] = null;
  }
  return JSON.stringify(parsed, null, 1);
}

describe('clean takes the value out of a transcript and leaves the rest whole', () => {
  const transcripts = { 'session-1.jsonl': FORMS, 'session-2.jsonl': VALUE_LAST };
  const names = Object.keys(transcripts) as Array<keyof typeof transcripts>;
  const all = names.flatMap((name) => numbered(transcripts[name]).map((l) => ({ ...l, name })));
  const withValue = all.filter((l) => l.values.length > 0);
  const without = all.filter((l) => l.values.length === 0);

  let home: Home;
  let after: Record<string, string>;
  let filesAfter: Array<{ name: string; content: string }>;
  let first: Ran;

  beforeAll(() => {
    home = new Home(Object.fromEntries(names.map((name) => [name, textOf(transcripts[name])])));
    // Each value is found before the run by the checks that miss it after.
    for (const { name, what, values } of withValue) {
      for (const value of values) {
        expect(isLeftIn(home.text(name), value), what).toBe(true);
        expect(holdsCopy(home.text(name), value), what).toBe(true);
      }
    }
    first = home.redact();
    after = Object.fromEntries(names.map((name) => [name, home.text(name)]));
    filesAfter = home.files();
  }, HOOK_TIMEOUT_MS);

  afterAll(() => home?.remove());

  const lineAfter = (l: { name: string; index: number }): string => after[l.name].split('\n')[l.index];

  it.each(names)('every line of %s still parses, and the lines are as many and in the same order', (name) => {
    const lines = after[name].split('\n');
    expect(lines).toHaveLength(transcripts[name].length);
    for (const text of lines) expect(() => JSON.parse(text)).not.toThrow();
    const shape = (text: string): unknown => Object.keys(JSON.parse(text));
    expect(lines.map(shape)).toEqual(transcripts[name].map((l) => shape(l.text)));
  });

  it.each(without)('a line that held no credential is byte for byte what it was: $what, $name', (l) => {
    expect(lineAfter(l)).toBe(l.text);
  });

  it.each(withValue)('every other field of the line is what it was: $what, $name', (l) => {
    const places = placesOf(l);
    expect(places.length).toBeGreaterThan(0);
    expect(everythingBut(lineAfter(l), places)).toBe(everythingBut(l.text, places));
  });

  it.each(withValue)('the text around the value is what it was: $what, $name', (l) => {
    for (const at of placesOf(l)) {
      const before = stringAt(JSON.parse(l.text), at) as string;
      const redacted = stringAt(JSON.parse(lineAfter(l)), at) as string;
      expect(redacted.replace(MARKER, '<value>'))
        .toBe(l.values.reduce((text, value) => text.split(value).join('<value>'), before));
    }
  });

  it.each(withValue)('the value is gone: $what, $name', (l) => {
    for (const value of l.values) expect(isLeftIn(after[l.name], value)).toBe(false);
  });

  it('no file under the home holds a value, and nothing is left beside the transcripts', () => {
    const values = withValue.flatMap((l) => l.values);
    expect(filesAfter.map((f) => f.name)).toEqual(
      expect.arrayContaining(names.map((name) => path.relative(home.root, home.file(name)))),
    );
    expect(filesAfter.filter((f) => values.some((v) => holdsCopy(f.content, v))).map((f) => f.name)).toEqual([]);
    expect(fs.readdirSync(home.transcripts).sort()).toEqual([...names].sort());
    expect(values.filter((v) => holdsCopy(first.output, v))).toEqual([]);
  });

  it('a last line with no newline at its end is kept, and gets none', () => {
    expect(after['session-1.jsonl'].endsWith(`\n${noCredential.last.text}`)).toBe(true);
    const last = JSON.parse(after['session-2.jsonl'].split('\n').pop() ?? '') as { message: { content: string } };
    expect(last.message.content).toMatch(/^last words: \[REDACTED:[a-z0-9-]+\]$/);
  });

  it('a second run changes nothing', () => {
    const before = names.map((name) => home.bytes(name));
    const second = home.clean();
    expect(second.code, second.output).toBe(0);
    expect(second.output).toContain('No credentials found. Transcripts are clean.');
    names.forEach((name, i) => expect(home.bytes(name).equals(before[i]), name).toBe(true));
  });
});

// Windows has no permission bits for the group and others.
describe.skipIf(process.platform === 'win32').each([
  { mode: 0o600, shown: '600', holds: it },
  // The rewritten file is always created with mode 600, whatever mode the transcript had.
  { mode: 0o644, shown: '644', holds: it.fails },
])('a transcript of mode $shown (skipped on Windows, which has no such mode bits)', ({ mode, shown, holds }) => {
  let home: Home;

  beforeAll(() => {
    home = new Home({ 'session.jsonl': `${textOf(FORMS)}\n` }, mode);
    expect(home.mode('session.jsonl')).toBe(shown);
    home.redact();
  }, HOOK_TIMEOUT_MS);

  afterAll(() => home?.remove());

  holds('has the same mode after the redaction', () => {
    expect(home.mode('session.jsonl')).toBe(shown);
  });
});

describe('what clean damages or leaves today', () => {
  const token = githubToken('beside');
  const pemBody = [letters('pem 1', 64), letters('pem 2', 64), letters('pem 3', 40)];
  const pem = [['-----BEGIN', 'PRIVATE KEY-----'].join(' '), ...pemBody, ['-----END', 'PRIVATE KEY-----'].join(' '), ''].join('\n');
  const beforeQuote = letters('before the quote', 12);
  const afterQuote = letters('after the quote', 12);
  const longNumber = '12345678901234567890';
  // A line a killed session left: it ends inside the two bytes of a letter.
  const cutLine = Buffer.concat([Buffer.from('{"type":"user","text":"caf'), Buffer.from([0xc3])]);

  const transcripts: Record<string, string | Buffer> = {
    'proto.jsonl': `{"type":"user","input":{"__proto__":{"kept":true},"token":${JSON.stringify(token)}}}\n`,
    'number.jsonl': `{"type":"user","number":${longNumber},"text":${JSON.stringify(token)}}\n`,
    'pem.jsonl': `${JSON.stringify(toolOutput(pem, ''))}\n`,
    'quote.jsonl': `${JSON.stringify(userText(`DB_PASSWORD=${beforeQuote}"${afterQuote}\nHOME=/home/work`))}\n`,
    'cut.jsonl': Buffer.concat([cutLine, Buffer.from(`\n${JSON.stringify(userText(token))}\n`)]),
  };

  let home: Home;

  beforeAll(() => {
    home = new Home(transcripts);
    home.redact();
    // Each was rewritten, so each case looks at what a redaction left.
    for (const name of Object.keys(transcripts)) expect(home.text(name), name).toMatch(MARKER);
  }, HOOK_TIMEOUT_MS);

  afterAll(() => home?.remove());

  // A field named `__proto__` is dropped from a redacted line, with all it held.
  it.fails('a field named __proto__ beside the value is kept', () => {
    const places = [['input', 'token']];
    expect(everythingBut(home.text('proto.jsonl'), places))
      .toBe(everythingBut(transcripts['proto.jsonl'] as string, places));
  });

  // A whole number above 2^53 on a redacted line is written back rounded, so a reader that keeps every digit gets another number.
  it.fails('a whole number too long for a JavaScript number is kept to its last digit', () => {
    expect(home.text('number.jsonl')).toContain(`"number":${longNumber},`);
  });

  // Only the BEGIN line of a PEM private key is replaced, and the key itself stays in the transcript.
  it.fails('the value is gone: a private key, whose line breaks JSON writes escaped', () => {
    expect(pemBody.filter((part) => isLeftIn(home.text('pem.jsonl'), part))).toEqual([]);
  });

  // The value of a secret-named variable is replaced only up to a quote in it, and the rest of it stays.
  it.fails('the value is gone: a password with a quote in it, which JSON writes escaped', () => {
    expect(isLeftIn(home.text('quote.jsonl'), afterQuote)).toBe(false);
  });

  // The file is read and written back as UTF-8 text, so bytes that are not UTF-8 become U+FFFD on lines that held no credential.
  it.fails('a line that held no credential is byte for byte what it was: one cut inside a letter', () => {
    const bytes = home.bytes('cut.jsonl');
    expect(bytes.subarray(0, bytes.indexOf('\n')).equals(cutLine)).toBe(true);
  });
});
