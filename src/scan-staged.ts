/**
 * Scan staged git files for secrets — called by the pre-commit hook.
 *
 * Checks staged filenames against SECRET_FILE_PATTERNS and scans
 * staged file contents against CREDENTIAL_PATTERNS.
 */

import { execFileSync } from 'child_process';
import * as path from 'path';
import { CREDENTIAL_PATTERNS, SECRET_FILE_PATTERNS, CREDENTIAL_PREFIX_QUICK_CHECK } from './patterns';
import { addedMatchesOn, findRealMatch, matchUnderMarker, sharedCatalogSkips } from './scan';
import { buildMatcher, defaultIgnoreLines, loadSecretlessIgnore, type IgnoreMatcher } from './secretlessignore';
import { BUNDLE_EXTENSION } from './bundle';
import { MCP_ENV_SECRET_NAME, envCountedSpans, envFindingsOnLine, homeMcpConfigPaths, isProjectMcpConfig, mcpEnvSecretsByLine, reportedSpan, type LineSpan } from './mcp/env-secrets';
import { mcpConfigLocations } from './mcp/discover';

export interface ScanStagedOptions {
  /** Repo root used to load `.secretlessignore`. Defaults to `git rev-parse --show-toplevel`. */
  rootDir?: string;
  /** Skip the default-ignore list + user `.secretlessignore`. Default: false. */
  noIgnore?: boolean;
  /** Inject a pre-built matcher (tests, callers wiring in from `runScanStaged`). */
  ignore?: IgnoreMatcher;
}

/** Longest staged file `scan-staged` reads, in bytes. */
export const MAX_STAGED_FILE_BYTES = 5 * 1024 * 1024;
/** Longest line the credential patterns are run on, in characters. */
export const MAX_STAGED_LINE_LENGTH = 4096;

/**
 * Staged content the scan did not read, so nothing is known about it:
 * - `unreadable`: git could not print the staged file;
 * - `too-large`: the staged file is over MAX_STAGED_FILE_BYTES;
 * - `long-lines`: `lines` lines of the file, the first at `line`, are over
 *   MAX_STAGED_LINE_LENGTH characters. The file's other lines were scanned.
 */
export interface StagedSkip {
  file: string;
  reason: 'unreadable' | 'too-large' | 'long-lines';
  line?: number;
  lines?: number;
}

interface StagedFinding {
  file: string;
  line: number;
  patternName: string;
}

/**
 * Scan staged files for secrets. Returns findings and exit code.
 */
export interface ScanStagedResult {
  findings: StagedFinding[];
  blockedFiles: string[];
  /**
   * True when git could not list the staged files (not inside a repository,
   * or git itself failed). A THIRD state, distinct from "nothing staged":
   * both used to return the same empty result, so `scan-staged` run outside a
   * repo printed nothing and exited 0, which reads exactly like a clean
   * commit check (#125).
   */
  notARepo?: boolean;
  /**
   * Matches hidden because they looked like a known example or placeholder,
   * counted the way `scan` counts them, so the hook can say what it hid.
   */
  placeholdersSuppressed: number;
  /**
   * True when the repository's `.secretlessignore` excluded any path at all
   * (`*`, `**`) and was set aside, so only the default-ignore list applied.
   */
  ignoreFileSetAside?: boolean;
  /**
   * Staged content that was not scanned. Present only when there is some:
   * `scan-staged` reports each and exits non-zero unless `--allow-skipped`
   * is given (#191).
   */
  skipped?: StagedSkip[];
}

/**
 * The path git printed, as git takes it back. `git diff --name-only` prints a
 * name holding a byte outside printable ASCII in double quotes with C
 * escapes (`"caf\303\251.txt"`), and `git show :<that>` names no file, so
 * such a file was never read. Any other name is returned as it is.
 */
function unquoteGitPath(name: string): string {
  if (name.length < 2 || !name.startsWith('"') || !name.endsWith('"')) return name;
  const simple: Record<string, number> = { a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, '"': 34, '\\': 92 };
  const bytes: number[] = [];
  const body = name.slice(1, -1);
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch !== '\\') {
      bytes.push(...Buffer.from(ch, 'utf-8'));
      continue;
    }
    const octal = /^[0-3][0-7]{2}/.exec(body.slice(i + 1, i + 4));
    if (octal) {
      bytes.push(parseInt(octal[0], 8));
      i += 3;
    } else if (body[i + 1] in simple) {
      bytes.push(simple[body[i + 1]]);
      i += 1;
    } else {
      return name;
    }
  }
  return Buffer.from(bytes).toString('utf-8');
}

/**
 * Whether the staged entry is a submodule: the index holds a commit id for
 * it and no content, so there is nothing to read.
 */
function stagedSubmodule(gitPath: string): boolean {
  try {
    const entry = execFileSync('git', ['ls-files', '--stage', '--', `:(top,literal)${gitPath}`], {
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return typeof entry === 'string' && entry.startsWith('160000 ');
  } catch {
    return false;
  }
}

/** A name no rule meant for particular paths excludes. */
const ANY_NAME = 'secretless-any-path-probe';

/**
 * Whether `ignore` excludes a path that names nothing in particular, at the
 * top level or one directory down: the ignore file then excludes every path.
 */
function excludesAnyPath(ignore: IgnoreMatcher): boolean {
  return ignore.matches(ANY_NAME) || ignore.matches(`${ANY_NAME}/${ANY_NAME}`);
}

export function scanStagedFiles(options?: ScanStagedOptions): ScanStagedResult {
  const findings: StagedFinding[] = [];
  const blockedFiles: string[] = [];
  let placeholdersSuppressed = 0;
  let ignoreFileSetAside = false;
  const skipped: StagedSkip[] = [];
  const matchOpts = { onSuppressed: () => { placeholdersSuppressed += 1; } };

  // Get list of staged files
  let stagedFiles: string[];
  try {
    const output = execFileSync('git', ['diff', '--cached', '--name-only', '--diff-filter=ACMR'], {
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    stagedFiles = output.trim().split('\n').filter(Boolean);
  } catch {
    // An empty index does not throw (git prints nothing and exits 0), so a
    // failure here means git could not answer at all.
    return { findings, blockedFiles, notARepo: true, placeholdersSuppressed };
  }

  if (stagedFiles.length === 0) {
    return { findings, blockedFiles, placeholdersSuppressed };
  }

  // Resolve ignore matcher. Priority:
  //   1. options.ignore (caller-provided),
  //   2. options.noIgnore=true → null (defaults disabled, user file disabled),
  //   3. otherwise: loadSecretlessIgnore from rootDir or git toplevel.
  let ignore: IgnoreMatcher | null = null;
  if (options?.ignore) {
    ignore = options.ignore;
  } else if (!options?.noIgnore) {
    let rootDir = options?.rootDir;
    if (!rootDir) {
      try {
        rootDir = execFileSync('git', ['rev-parse', '--show-toplevel'], {
          encoding: 'utf-8',
          stdio: ['pipe', 'pipe', 'pipe'],
        }).trim();
      } catch {
        // Fall through — no ignore filter applied.
      }
    }
    if (rootDir) {
      try {
        ignore = loadSecretlessIgnore(rootDir);
        // An ignore file that excludes a path naming nothing in particular,
        // as `*` or `**` does, excludes every staged path and so turns the
        // pre-commit hook off. The hook keeps scanning, with the defaults.
        if (excludesAnyPath(ignore)) {
          ignore = buildMatcher(defaultIgnoreLines());
          ignoreFileSetAside = true;
        }
      } catch {
        ignore = null;
      }
    }
  }

  // Filter out ignored staged files BEFORE filename + content scan.
  if (ignore) {
    stagedFiles = stagedFiles.filter(f => !ignore!.matches(f.replace(/\\/g, '/')));
  }

  // Check filenames against secret file patterns
  for (const file of stagedFiles) {
    const basename = file.split('/').pop() ?? file;
    // A bundle from `export`. Not in SECRET_FILE_PATTERNS, which is kept
    // identical to the shared pattern package.
    if (basename.toLowerCase().endsWith(BUNDLE_EXTENSION)) {
      blockedFiles.push(file);
      continue;
    }
    for (const pattern of SECRET_FILE_PATTERNS) {
      if (pattern.includes('*')) {
        // Glob pattern: *.key, *.pem, etc.
        const ext = pattern.replace('*', '');
        if (basename.endsWith(ext)) {
          blockedFiles.push(file);
          break;
        }
      } else if (pattern.endsWith('/')) {
        // Directory pattern: secrets/, credentials/
        if (file.startsWith(pattern) || file.includes('/' + pattern)) {
          blockedFiles.push(file);
          break;
        }
      } else {
        // Exact match: .env, .env.local, etc.
        if (basename === pattern || file === pattern) {
          blockedFiles.push(file);
          break;
        }
      }
    }
  }

  // Scan staged file contents for credential patterns
  for (const file of stagedFiles) {
    // Skip test files -- they intentionally contain fake credential patterns
    if (file.endsWith('.test.ts') || file.endsWith('.test.js') || file.endsWith('.spec.ts') || file.endsWith('.spec.js')) {
      continue;
    }

    // A file git cannot print, or one over the size limit, is not scanned.
    // It is recorded, so the caller can say so and refuse the commit.
    const gitPath = unquoteGitPath(file);
    let content: string;
    try {
      content = execFileSync('git', ['show', `:${gitPath}`], {
        encoding: 'utf-8',
        stdio: ['pipe', 'pipe', 'pipe'],
        maxBuffer: MAX_STAGED_FILE_BYTES,
      });
    } catch (err) {
      const tooLarge = (err as NodeJS.ErrnoException | null)?.code === 'ENOBUFS';
      if (tooLarge) skipped.push({ file, reason: 'too-large' });
      else if (!stagedSubmodule(gitPath)) skipped.push({ file, reason: 'unreadable' });
      continue;
    }

    const lines = content.split('\n');
    // A staged project MCP config's env is read by the env rule, as `scan`
    // reads it, from the staged text.
    const env = stagedMcpConfig(file) ? mcpEnvSecretsByLine(content) : undefined;
    const fileFindings: StagedFinding[] = [];
    // The span of the match each line's pattern finding was made for.
    const reported = new Map<number, LineSpan>();
    let longLines = 0;
    let firstLongLine = 0;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.length > MAX_STAGED_LINE_LENGTH) {
        // ReDoS protection: the patterns are not run on it, and it is recorded.
        longLines += 1;
        if (firstLongLine === 0) firstLongLine = i + 1;
        continue;
      }

      // Skip env var references
      if (/\$\{[A-Z_]+\}/.test(line) && !CREDENTIAL_PREFIX_QUICK_CHECK.test(line)) {
        continue;
      }

      const lineOpts = { ...matchOpts, countedElsewhere: envCountedSpans(env?.get(i + 1)) };
      if (sharedCatalogSkips(line)) {
        // The reference keeps the shared catalog off the line, as it did
        // before a pattern was added after it: the line's one finding is the
        // first an added pattern makes, and the env rule reads its values below.
        const [first] = addedMatchesOn(line, lineOpts);
        if (first) {
          fileFindings.push({ file, line: i + 1, patternName: first.pattern.name });
          reported.set(i + 1, reportedSpan(first.pattern, first.match));
        }
        continue;
      }
      for (const pattern of CREDENTIAL_PATTERNS) {
        const real = findRealMatch(line, pattern, lineOpts);
        if (!real) continue;
        // The credential the preview's marker over the match names, as `scan`
        // names it: a PyPI token whose body holds a Hugging Face token shape
        // is a PyPI API Token (#459).
        const named = matchUnderMarker(line, pattern, real, false);
        const match = named?.match ?? real;

        fileFindings.push({
          file,
          line: i + 1,
          patternName: (named?.pattern ?? pattern).name,
        });
        reported.set(i + 1, reportedSpan(named?.pattern ?? pattern, match));
        break; // One finding per line
      }
    }
    // Every line the pass found a secret on, those skipped above too. A
    // value a pattern reported on its line is that finding.
    for (const [lineNo, secrets] of env ?? []) {
      for (const found of envFindingsOnLine(secrets, reported.get(lineNo), matchOpts)) {
        fileFindings.push({ file, line: lineNo, patternName: found.vendor?.pattern.name ?? MCP_ENV_SECRET_NAME });
      }
    }
    if (env !== undefined) fileFindings.sort((a, b) => a.line - b.line);
    findings.push(...fileFindings);
    if (longLines > 0) skipped.push({ file, reason: 'long-lines', line: firstLongLine, lines: longLines });
  }

  const result: ScanStagedResult = ignoreFileSetAside
    ? { findings, blockedFiles, placeholdersSuppressed, ignoreFileSetAside }
    : { findings, blockedFiles, placeholdersSuppressed };
  if (skipped.length > 0) result.skipped = skipped;
  return result;
}

/**
 * The per-user MCP configs `mcp-status` reads in the home directory that a
 * staged path names when the repository is the home directory:
 * `.cursor/mcp.json`, `.vscode/mcp.json` and `.windsurf/mcp.json`.
 */
const HOME_RELATIVE_MCP_CONFIGS: ReadonlySet<string> = new Set(
  mcpConfigLocations()
    .filter((l) => l.scope === 'home' && path.basename(l.relativePath) === 'mcp.json')
    .map((l) => l.relativePath.split(path.sep).join('/')),
);

/**
 * Whether the env rule reads a staged file: one named as a project MCP
 * config, unless it is a per-user config `mcp-status` reads in the home
 * directory, as a repository kept at the home directory stages one. Only
 * for such a path is the repository's top level asked for.
 */
function stagedMcpConfig(file: string): boolean {
  const name = file.split('/').pop() ?? file;
  if (name !== '.mcp.json' && name !== 'mcp.json') return false;
  if (!HOME_RELATIVE_MCP_CONFIGS.has(file)) return true;
  let top: string;
  try {
    top = execFileSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'] }).trim();
  } catch {
    return true;
  }
  return isProjectMcpConfig(path.join(top, file), homeMcpConfigPaths());
}
