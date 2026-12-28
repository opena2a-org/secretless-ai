/**
 * Credential patterns used across all Secretless integrations.
 * Shared between scanner, hooks, and MCP server.
 *
 * `SHARED_PATTERNS` is not written here: it is read at run time from the
 * `@opena2a/credential-patterns` package (src/shared-catalog.ts), so a pattern
 * corrected there is corrected here by moving the version pin in package.json.
 * `CREDENTIAL_PATTERNS` is that catalog and then the credential formats the
 * pinned version does not match (src/added-patterns.ts). The other patterns
 * the package does not hold are in `LOCAL_PATTERNS` below.
 * src/no-duplicate-patterns.test.ts fails when a pattern kept in this
 * repository repeats a pattern of the package.
 *
 * ORDERING RULE: More specific prefixes (e.g. sk-ant-, sk-proj-, sk-or-v1-)
 * MUST precede catch-all patterns (e.g. openai-legacy sk-[a-zA-Z0-9]{48,})
 * because scan.ts and transcript.ts break on first match. The package keeps
 * that order and it is used as loaded.
 */
import { ADDED_PATTERNS } from './added-patterns';
import { BUNDLE_TOKEN } from './bundle';
import { sharedPatterns } from './shared-catalog';

export { ADDED_PATTERNS };

export interface CredentialPattern {
  id: string;
  name: string;
  regex: RegExp;
  envPrefix: string;
  category?: string;
}

/**
 * The catalog of `@opena2a/credential-patterns`, in the package's order. Every
 * scanner runs these first, over the whole line, exactly as before
 * `ADDED_PATTERNS` existed.
 */
export const SHARED_PATTERNS: CredentialPattern[] = sharedPatterns();

/** Every pattern the scanners run: the shared catalog, then `ADDED_PATTERNS`. */
export const CREDENTIAL_PATTERNS: CredentialPattern[] = [...SHARED_PATTERNS, ...ADDED_PATTERNS];

/** A pattern kept in this repository, with the reason it is not in the package. */
export interface LocalPattern {
  id: string;
  name: string;
  regex: RegExp;
  /** Why the pattern is local: one line. */
  why: string;
}

/**
 * The patterns the shared package does not hold. None is part of
 * `CREDENTIAL_PATTERNS`: `scan`, `doctor` and `verify` read that list, and each
 * of these belongs to one command, `scan-history` and `clean-history` for the
 * `cmd-` ones (HISTORY_COMMAND_PATTERNS) and `clean` for the other two
 * (TRANSCRIPT_LOCAL_PATTERNS).
 */
export const LOCAL_PATTERNS: readonly LocalPattern[] = [
  {
    id: 'cmd-bearer',
    name: 'Bearer token in curl',
    regex: /curl\s+[^\n]*-H\s*["']Authorization:\s*Bearer\s+\S{20,}/i,
    why: 'the shape of a shell command, read in shell history only; the package holds credential formats',
  },
  {
    id: 'cmd-api-key',
    name: 'API key in command',
    regex: /--api[_-]?key[=\s]+\S{20,}/i,
    why: 'the shape of a command-line flag, read in shell history only; the package holds credential formats',
  },
  {
    id: 'cmd-export',
    name: 'Secret in export',
    regex: /export\s+[A-Z_]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)[A-Z_]*\s*=\s*['"]?\S{20,}/i,
    why: 'the shape of a shell export statement, read in shell history only; the package holds credential formats',
  },
  // `secret set NAME=VALUE` (#413). The value was stored as a secret, so it
  // has no length floor. Flags before the name are passed over, `--description`
  // and `--meta` together with their argument, so `--meta app=web` is not read
  // as NAME=VALUE. A value opening with `$` or a backtick is a substitution:
  // history holds the reference, not the value. The unquoted flag argument
  // cannot open with a quote, so a quoted argument matches exactly one
  // alternative and a line of many quoted arguments is matched in one pass
  // rather than one per combination.
  {
    id: 'cmd-secret-set',
    name: 'Secret in secret set NAME=VALUE',
    regex: /(?<![\w-])secret\s+set\s+(?:--(?:description|meta)(?:=|\s+)(?:"[^"\n]*"|'[^'\n]*'|[^\s"']\S*)\s+|--(?!(?:description|meta)(?:[=\s]|$))\S+\s+)*[A-Za-z][\w-]*=(?<value>"(?![$`])[^"\n]+"|'[^'\n]+'|(?![$`"'])\S+)/,
    why: "matches this tool's own `secret set` command line, which no other tool reads",
  },
  {
    id: 'secretless-bundle',
    name: 'Secretless Encrypted Bundle',
    regex: BUNDLE_TOKEN,
    why: "the format of the bundle this tool's `export` writes, defined in src/bundle.ts",
  },
  // The reasoning behind this expression is at SECRET_ASSIGNMENT_PATTERN in
  // src/transcript.ts, the one place that uses it.
  {
    id: 'secret-assignment',
    name: 'Secret-Named Variable',
    regex: /(?<![A-Za-z0-9_])[A-Z0-9_]{0,64}(?:SECRET(?:_?KEY)?|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN|CREDENTIAL)=["']?(?!\[REDACTED:[a-z0-9-]+\](?![^\s"'`])|process\.env|os\.environ|os\.getenv|import\.meta\.env|Deno\.env)([^\s"'`$<*][^\s"'`]{7,511})/,
    why: 'keyed on a variable name, not a credential format, and bounded for rewriting a transcript in place',
  },
];

/** The local pattern with this id. Throws for an id that is not in the list. */
export function localPattern(id: string): LocalPattern {
  const found = LOCAL_PATTERNS.find((p) => p.id === id);
  if (!found) throw new Error(`no local pattern has the id ${id}`);
  return found;
}

/** The command-line patterns `scan-history` and `clean-history` add to the catalog. */
export const HISTORY_COMMAND_PATTERNS: readonly LocalPattern[] = LOCAL_PATTERNS.filter((p) => p.id.startsWith('cmd-'));

/** The patterns `clean` adds to the catalog, the bundle first. */
export const TRANSCRIPT_LOCAL_PATTERNS: readonly LocalPattern[] = [
  localPattern('secretless-bundle'),
  localPattern('secret-assignment'),
];

/** The alternation of the leading literal prefixes of `patterns`, for a quick check. */
function prefixQuickCheck(patterns: readonly CredentialPattern[]): RegExp {
  return new RegExp(
    patterns.map(p => {
      const src = p.regex.source;
      // Extract leading literal prefix (up to first quantifier or alternation)
      const m = src.match(/^([a-zA-Z0-9_\-.+:/]{3,})/);
      if (!m) return null;
      // A trailing X? quantifier makes the last extracted char optional
      // (rediss? must yield 'redis', not 'rediss') — trim it, or the
      // quick-check would exclude lines the real pattern matches.
      const lit = src[m[1].length] === '?' ? m[1].slice(0, -1) : m[1];
      return lit.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    })
    .filter(Boolean)
    // Deduplicate prefixes (e.g. multiple sk- patterns)
    .filter((v, i, a) => a.indexOf(v) === i)
    .join('|')
  );
}

/**
 * Quick-check regex: if a line contains ${VAR} but no credential prefix, skip it.
 * Auto-generated from pattern prefixes so it stays in sync as patterns are added.
 */
export const CREDENTIAL_PREFIX_QUICK_CHECK = prefixQuickCheck(CREDENTIAL_PATTERNS);

/**
 * The quick check of the shared catalog alone, as it was before
 * `ADDED_PATTERNS` existed. A line with a reference (`${VAR}`) and no prefix
 * of this check is not read by the shared catalog, whatever prefix of an
 * added pattern it holds: only the added patterns are run on it
 * (`sharedCatalogSkips` in scan.ts).
 */
export const SHARED_PREFIX_QUICK_CHECK = prefixQuickCheck(SHARED_PATTERNS);

/**
 * Known example/placeholder credentials used in documentation and tutorials.
 * These are NOT real secrets and should be excluded from scan results.
 */
export const KNOWN_EXAMPLE_KEYS = new Set([
  // AWS (official docs)
  'AKIAIOSFODNN7EXAMPLE',
  'AKIAI44QH8DHBEXAMPLE',
  // AWS docs secret access key, paired with AKIAIOSFODNN7EXAMPLE in the
  // canonical example (docs.aws.amazon.com/.../id_credentials_access-keys.html).
  'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
  // OpenAI (from docs)
  'sk-proj-abc123',
]);

/**
 * Substrings that indicate a credential is a placeholder, not a real secret.
 * Case-insensitive check against the matched credential value.
 */
export const PLACEHOLDER_INDICATORS = [
  'example', 'placeholder', 'your_', 'your-', 'insert_', 'insert-',
  'xxx', 'XXXX', 'test_key', 'test_secret', 'fake',
  'dummy', 'sample', 'replace_me', 'change_me', 'todo', '<your',
  'not-a-real', 'not_a_real', 'just-for-testing', 'supabase-demo',
];

/** File patterns that should never be read by AI tools */
export const SECRET_FILE_PATTERNS: string[] = [
  '.env',
  '.env.local',
  '.env.development',
  '.env.production',
  '.env.staging',
  '*.key',
  '*.pem',
  '*.p12',
  '*.pfx',
  '*.crt',
  '.aws/credentials',
  '.ssh/*',
  '.docker/config.json',
  '.git-credentials',
  '.npmrc',
  '.pypirc',
  '*.tfstate',
  '*.tfvars',
  'secrets/',
  'credentials/',
  '.opena2a/secretless-ai/',
];

/** Config files that may contain hardcoded secrets */
export const CONFIG_FILES = [
  'config.json', 'config.yaml', 'config.yml',
  '.env', '.env.local',
  'package.json', 'mcp.json', '.mcp.json', '.mcp/config.json',
  'CLAUDE.md',
  '.openclaw/config.json', '.moltbot/config.json',
  'openclaw.json', 'moltbot.json',
  '.cursor/mcp.json', '.vscode/mcp.json', '.windsurf/mcp.json',
  '.claude/settings.json', '.claude/settings.local.json',
  '.cursor/settings.json',
  '.github/copilot-instructions.md',
  // Nanobot variants
  '.nanobot/config.json', 'nanobot.yaml', 'nanobot.yml',
  // Docker/containers
  'docker-compose.yml', 'docker-compose.yaml', 'docker-compose.override.yml',
  // Terraform
  'terraform.tfvars', 'terraform.tfvars.json',
  // Other AI tools
  '.codeium/config.json', '.tabnine/config.json',
  // Kubernetes
  'kubeconfig.yaml', '.kube/config',
];

/**
 * Config FORMATS a credential is commonly typed into (#124).
 *
 * `CONFIG_FILES` is a list of NAMES, so `secrets.json`, `appsettings.json`,
 * `values.yaml`, `app.toml` or `.npmrc` are neither config-scanned nor
 * source-scanned. A file in one of these formats that no walk reads is
 * reported as a declared boundary (`summary.unscannedConfig`), and
 * `scan --include-config` scans it with the source-file rules.
 */
export const CONFIG_SHAPED_EXTENSIONS = new Set([
  '.json', '.jsonc', '.json5',
  '.yaml', '.yml',
  '.toml', '.ini', '.cfg', '.conf', '.config', '.properties',
  '.xml',
  '.tf', '.tfvars', '.hcl',
]);

/** Config files recognised by their whole name rather than an extension. */
export const CONFIG_SHAPED_BASENAMES = new Set([
  'Dockerfile', 'Containerfile',
  '.npmrc', '.yarnrc', '.pypirc', '.netrc', '.pgpass',
]);

/**
 * Generated lockfiles. Config-format, but machine-written dependency pins, not
 * a place anyone types a key; reporting them would put a line on every
 * repository that has dependencies.
 */
const LOCKFILE_NAMES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'composer.lock',
  'Pipfile.lock', 'poetry.lock', 'Cargo.lock', 'Gemfile.lock', 'yarn.lock', 'bun.lock',
]);

/** Whether a file NAME is in a config format (see `CONFIG_SHAPED_EXTENSIONS`). */
export function isConfigShaped(name: string): boolean {
  if (LOCKFILE_NAMES.has(name)) return false;
  if (CONFIG_SHAPED_BASENAMES.has(name)) return true;
  if (name.startsWith('Dockerfile.') || name.endsWith('.Dockerfile')) return true;
  const dot = name.lastIndexOf('.');
  return dot > 0 && CONFIG_SHAPED_EXTENSIONS.has(name.slice(dot).toLowerCase());
}

/** Source file extensions to scan for hardcoded credentials */
export const SOURCE_FILE_EXTENSIONS = new Set([
  '.js', '.jsx', '.mjs', '.cjs',
  '.ts', '.tsx', '.mts', '.cts',
  '.py',
  '.go',
  '.java',
  '.rb',
  '.rs',
  '.cs',
  '.php',
  '.swift',
  '.kt', '.kts',
  '.scala',
  '.sh', '.bash', '.zsh',
]);

/** Directories to skip when walking source files */
export const SOURCE_SKIP_DIRS = new Set([
  'node_modules', '.git', '.svn', '.hg',
  'vendor', 'dist', 'build', 'out', '.next',
  '__pycache__', '.venv', 'venv', 'env',
  '.tox', '.mypy_cache', '.pytest_cache',
  'target', 'bin', 'obj',
  '.gradle', '.maven',
  'coverage', '.nyc_output',
]);
