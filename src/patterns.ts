/**
 * Credential patterns used across all Secretless integrations.
 * Shared between scanner, hooks, and MCP server.
 *
 * ORDERING RULE: More specific prefixes (e.g. sk-ant-, sk-proj-, sk-or-v1-)
 * MUST precede catch-all patterns (e.g. openai-legacy sk-[a-zA-Z0-9]{48,})
 * because scan.ts and transcript.ts break on first match.
 */

export interface CredentialPattern {
  id: string;
  name: string;
  regex: RegExp;
  envPrefix: string;
  category?: string;
}

/**
 * The catalog shared with `@opena2a/credential-patterns`, entry for entry
 * (`lockstep.test.ts`). Every scanner runs these first, over the whole line,
 * exactly as before `ADDED_PATTERNS` existed.
 */
export const SHARED_PATTERNS: CredentialPattern[] = [
  // ── AI/ML (category: ai-ml) ──────────────────────────────────────────
  { id: 'anthropic', name: 'Anthropic API Key', regex: /sk-ant-api\d{2}-[a-zA-Z0-9_-]{20,}/, envPrefix: 'ANTHROPIC_API_KEY', category: 'ai-ml' },
  { id: 'openai-proj', name: 'OpenAI Project Key', regex: /sk-proj-[a-zA-Z0-9]{20,}/, envPrefix: 'OPENAI_API_KEY', category: 'ai-ml' },
  { id: 'openrouter', name: 'OpenRouter API Key', regex: /sk-or-v1-[a-zA-Z0-9]{48,}/, envPrefix: 'OPENROUTER_API_KEY', category: 'ai-ml' },
  { id: 'openai-legacy', name: 'OpenAI Legacy Key', regex: /sk-[a-zA-Z0-9]{48,}/, envPrefix: 'OPENAI_API_KEY', category: 'ai-ml' },
  { id: 'groq', name: 'Groq API Key', regex: /gsk_[a-zA-Z0-9]{20,}/, envPrefix: 'GROQ_API_KEY', category: 'ai-ml' },
  { id: 'replicate', name: 'Replicate API Token', regex: /r8_[a-zA-Z0-9]{20,}/, envPrefix: 'REPLICATE_API_TOKEN', category: 'ai-ml' },
  { id: 'huggingface', name: 'Hugging Face Token', regex: /hf_[a-zA-Z0-9]{20,}/, envPrefix: 'HUGGING_FACE_HUB_TOKEN', category: 'ai-ml' },
  { id: 'perplexity', name: 'Perplexity API Key', regex: /pplx-[a-zA-Z0-9]{48,}/, envPrefix: 'PERPLEXITY_API_KEY', category: 'ai-ml' },
  { id: 'fireworks', name: 'Fireworks AI Key', regex: /fw_[a-zA-Z0-9]{20,}/, envPrefix: 'FIREWORKS_API_KEY', category: 'ai-ml' },

  // ── Cloud Providers (category: cloud) ─────────────────────────────────
  { id: 'aws-access', name: 'AWS Access Key', regex: /AKIA[0-9A-Z]{16}/, envPrefix: 'AWS_ACCESS_KEY_ID', category: 'cloud' },
  { id: 'aws-sts', name: 'AWS STS Temporary Key', regex: /ASIA[0-9A-Z]{16}/, envPrefix: 'AWS_ACCESS_KEY_ID', category: 'cloud' },
  // Name-gated AWS secret access key (lockstep with @opena2a/credential-patterns
  // 0.1.2): 40-char prefix-less value flagged only when an aws…secret…key /
  // secret_access_key name precedes it (value in group 1). See the package for
  // the design rationale (forward capture group, not lookbehind — ReDoS budget).
  { id: 'aws-secret', name: 'AWS Secret Access Key', regex: /(?:aws.{0,16}(?:secret|private).{0,16}key|secret[_\s.-]?access[_\s.-]?key)["'\s]*[:=]+>?\s*["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])/i, envPrefix: 'AWS_SECRET_ACCESS_KEY', category: 'cloud' },
  { id: 'gcp-service-account', name: 'GCP Service Account JSON', regex: /"type"\s*:\s*"service_account"/, envPrefix: 'GOOGLE_APPLICATION_CREDENTIALS', category: 'cloud' },
  { id: 'digitalocean', name: 'DigitalOcean PAT', regex: /dop_v1_[a-f0-9]{64}/, envPrefix: 'DIGITALOCEAN_TOKEN', category: 'cloud' },
  { id: 'heroku', name: 'Heroku API Key', regex: /HRKU-[a-zA-Z0-9_-]{30,}/, envPrefix: 'HEROKU_API_KEY', category: 'cloud' },
  { id: 'fly-io', name: 'Fly.io Token', regex: /fo1_[a-zA-Z0-9_-]{20,}/, envPrefix: 'FLY_API_TOKEN', category: 'cloud' },
  { id: 'netlify', name: 'Netlify PAT', regex: /nfp_[a-zA-Z0-9]{40,}/, envPrefix: 'NETLIFY_AUTH_TOKEN', category: 'cloud' },
  { id: 'azure', name: 'Azure Key', regex: /(?:AccountKey|SharedAccessKey|azure[_-]?(?:storage|key|account))\s*[=:]\s*[a-zA-Z0-9+/]{43}=/i, envPrefix: 'AZURE_API_KEY', category: 'cloud' },
  { id: 'supabase', name: 'Supabase Service Key', regex: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9_-]{50,}/, envPrefix: 'SUPABASE_SERVICE_ROLE_KEY', category: 'cloud' },

  // ── Communication (category: communication) ───────────────────────────
  { id: 'slack', name: 'Slack Token', regex: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}/, envPrefix: 'SLACK_TOKEN', category: 'communication' },
  { id: 'slack-webhook', name: 'Slack Webhook URL', regex: /hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[a-zA-Z0-9]{24}/, envPrefix: 'SLACK_WEBHOOK_URL', category: 'communication' },
  { id: 'slack-app', name: 'Slack App Token', regex: /xapp-[0-9]+-[A-Z0-9]+-[0-9]+-[a-z0-9]+/, envPrefix: 'SLACK_APP_TOKEN', category: 'communication' },
  { id: 'telegram-bot', name: 'Telegram Bot Token', regex: /[0-9]{8,10}:[A-Za-z0-9_-]{35}/, envPrefix: 'TELEGRAM_BOT_TOKEN', category: 'communication' },
  { id: 'discord-bot', name: 'Discord Bot Token', regex: /[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27,}/, envPrefix: 'DISCORD_BOT_TOKEN', category: 'communication' },
  { id: 'discord-webhook', name: 'Discord Webhook URL', regex: /discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+/, envPrefix: 'DISCORD_WEBHOOK_URL', category: 'communication' },
  { id: 'twilio', name: 'Twilio API Key', regex: /SK[0-9a-fA-F]{32}/, envPrefix: 'TWILIO_API_KEY', category: 'communication' },
  { id: 'sendgrid', name: 'SendGrid Key', regex: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/, envPrefix: 'SENDGRID_API_KEY', category: 'communication' },

  // ── Developer Platforms (category: developer) ─────────────────────────
  { id: 'github-pat', name: 'GitHub Token', regex: /ghp_[a-zA-Z0-9]{36}/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'github-fine', name: 'GitHub Fine-Grained PAT', regex: /github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'github-oauth', name: 'GitHub OAuth Token', regex: /gho_[a-zA-Z0-9]{36}/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'github-app', name: 'GitHub App Installation Token', regex: /ghs_[a-zA-Z0-9]{36}/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'github-refresh', name: 'GitHub Refresh Token', regex: /ghr_[a-zA-Z0-9]{36,}/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'gitlab', name: 'GitLab PAT', regex: /glpat-[a-zA-Z0-9_-]{20,}/, envPrefix: 'GITLAB_TOKEN', category: 'developer' },
  { id: 'gitlab-pipeline', name: 'GitLab Pipeline Trigger', regex: /glptt-[a-f0-9]{40,}/, envPrefix: 'GITLAB_TOKEN', category: 'developer' },
  { id: 'gitlab-runner', name: 'GitLab Runner Token', regex: /GR1348941[a-zA-Z0-9_-]{20,}/, envPrefix: 'GITLAB_TOKEN', category: 'developer' },
  { id: 'npm', name: 'npm Access Token', regex: /npm_[a-zA-Z0-9]{36}/, envPrefix: 'NPM_TOKEN', category: 'developer' },
  { id: 'pypi', name: 'PyPI API Token', regex: /pypi-[A-Za-z0-9_-]{50,}/, envPrefix: 'PYPI_API_TOKEN', category: 'developer' },
  { id: 'dockerhub', name: 'Docker Hub PAT', regex: /dckr_pat_[a-zA-Z0-9_-]{20,}/, envPrefix: 'DOCKER_TOKEN', category: 'developer' },
  { id: 'bitbucket', name: 'Bitbucket App Password', regex: /ATBB[a-zA-Z0-9]{32,}/, envPrefix: 'BITBUCKET_TOKEN', category: 'developer' },

  // ── Payment (category: payment) ───────────────────────────────────────
  { id: 'stripe-test', name: 'Stripe Test Key', regex: /sk_test_[0-9a-zA-Z]{24,}/, envPrefix: 'STRIPE_SECRET_KEY', category: 'payment' },
  { id: 'stripe-restricted', name: 'Stripe Restricted Key', regex: /rk_live_[0-9a-zA-Z]{24,}/, envPrefix: 'STRIPE_RESTRICTED_KEY', category: 'payment' },
  { id: 'stripe', name: 'Stripe Live Key', regex: /sk_live_[0-9a-zA-Z]{24,}/, envPrefix: 'STRIPE_SECRET_KEY', category: 'payment' },
  { id: 'stripe-webhook', name: 'Stripe Webhook Secret', regex: /whsec_[a-zA-Z0-9]{32,}/, envPrefix: 'STRIPE_WEBHOOK_SECRET', category: 'payment' },
  { id: 'square', name: 'Square API Key', regex: /sq0[a-z]{3}-[a-zA-Z0-9_-]{22,}/, envPrefix: 'SQUARE_ACCESS_TOKEN', category: 'payment' },

  // ── Database (category: database) ─────────────────────────────────────
  // Connection strings flag only when they embed a secret: a userinfo password
  // (user:pass@ / :pass@ — and for redis, any single userinfo token, since
  // pre-ACL Redis has no usernames) or a password=/pwd=/sslpassword= query
  // param. A credential-free URI (postgresql://localhost/db — the canonical MCP
  // server layout) is topology, not a credential exposure. Character classes
  // exclude quotes and commas so a match can never cross a JSON string boundary
  // on minified content, and every run is length-bounded so a line stuffed with
  // scheme literals stays linear-time (both adversarially verified).
  // The user/password classes additionally exclude $ { } | ; so an
  // env-var-interpolated password (postgres://app:${DB_PASSWORD}@db — the
  // recommended secure shape) and markdown-table/compound-env lines never read
  // as literal secrets; hosts keep $ { } (an interpolated HOST next to a real
  // password must still flag). Redis carves out the literal `default@` — the
  // standard Redis 6+ ACL username — from its single-token rule.
  { id: 'mongodb', name: 'MongoDB Connection String', regex: /mongodb(?:\+srv)?:\/\/(?:[^\s:@\/"',${}|;]{0,64}:[^\s@"',${}|;]{1,256}@[^\s"',]{1,512}|[^\s"']{0,512}[?&](?:password|pwd|sslpassword)=[^\s&"'${}]{1,256})/i, envPrefix: 'MONGODB_URI', category: 'database' },
  { id: 'postgres', name: 'PostgreSQL Connection String', regex: /postgres(?:ql)?:\/\/(?:[^\s:@\/"',${}|;]{0,64}:[^\s@"',${}|;]{1,256}@[^\s"',]{1,512}|[^\s"']{0,512}[?&](?:password|pwd|sslpassword)=[^\s&"'${}]{1,256})/i, envPrefix: 'DATABASE_URL', category: 'database' },
  { id: 'mysql', name: 'MySQL Connection String', regex: /mysql:\/\/(?:[^\s:@\/"',${}|;]{0,64}:[^\s@"',${}|;]{1,256}@[^\s"',]{1,512}|[^\s"']{0,512}[?&](?:password|pwd|sslpassword)=[^\s&"'${}]{1,256})/i, envPrefix: 'DATABASE_URL', category: 'database' },
  { id: 'redis', name: 'Redis Connection String', regex: /rediss?:\/\/(?:(?:[^\s:@\/"',${}|;]{0,64}:)?(?!default@)[^\s@"',${}|;]{1,256}@[^\s"',]{1,512}|[^\s"']{0,512}[?&](?:password|pwd|sslpassword)=[^\s&"'${}]{1,256})/i, envPrefix: 'REDIS_URL', category: 'database' },

  // ── Auth & Crypto (category: auth) ────────────────────────────────────
  { id: 'google', name: 'Google API Key', regex: /AIza[0-9A-Za-z_-]{35}/, envPrefix: 'GOOGLE_API_KEY', category: 'auth' },
  { id: 'google-oauth', name: 'Google OAuth Access Token', regex: /ya29\.[a-zA-Z0-9_-]{50,}/, envPrefix: 'GOOGLE_ACCESS_TOKEN', category: 'auth' },
  { id: 'pem-private-key', name: 'PEM Private Key', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/, envPrefix: 'PRIVATE_KEY', category: 'auth' },
  { id: 'firebase-fcm', name: 'Firebase FCM Server Key', regex: /AAAA[a-zA-Z0-9_-]{7}:[a-zA-Z0-9_-]{140,}/, envPrefix: 'FIREBASE_SERVER_KEY', category: 'auth' },

  // ── Monitoring (category: monitoring) ──────────────────────────────────
  { id: 'newrelic', name: 'New Relic API Key', regex: /NRAK-[A-Z0-9]{27}/, envPrefix: 'NEW_RELIC_API_KEY', category: 'monitoring' },
  { id: 'newrelic-insight', name: 'New Relic Insights Key', regex: /NRIQ-[A-Z0-9]{27,}/, envPrefix: 'NEW_RELIC_API_KEY', category: 'monitoring' },
  { id: 'sentry', name: 'Sentry Auth Token', regex: /sntrys_[a-zA-Z0-9]{40,}/, envPrefix: 'SENTRY_AUTH_TOKEN', category: 'monitoring' },
  { id: 'grafana', name: 'Grafana Cloud API Key', regex: /glc_[a-zA-Z0-9_+/]{32,}=*/, envPrefix: 'GRAFANA_API_KEY', category: 'monitoring' },
  { id: 'linear', name: 'Linear API Key', regex: /lin_api_[a-zA-Z0-9]{40,}/, envPrefix: 'LINEAR_API_KEY', category: 'monitoring' },
];

/**
 * Forms vendors issue today that no `SHARED_PATTERNS` entry matches (#135).
 *
 * These are entries of their own, after the shared catalog, and never a
 * rewrite of a shared entry: a wider regex takes a longer span, and a longer
 * span that holds a placeholder word, or that swallows the start of the next
 * key, would set aside a key the fixed-length entry reports. Kept apart, the
 * fixed-length `azure` and `slack` entries still run over the whole line by
 * themselves and each match is judged by itself, so what they report cannot
 * shrink; an entry here only adds a finding where none of them has one
 * (`lineMatches` in scan.ts; the scanners that stop at a line's first pattern
 * reach these last).
 *
 * The length in each is a floor, not a pinned length, because the vendors say
 * the lengths move. An open run could read on into the next key written
 * directly after it, and one match would then cover a placeholder and a real
 * key together; so each character of a run is taken only where the next key
 * does not start (`AZURE_KEY_CHAR`, `SLACK_SECRET_CHAR`, `GITHUB_TOKEN_CHAR`),
 * and the key after it is matched from its own start.
 */
const AZURE_KEY_NAME = '(?:AccountKey|SharedAccessKey|azure[_-]?(?:storage|key|account))';
/** A key character that does not start `<key name>=`: the run stops before a second key. */
const AZURE_KEY_CHAR = `(?:(?!${AZURE_KEY_NAME}\\s*[=:])[a-zA-Z0-9+/])`;
/** A secret character that does not start the `xox?-` prefix of a next token. */
const SLACK_SECRET_CHAR = '(?:(?!xox[baprs]-)[a-zA-Z0-9])';
/** A token character that does not start the `gh?_` prefix of a next token. */
const GITHUB_TOKEN_CHAR = '(?:(?!gh[pousr]_)[a-zA-Z0-9])';

export const ADDED_PATTERNS: CredentialPattern[] = [
  // Azure Storage account keys are 512-bit
  // (https://learn.microsoft.com/azure/storage/common/storage-account-keys-manage):
  // base64 of 64 bytes is 88 characters ending in `==`, which the 44-character
  // `azure` entry (43 key characters and one `=`, the Service Bus and Event
  // Hubs SharedAccessKey shape) does not match at all. `{43}` followed by an
  // open run matches exactly what `{43,}` would, and keeps the exact-length
  // quantifier the confidence score reads as a fixed-structure signal.
  { id: 'azure-open', name: 'Azure Key', regex: new RegExp(`${AZURE_KEY_NAME}\\s*[=:]\\s*${AZURE_KEY_CHAR}{43}${AZURE_KEY_CHAR}*={1,2}`, 'i'), envPrefix: 'AZURE_API_KEY', category: 'cloud' },
  // Slack (https://docs.slack.dev/authentication/tokens): the last
  // dash-separated segment is the secret. User tokens issued today carry three
  // numeric groups before it and bot tokens two, so a third is optional; the
  // secret's length has changed before (32 characters for user tokens since
  // August 2016), so 24 is a floor.
  { id: 'slack-open', name: 'Slack Token', regex: new RegExp(`xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-(?:[0-9]{10,13}-)?${SLACK_SECRET_CHAR}{24}${SLACK_SECRET_CHAR}*`), envPrefix: 'SLACK_TOKEN', category: 'communication' },
  // GitHub App user access tokens
  // (https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats).
  // GitHub says to "plan to support tokens up to 255 characters", so 36 is a
  // floor.
  { id: 'github-user-to-server', name: 'GitHub App User Access Token', regex: new RegExp(`ghu_${GITHUB_TOKEN_CHAR}{36}${GITHUB_TOKEN_CHAR}*`), envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  // Square access tokens: the example at
  // https://developer.squareup.com/docs/oauth-api/receive-and-manage-tokens
  // begins `EAAA` and is 64 characters; 60 after the prefix is a floor.
  // `EAAA` is also four ordinary base64 characters, so the token must stand
  // alone: no base64 or base64url character directly before it, and none, nor
  // base64 padding, directly after. That keeps image data in a `data:` URI and
  // `sha512-` integrity strings out. A `=` directly before is an assignment
  // (`SQUARE_ACCESS_TOKEN=EAAA...` in a `.env` file) and is matched. The
  // lookbehind sits after the literal (equivalent to a leading one) so the
  // quick-check still derives `EAAA`. Square's JWT access tokens (`eyJ...`)
  // are not matched here.
  { id: 'square-access-token', name: 'Square Access Token', regex: /EAAA(?<![A-Za-z0-9+/_-]EAAA)[a-zA-Z0-9_-]{60}[a-zA-Z0-9_-]*(?![A-Za-z0-9+/_=-])/, envPrefix: 'SQUARE_ACCESS_TOKEN', category: 'payment' },
];

/** Every pattern the scanners run: the shared catalog, then `ADDED_PATTERNS`. */
export const CREDENTIAL_PATTERNS: CredentialPattern[] = [...SHARED_PATTERNS, ...ADDED_PATTERNS];

/**
 * Quick-check regex: if a line contains ${VAR} but no credential prefix, skip it.
 * Auto-generated from pattern prefixes so it stays in sync as patterns are added.
 */
export const CREDENTIAL_PREFIX_QUICK_CHECK = new RegExp(
  CREDENTIAL_PATTERNS.map(p => {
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
