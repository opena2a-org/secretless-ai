/**
 * One sample line for every credential pattern, of the shared package, of the
 * local list and of the list added after the catalog, for the tests that
 * compare the lists and run the samples through the scan.
 *
 * Every sample is put together when the test runs, from a prefix in pieces and
 * a body `run()` makes, so no file of this repository holds a whole value that
 * reads as a credential. A pattern with no sample here fails the tests that
 * use this table: a pattern the package gains needs a sample before the pin
 * in package.json can move.
 */

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const HEX = '0123456789abcdef';
const DIGITS = '0123456789';

/** `n` characters of `alphabet`: varied, and the same on every run. */
function run(n: number, alphabet: string = ALNUM): string {
  let out = '';
  let state = 7;
  for (let i = 0; i < n; i++) {
    state = (state * 31 + 11) % 997;
    out += alphabet[state % alphabet.length];
  }
  return out;
}

const join = (...parts: string[]): string => parts.join('');

/** A sample line for each pattern of `@opena2a/credential-patterns`, by id. */
export const PACKAGE_PATTERN_SAMPLES: Readonly<Record<string, string>> = {
  // AI/ML
  'anthropic': join('sk-', 'ant-', 'api03-', run(40)),
  'openai-proj': join('sk-', 'proj-', run(40)),
  'openrouter': join('sk-', 'or-', 'v1-', run(48)),
  'openai-legacy': join('sk-', run(48)),
  'groq': join('gsk', '_', run(40)),
  'replicate': join('r8', '_', run(40)),
  'huggingface': join('hf', '_', run(34)),
  'perplexity': join('pplx', '-', run(48)),
  'fireworks': join('fw', '_', run(32)),

  // Cloud
  'aws-access': join('AK', 'IA', run(16, UPPER)),
  'aws-sts': join('AS', 'IA', run(16, UPPER)),
  'aws-secret': join('aws_secret_', 'access_key = "', run(40), '"'),
  'gcp-service-account': join('"type": ', '"service_account"'),
  'digitalocean': join('dop_', 'v1_', run(64, HEX)),
  'heroku': join('HRKU', '-', run(36)),
  'fly-io': join('fo1', '_', run(40)),
  'netlify': join('nfp', '_', run(40)),
  'azure': join('Account', 'Key=', run(43), '='),
  'supabase': join('eyJhbGciOiJIUzI1NiIs', 'InR5cCI6IkpXVCJ9', '.', run(60)),

  // Communication
  'slack': join('xox', 'b-', run(11, DIGITS), '-', run(11, DIGITS), '-', run(24)),
  'slack-webhook': join('hooks.slack.com', '/services/', 'T', run(9, UPPER), '/B', run(9, UPPER), '/', run(24)),
  'slack-app': join('xapp', '-1-A', run(9, UPPER), '-', run(5, DIGITS), '-', run(16, HEX)),
  'telegram-bot': join(run(9, DIGITS), ':', run(35)),
  'discord-bot': join('M', run(25), '.', run(6), '.', run(30)),
  'discord-webhook': join('discord.com', '/api/webhooks/', run(18, DIGITS), '/', run(40)),
  'twilio': join('S', 'K', run(32, HEX)),
  'sendgrid': join('SG', '.', run(22), '.', run(43)),

  // Developer
  'github-pat': join('ghp', '_', run(36)),
  'github-fine': join('github_', 'pat_', run(22), '_', run(59)),
  'github-oauth': join('gho', '_', run(36)),
  'github-app': join('ghs', '_', run(36)),
  'github-refresh': join('ghr', '_', run(40)),
  'gitlab': join('glpat', '-', run(24)),
  'gitlab-pipeline': join('glptt', '-', run(40, HEX)),
  'gitlab-runner': join('GR13', '48941', run(24)),
  'npm': join('npm', '_', run(36)),
  'pypi': join('pypi', '-', run(60)),
  'dockerhub': join('dckr_', 'pat_', run(30)),
  'bitbucket': join('AT', 'BB', run(36)),

  // Payment
  'stripe-test': join('sk_', 'test_', run(30)),
  'stripe-restricted': join('rk_', 'live_', run(30)),
  'stripe': join('sk_', 'live_', run(30)),
  'stripe-webhook': join('whsec', '_', run(36)),
  'square': join('sq0', 'atp-', run(24)),

  // Database
  'mongodb': join('mongodb+srv', '://', 'svc:', run(20), '@cluster0.db.internal/app'),
  'postgres': join('postgres', '://', 'svc:', run(20), '@db.internal:5432/app'),
  'mysql': join('mysql', '://', 'svc:', run(20), '@db.internal:3306/app'),
  'redis': join('redis', '://', ':', run(20), '@cache.internal:6379/0'),

  // Auth
  'google': join('AI', 'za', run(35)),
  'google-oauth': join('ya29', '.', run(60)),
  'pem-private-key': join('-----BEGIN ', 'PRIVATE KEY', '-----'),
  'firebase-fcm': join('AAAA', run(7), ':', run(150)),

  // Monitoring
  'newrelic': join('NRAK', '-', run(27, UPPER)),
  'newrelic-insight': join('NRIQ', '-', run(30, UPPER)),
  'sentry': join('sntrys', '_', run(44)),
  'grafana': join('glc', '_', run(40)),
  'linear': join('lin_', 'api_', run(44)),
};

/** A sample line for each pattern of `LOCAL_PATTERNS` (src/patterns.ts), by id. */
export const LOCAL_PATTERN_SAMPLES: Readonly<Record<string, string>> = {
  'cmd-bearer': join('curl -H "Authorization: ', 'Bearer ', run(30), '" https://api.internal/v1'),
  'cmd-api-key': join('deploy --api', '-key ', run(30)),
  'cmd-export': join('export SERVICE_', 'TOKEN=', run(30)),
  'cmd-secret-set': join('secretless-ai secret set SERVICE_', 'KEY=', run(12)),
  'secretless-bundle': join('secretless-bundle', '.v1.', run(20), '.', run(20), '.', run(40)),
  'secret-assignment': join('SERVICE_', 'PASSWORD=', run(16)),
};

/** A sample line for each pattern of `ADDED_PATTERNS` (src/added-patterns.ts), by id. */
export const ADDED_PATTERN_SAMPLES: Readonly<Record<string, string>> = {
  'azure-open': join('Account', 'Key=', run(86), '=='),
  'slack-open': join('xox', 'p-', run(11, DIGITS), '-', run(11, DIGITS), '-', run(12, DIGITS), '-', run(32)),
  'github-user-to-server': join('ghu', '_', run(36)),
  'square-access-token': join('EA', 'AA', run(60)),
};
