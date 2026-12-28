/**
 * The credential patterns run after the shared catalog. They are in a file of
 * their own that imports nothing at run time: src/secret-annotations.ts reads
 * them too, and the MCP wrapper imports that file from a copy of dist/ that
 * has no node_modules.
 */
import type { CredentialPattern } from './patterns';

/**
 * Forms vendors issue today that no `SHARED_PATTERNS` entry (src/patterns.ts)
 * matches (#135).
 *
 * These are entries of their own, after the shared catalog, and never a
 * rewrite of a shared entry: a wider regex takes a longer span, and a longer
 * span that holds a placeholder word, or that swallows the start of the next
 * key, would set aside a key the fixed-length entry reports. Kept apart, the
 * fixed-length `azure` and `slack` entries still run over the whole line by
 * themselves and each match is judged by itself, so what they report cannot
 * shrink; an entry here only adds a finding where none of them has one
 * (`lineMatches` in scan.ts; the scanners that stop at a line's first pattern
 * reach these last). The prefix of an entry here does not make the shared
 * catalog read a line it skips for a reference (`sharedCatalogSkips` in
 * scan.ts). A value of an MCP server's env that only findings made here lie
 * on is still reported under the pattern of the shared catalog its decoded
 * text matches, by `envFindingsOnLine` (mcp/env-secrets.ts).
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
