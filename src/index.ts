export { init } from './init';
export { scan, matchedValueOf, lineValuesOf, type ScanFinding, type ScanOptions, type LineValue } from './scan';
export {
  checkFindings, probeCredential, probeAwsKeyPair, probeFor, buildProbeRequest, summarizeValidity, VALIDITY_PROBES,
  type ValidityProbe, type ValidityResult, type ValidityState, type ValiditySummary, type ProbeDeps, type ProbeFetch,
  type SigningInput,
} from './validity';
export {
  scoreFinding, formatConfidence,
  patternSpecificity, valueEntropy, lengthTier, pathTier,
  type ConfidenceTier, type ConfidenceBreakdown, type ScoreFindingInput, type PathKind,
} from './confidence';
export { status, type StatusResult } from './status';
export { verify, type VerifyResult } from './verify';
export { detectAITools, toolDisplayName, type AITool, type Enforcement } from './detect';
export { CREDENTIAL_PATTERNS, SECRET_FILE_PATTERNS, CONFIG_FILES, CREDENTIAL_PREFIX_QUICK_CHECK, type CredentialPattern } from './patterns';
export { loadSecretlessIgnore, buildMatcher, DEFAULT_IGNORE_PATTERNS, type IgnoreMatcher, type LoadOptions as IgnoreLoadOptions } from './secretlessignore';
export { cleanTranscripts, discoverTranscripts, defaultTranscriptDir, type CleanResult, type CleanOptions, type TranscriptFinding, type TranscriptNotRead } from './transcript';
export { startWatch, stopWatch, isWatchRunning, watchStatus, installWatcher, resolveWatchDirs, type WatchStatus, type InstallWatcherResult } from './watch';
export {
  checkPromptText, matchedPatterns, storedValuesIn, refusalReason, promptTextOf, runPromptCheck,
  CHECK_PROMPT_FLAG, PROMPT_REFUSED_EXIT, type PromptCheck, type MatchedPattern,
} from './prompt-check';
export { doctor, quickDiagnosis, fixProfiles, type DoctorOptions, type DoctorResult, type DoctorFinding, type QuickDiagnosisResult, type ProfileInfo, type SecretExport, type FixResult, type Severity, type HealthStatus } from './doctor';

// MCP protection
export {
  discoverMcpConfigs, classifyEnvVars, McpVault,
  protectMcp, rewriteConfig, restoreConfig,
  type McpClient, type McpConfigFile, type McpServerEntry, type UncheckedMcpServer, type UnparsedMcpConfig,
  type ClassifiedEnv, type ProtectOptions, type ProtectResult, type UncheckedMcpConfig,
  type RewriteResult,
} from './mcp';

// Backend management
export {
  createBackend, isKeychainAvailable, isKeychainLikely, isOnePasswordAvailable, isOnePasswordLikely,
  resolveBackendType, readBackendConfig, writeBackendConfig,
  unsupportedBackend, UnsupportedBackendError, notReadLine,
  migrateSecrets,
  LocalBackend, MacOSKeychainBackend, LinuxKeychainBackend, VaultBackend,
  type SecretBackend, type WritableSecretBackend, type BackendHealth,
  type BackendType, type SelectableBackendType, type UnsupportedBackend, type VaultBackendConfig,
  type MigrateOptions, type MigrateResult,
} from './backends';

// Secret management
export { SecretStore, type SecretStoreOptions } from './secret-store';
export { runWithSecrets, type RunOptions } from './run';
export { parseEnvFile, importEnvFile, importEnvFiles, detectEnvFiles, EnvImportError, type EnvEntry, type ImportResult, type FileImport } from './env-import';
export { parseManifest, readManifest, checkManifest, type ManifestEntry, type ManifestCheck } from './manifest';
export { runSetup, type SetupOptions, type SetupResult } from './setup';
export { installPreCommitHook, uninstallPreCommitHook, isHookInstalled } from './git-hook';
export { scanStagedFiles } from './scan-staged';

// Scope discovery
export {
  discoverScope, detectProvider, createScopeProvider, lookUpScope,
  GCPScopeProvider, AWSScopeProvider, VaultScopeProvider,
  saveBaseline, loadBaseline, listBaselines, compareToBaseline, resetBaseline,
  type ScopeBaseline, type ScopeCheckResult, type ScopeProvider,
  type ScopeLookup, type DiscoverOptions,
} from './scope';

// Shell history scanning
export {
  scanHistory, cleanHistory,
  type HistoryFinding, type HistoryScanResult, type HistoryCleanResult,
  type HistoryFileNotRead, type HistoryLinesNotRead, type HistoryLinesNotReadReason,
} from './history';

// Broker service
export {
  PolicyEngine, matchGlob, isWithinTimeWindow,
  RateLimiter, AuditLogger, verifyAuditLog, AimClient,
  CredentialResolver, BrokerServer,
  startDaemon, stopDaemon, getDaemonStatus, isDaemonRunning, BROKER_TOKEN_FILE,
  CredentialEventEmitter, AUDIT_REASONS,
  type BrokerConfig, type ResolveRequest, type ResolveResponse,
  type PolicyRule, type PolicyConstraints, type PolicyEvaluation, type PolicyEvaluationCode,
  type AuditEntry, type AuditReason, type CodedAuditEntry, type AuditVerification, type AgentIdentity,
  type BrokerHealth, type BrokerStatus,
  type BrokerRoutes, type GrantRouteStatus, type GrantRouteSource,
  type ResolveRouteStatus, type ResolveOffReason, type PidFileBrokerStatus,
  type ResolverOptions, type DaemonOptions,
  type CredentialEvent, type CredentialEventAnchor, type CredentialEventType, type AlertLevel,
} from './broker';

// Kept for callers of the package entry. A grant file chooses its provider's adapter by name
// (`adapter` and `adapterOptions`), so the core exports no vendor's factory.
import {
  createOktaExchangeProvider as adapterFactory,
  type OktaAdapterOptions as AdapterFactoryOptions,
} from './broker/cpi/adapters/okta';
/** @deprecated Name the adapter in the grant file instead: `"adapter"` and `"adapterOptions"`. */
export const createOktaExchangeProvider = adapterFactory;
/** @deprecated Name the adapter in the grant file instead: `"adapter"` and `"adapterOptions"`. */
export type OktaAdapterOptions = AdapterFactoryOptions;

// Phantom references (secret:// URI scheme)
export {
  parseSecretRef, isSecretRef, findSecretRefs, buildSecretRef,
  resolveRef, resolveEnvRefs, RefResolutionError,
  type SecretRef, type SecretBackend as PhantomBackend,
  type ResolveResult, type ResolveError,
} from './phantom';

// AAP grant references (grant:// scheme — abstract, no backend topology)
export {
  isGrantRef, parseGrantRef, buildGrantRef, GRANT_SCHEME, type GrantRef,
} from './grant';

// AAP (Agent Authorization Protocol) — grant policy, CPI providers, resolver.
// The ATX verifier values live in @opena2a/atx-verify (import them from there);
// only their types are re-exported here, via ./broker.
export {
  GrantPolicy, EphemeralWorker, HttpsDownstreamCaller, GrantResolver,
  ExchangeProvider, HttpsTokenExchangeTransport, TokenExchangeRefusedError,
  MapProviderRegistry, mintBrokerAssertion, generateBrokerSigningKey, brokerPublicJwk,
  mintBrokerAssertionMlDsa65, mintHybridBrokerAssertion, generateBrokerPqcSigningKey,
  brokerPublicAkpJwk,
  RetrieveProvider, AssumeProvider,
  TOKEN_EXCHANGE_GRANT_TYPE, SUBJECT_TOKEN_TYPE_JWT, REQUESTED_TOKEN_TYPE_ACCESS,
  type Atx, type AtxSignature, type AtxPublicKey, type AtxTrustAnchors,
  type AtxVerifier, type AtxVerificationResult, type ResolutionContext, type RejectCategory,
  type GrantBinding, type GrantMatch, type GrantEvaluation,
  type AgentOperation, type OperationResult, type DownstreamCaller,
  type GrantResolverDeps, type GrantResolveInput, type GrantResolveOutcome, type TypedDenial,
  type CpiMode, type ResourceBinding, type ScopedCredential,
  type CredentialProvider, type ProviderRegistry,
  type ExchangeProviderConfig, type TokenExchangeRequest, type TokenExchangeResponse,
  type TokenExchangeTransport, type BrokerSigningKey,
  type BrokerPqcSigningKey, type PqcMintOptions, type JwsGeneralJson,
} from './broker';

// Identity Vault (requires @opena2a/aim-core)
export {
  vaultInit, vaultRegister, vaultList, vaultRotate, vaultRevoke,
  vaultAudit, vaultScan, vaultExec, vaultTest, vaultMigrate,
  loadAimCoreVault, loadAimCoreIdentity, getOrCreateAgent, getVaultStore,
  PATHS as VAULT_PATHS,
} from './vault-core';

// Session management
export {
  readSessionState, writeSessionState, getSessionStatus,
  isSessionWarm, clearSessionState, getSessionFilePath,
  SESSION_TAMPERED,
  DEFAULT_SESSION_TTL_SECONDS, MAX_SESSION_TTL_SECONDS,
  warmSession, isMacOS, isTouchIDAvailable,
  warm, preloadCache,
  installDaemon, uninstallDaemon, isDaemonInstalled,
  hookCheck, runHookCheck,
  type SessionState, type SessionStatus,
  type WarmResult, type CachePreload, type CachePreloadRefusal,
  type InstallResult, type UninstallResult,
  type HookCheckResult,
} from './session';
