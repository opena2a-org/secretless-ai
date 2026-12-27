/**
 * Broker HTTP server — mediates credential access via Unix socket and HTTP.
 *
 * Primary transport: Unix domain socket at ~/.secretless-ai/broker.sock
 * Fallback transport: HTTP on 127.0.0.1:19421 (for Docker/non-Unix clients)
 *
 * Routes:
 *   POST /resolve  — Resolve a credential for an agent (policy-gated)
 *   POST /grant    — Run an operation under a grant (404 unless a grant resolver is configured)
 *   ANY  /g/<grant>/<path> — The same, with the grant and the operation read from the request
 *                    itself (404 unless a grant resolver and an agent credential file are configured)
 *   GET  /health   — Health check
 *   GET  /status   — Extended status with metrics
 *
 * POST /resolve answers 404 on a broker built with `resolver: null`, as /grant does with no
 * grant resolver; /status reports which of the two routes are served.
 *
 * Never binds to 0.0.0.0. All traffic is localhost-only.
 */

import * as http from 'http';
import * as fs from 'fs';
import * as crypto from 'crypto';
import * as net from 'net';
import * as path from 'path';
import * as os from 'os';
import type {
  AuditReason, BrokerConfig, ResolveRequest, BrokerHealth, BrokerStatus, BrokerRoutes, GrantRouteSource,
  ResolveOffReason,
} from './types';
import { PolicyEngine } from './policy';
import { CredentialResolver } from './resolver';
import { AuditLogger } from './audit';
import type { DecisionSource } from './decision-events';
import { AimClient } from './aim-client';
import { lookUpScope } from '../scope';
import { parseJsonRefusingDuplicates } from './strict-json';
import { parsedAgentId, unparsed } from './parsed-form';
import type { GrantResolver, GrantResolveInput, TypedDenial } from './grant-resolver';
import type { AgentOperation, OperationResult } from './worker';
import {
  PROXY_METHODS, PROXY_PREFIX, isJsonContentType, parseProxyTarget, proxyGrantRef, readAgentCredential,
} from './proxy';

/** Default path to the broker authentication token file. */
export const TOKEN_FILE = path.join(os.homedir(), '.secretless-ai', 'broker.token');

/** Maximum request body size (64 KB — credential names should be tiny). */
const MAX_BODY_SIZE = 64 * 1024;

/** The listener a request came in on. */
type Transport = 'socket' | 'http';

/** The record's code for a 4xx from AIM, by status. */
function aimClientErrorCode(status: number): AuditReason {
  switch (status) {
    case 401: return 'aim-unauthorized';
    case 403: return 'aim-forbidden';
    case 404: return 'aim-not-found';
    case 429: return 'aim-rate-limited';
    default: return 'aim-client-error';
  }
}

/**
 * The AIM client for a broker configured by `config`, or null when it names no AIM URL.
 *
 * A 4xx from AIM is written to `audit` as a code by status. The request URL is not written: a
 * lookup URL carries the agent id the caller sent. The daemon calls this too, so that a grant
 * resolver and the server it is handed to ask one client and write to one log.
 */
export function createAimClient(config: BrokerConfig, audit: AuditLogger): AimClient | null {
  if (!config.aimUrl) return null;
  return new AimClient(config.aimUrl, {
    authToken: config.aimToken,
    onAuthError: ({ status }) => {
      audit.logEvent(
        'aim_auth_error',
        'broker',
        '',
        '',
        'denied',
        aimClientErrorCode(status),
        0,
      );
    },
  });
}

export class BrokerServer {
  private readonly config: BrokerConfig;
  /** Null when built with `resolver: null`: no engine, no policy file read. */
  private readonly policy: PolicyEngine | null;
  /** Null when built with `resolver: null`: `/resolve` answers 404. */
  private readonly resolver: CredentialResolver | null;
  /** Why `/resolve` is off; null while it is served. */
  private readonly resolveOff: ResolveOffReason | null;
  /** What the grant resolver was loaded from, as `/status` reports it. */
  private readonly grantSource: GrantRouteSource | null;
  private readonly audit: AuditLogger;
  private readonly aimClient: AimClient | null;
  /** AAP grant resolver (Exchange mode). Null when AAP authorization is not configured. */
  private readonly grantResolver: GrantResolver | null;
  /** The agent credential file the proxy route presents. Null when the route is off. */
  private readonly agentAtxFile: string | null;

  private socketServer: http.Server | null = null;
  private httpServer: http.Server | null = null;
  private startedAt: Date | null = null;
  private requestCount = 0;
  private authToken: Buffer | null = null;
  private aimReachable = false;

  /**
   * The policy engine is built here from `config.policyFile`, for a broker that
   * serves `/resolve`; `deps` has no `policy` entry. A caller-supplied engine
   * replaced every allow and deny decision the broker makes, so an engine whose
   * `evaluate()` always allowed served every credential while the server still
   * loaded and reported the operator's policy. A `policy` passed from
   * JavaScript, where the type does not stop it, is refused rather than ignored.
   *
   * `resolver: null` builds a broker that serves no `/resolve`, in the form
   * `aimClient: null` builds one with no AIM: no credential resolver and no
   * policy engine are constructed, no policy file is read, and `/resolve`
   * answers 404. A dependency that contradicts the one it qualifies is refused
   * rather than reported: `config.policyFile` or `resolveOff` beside the wrong
   * `resolver`, and `grantSource` without a `grantResolver`.
   */
  constructor(
    config: BrokerConfig,
    deps?: {
      /** The credential resolver. `null` turns `/resolve` off; omitted, the default resolver is built. */
      resolver?: CredentialResolver | null;
      audit?: AuditLogger;
      aimClient?: AimClient | null;
      grantResolver?: GrantResolver | null;
      /** Why `resolver` is null, as `/status` reports it. Default 'disabled'. Refused with a resolver. */
      resolveOff?: ResolveOffReason;
      /** What `grantResolver` was loaded from, as `/status` reports it. Refused without one. */
      grantSource?: GrantRouteSource;
      /**
       * The file holding the credential of the one agent the proxy route (`/g/<grant>/...`)
       * serves, read on each proxied call. Omitted, or without a `grantResolver`, the route
       * answers 404.
       */
      agentAtxFile?: string;
    },
  ) {
    if ((deps as Record<string, unknown> | undefined)?.policy !== undefined) {
      throw new TypeError(
        'BrokerServer does not accept a policy dependency: the policy engine is built ' +
        'from config.policyFile. Set config.policyFile and remove policy from the dependencies.',
      );
    }
    const resolverOff = deps?.resolver === null;
    if (resolverOff && config.policyFile !== undefined) {
      throw new TypeError(
        'BrokerServer built with resolver: null does not accept config.policyFile: ' +
        'the broker serves no POST /resolve, so the file would not be read. ' +
        'Remove config.policyFile, or remove resolver: null.',
      );
    }
    if (!resolverOff && deps?.resolveOff !== undefined) {
      throw new TypeError(
        'BrokerServer built with a resolver does not accept resolveOff: ' +
        'the member describes a broker built with resolver: null, and this one has a resolver. ' +
        'Remove resolveOff, or pass resolver: null.',
      );
    }
    if (deps?.grantSource !== undefined && !deps.grantResolver) {
      throw new TypeError(
        'BrokerServer built without a grantResolver does not accept grantSource: ' +
        'the member describes a served POST /grant, and this broker serves none. ' +
        'Remove grantSource, or pass the grantResolver loaded from the same file.',
      );
    }
    this.config = config;
    this.policy = resolverOff ? null : new PolicyEngine({ policyFile: config.policyFile });
    this.resolver = deps?.resolver !== undefined ? deps.resolver : new CredentialResolver();
    this.resolveOff = resolverOff ? (deps?.resolveOff ?? 'disabled') : null;
    this.audit = deps?.audit
      ?? new AuditLogger(config.auditLog, { decisionEventsFile: config.decisionEventsFile });
    this.grantResolver = deps?.grantResolver ?? null;
    this.agentAtxFile = deps?.agentAtxFile ?? null;
    // Copied member by member: a source with more members (a GrantConfig, which carries the
    // private key path and the verifier) never reaches /status through a spread.
    this.grantSource = deps?.grantSource !== undefined
      ? {
          file: deps.grantSource.file,
          bindingCount: deps.grantSource.bindingCount,
          providerCount: deps.grantSource.providerCount,
          assertionPublicKeyFile: deps.grantSource.assertionPublicKeyFile,
          assertionKeyCreated: deps.grantSource.assertionKeyCreated,
        }
      : null;
    this.aimClient = deps?.aimClient !== undefined
      ? deps.aimClient
      : createAimClient(config, this.audit);
  }

  /**
   * Start the broker server on both Unix socket and HTTP port.
   */
  async start(): Promise<void> {
    // A policy file that EXISTS and cannot be loaded is a hard startup failure.
    //
    // This used to be swallowed, under a comment reading "No policies is fine —
    // default deny applies". That premise is false: `loadPolicies()` returns 0
    // WITHOUT throwing when the file is absent, so the catch was reachable only
    // in the one case it claimed to be handling safely — a policy file the
    // operator wrote that failed to parse or validate. The broker then started
    // serving credentials with zero rules.
    //
    // Refusing to start is deliberate and is the other half of the constraint
    // validation in policy.ts. With that validation throwing and this catch
    // still in place, a malformed constraint would turn a silent fail-OPEN into
    // a silent deny-everything with no diagnosis, and the operator's rational
    // next move is to delete the policy file — which is a fail-open again, by
    // hand. A daemon that cannot apply the policy it was given must say so and
    // stop, not pick a direction quietly.
    // Awaited, and deliberately unguarded: `loadPolicies()` became async in
    // 0.23.0 so it could scan the raw file for duplicate members before
    // JSON.parse collapses them. An un-awaited call would resolve to a Promise
    // and leave the engine at zero rules, so the throw has to reach here.
    // Everything below — including the bearer token write — is downstream, so a
    // refused policy file leaves no socket and no token for a client to
    // authenticate against. A broker built with resolver: null has no engine
    // and reads no policy file, named or default.
    if (this.policy) await this.policy.loadPolicies();

    // Generate and persist bearer token for caller authentication
    const tokenFile = this.config.tokenFile ?? TOKEN_FILE;
    const tokenHex = crypto.randomBytes(32).toString('hex');
    this.authToken = Buffer.from(tokenHex, 'utf-8');
    const tokenDir = path.dirname(tokenFile);
    fs.mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(tokenFile, tokenHex, { mode: 0o600 });

    this.startedAt = new Date();

    // Remove stale socket file
    if (fs.existsSync(this.config.socketPath)) {
      // Check if something is actually listening
      const inUse = await this.isSocketInUse(this.config.socketPath);
      if (inUse) {
        throw new Error(`Socket ${this.config.socketPath} is already in use`);
      }
      fs.unlinkSync(this.config.socketPath);
    }

    // Each listener names its transport, so a refused request is recorded by transport.
    const handler = (transport: Transport) => (req: http.IncomingMessage, res: http.ServerResponse) => {
      this.handleRequest(req, res, transport);
    };

    // Start Unix socket server
    this.socketServer = http.createServer(handler('socket'));
    await new Promise<void>((resolve, reject) => {
      this.socketServer!.on('error', reject);
      this.socketServer!.listen(this.config.socketPath, () => {
        // Restrict socket permissions
        try { fs.chmodSync(this.config.socketPath, 0o600); } catch { /* ignore */ }
        resolve();
      });
    });

    // Start HTTP server (localhost only)
    this.httpServer = http.createServer(handler('http'));
    await new Promise<void>((resolve, reject) => {
      this.httpServer!.on('error', reject);
      this.httpServer!.listen(this.config.httpPort, '127.0.0.1', () => {
        resolve();
      });
    });

    // One-shot AIM reachability probe. Non-blocking: failures don't prevent startup,
    // but the result is reflected in status so operators know the real state.
    if (this.aimClient) {
      try {
        this.aimReachable = await this.aimClient.isAvailable();
      } catch {
        this.aimReachable = false;
      }
      if (!this.aimReachable) {
        this.audit.logEvent(
          'aim_unreachable',
          'broker',
          '',
          '',
          'denied',
          'aim-unreachable',
          0,
        );
      }
    }

    this.audit.logEvent('startup', 'broker', '', '', 'allowed', 'broker-started', 0);
  }

  /**
   * Stop the broker server gracefully.
   */
  async stop(): Promise<void> {
    this.audit.logEvent('shutdown', 'broker', '', '', 'allowed', 'broker-stopping', 0);

    const closeServer = (server: http.Server | null): Promise<void> => {
      return new Promise((resolve) => {
        if (!server) { resolve(); return; }
        server.close(() => resolve());
        // Force-close after 5 seconds
        setTimeout(() => resolve(), 5000);
      });
    };

    await Promise.all([
      closeServer(this.socketServer),
      closeServer(this.httpServer),
    ]);

    // Clean up socket file
    if (fs.existsSync(this.config.socketPath)) {
      try { fs.unlinkSync(this.config.socketPath); } catch { /* ignore */ }
    }

    // Clean up token file
    try { fs.unlinkSync(this.config.tokenFile ?? TOKEN_FILE); } catch { /* ignore */ }
    this.authToken = null;

    this.socketServer = null;
    this.httpServer = null;
    this.audit.close();
  }

  /** Get the health status. */
  getHealth(): BrokerHealth {
    const uptimeSeconds = this.startedAt
      ? Math.floor((Date.now() - this.startedAt.getTime()) / 1000)
      : 0;

    return {
      healthy: this.socketServer !== null || this.httpServer !== null,
      uptimeSeconds,
      requestCount: this.requestCount,
      aimConfigured: this.aimClient !== null,
      aimReachable: this.aimReachable,
      policyCount: this.policy?.ruleCount ?? 0,
      grantServed: this.grantResolver !== null,
      resolveServed: this.resolver !== null,
    };
  }

  /** The capability routes, from the dependencies this broker was built with. */
  private getRoutes(): BrokerRoutes {
    return {
      grant: this.grantResolver ? { served: true, source: this.grantSource } : { served: false },
      resolve: this.resolver && this.policy
        ? { served: true, policyFile: this.policy.loadedFrom }
        : { served: false, reason: this.resolveOff ?? 'disabled' },
    };
  }

  /** Get extended status. */
  getStatus(): BrokerStatus {
    const health = this.getHealth();
    return {
      ...health,
      pid: process.pid,
      startedAt: this.startedAt?.toISOString() ?? '',
      socketPath: this.config.socketPath,
      httpPort: this.config.httpPort,
      routes: this.getRoutes(),
    };
  }

  /** Route incoming HTTP requests. */
  private handleRequest(req: http.IncomingMessage, res: http.ServerResponse, transport: Transport): void {
    this.requestCount++;

    // Authenticate caller via bearer token (defense in depth: applies to both HTTP and Unix socket)
    if (!this.verifyAuth(req)) {
      // Recorded by transport, with no address: the HTTP listener binds 127.0.0.1 only, so the
      // address is a loopback address, or absent on the socket, and names nobody.
      this.audit.logEvent(
        'auth',
        'unknown',
        '',
        '',
        'denied',
        transport === 'socket' ? 'auth-refused-socket' : 'auth-refused-http',
        0,
        this.proxyDecision(req.url ?? '/'),
      );
      this.sendJson(res, 401, { error: 'Unauthorized' });
      return;
    }

    const url = req.url ?? '/';
    const method = req.method ?? 'GET';

    if (method === 'POST' && url === '/resolve') {
      this.handleResolve(req, res);
      return;
    }

    if (method === 'POST' && url === '/grant') {
      this.handleGrant(req, res);
      return;
    }

    if (method === 'GET' && url === '/health') {
      this.sendJson(res, 200, this.getHealth());
      return;
    }

    if (method === 'GET' && url === '/status') {
      this.sendJson(res, 200, this.getStatus());
      return;
    }

    // Reached only past verifyAuth above, like every route: the proxy route has no path that
    // answers without the broker token.
    if (url.startsWith(PROXY_PREFIX)) {
      void this.handleProxy(req, res, url, method, this.proxyDecision(url));
      return;
    }

    this.sendJson(res, 404, { error: 'Not found' });
  }

  /**
   * Verify the Authorization header contains the correct bearer token.
   * Uses constant-time comparison to prevent timing attacks.
   */
  private verifyAuth(req: http.IncomingMessage): boolean {
    if (!this.authToken) return false;

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) return false;

    const providedToken = Buffer.from(authHeader.slice(7), 'utf-8');
    if (providedToken.length !== this.authToken.length) return false;

    return crypto.timingSafeEqual(providedToken, this.authToken);
  }

  /** Handle POST /resolve — the core credential resolution endpoint. */
  private handleResolve(req: http.IncomingMessage, res: http.ServerResponse): void {
    const policy = this.policy;
    const resolver = this.resolver;
    if (!policy || !resolver) {
      // Built with resolver: null. The answer /grant gives with no grant resolver, before the
      // body is read: no scan, no policy evaluation, no store and no environment lookup.
      this.sendJson(res, 404, { error: 'Not found' });
      return;
    }
    const startTime = Date.now();

    this.readBody(req).then(async (body) => {
      // The same duplicate-member scan as /grant, on the raw body before
      // JSON.parse keeps the last copy of a repeated member. A scanner that
      // will not load withholds the request rather than parsing without it.
      const scanned = await parseJsonRefusingDuplicates(body);
      if (!scanned.ok) {
        if (scanned.reason === 'scanner-unavailable') {
          // The code names the failed module load. The loader's message is written nowhere: it
          // carries paths from the operator's machine, and the import line in the broker docs
          // reproduces it on the operator's own terminal.
          this.audit.logEvent('error', 'broker', '', '', 'denied', 'scanner-unavailable-resolve', 0);
          this.sendJson(res, 503, {
            error: 'Credential resolution is unavailable on this broker (see the broker audit log)',
          });
        } else if (scanned.reason === 'duplicate-member') {
          this.sendJson(res, 400, {
            error: `Duplicate member "${scanned.member}" in request body (duplicate JSON names are parser-divergent and refused)`,
          });
        } else {
          this.sendJson(res, 400, { error: 'Invalid JSON' });
        }
        return;
      }

      let request: ResolveRequest;
      try {
        request = parseResolveRequest(scanned.value);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Invalid request';
        this.sendJson(res, 400, { error: message });
        return;
      }

      // The record writes the agent id as sent only when it parses as a DID or an agent name of
      // at most 128 bytes, and the credential name as sent only when a rule's selector names it
      // exactly or the resolver returns a value for it; anything else is `unparsed:<length>`.
      // The AIM lookup, the policy decision and the resolution use both as sent.
      const recordedAgent = parsedAgentId(request.agentId);
      let recordedName = policy.configures(request.credentialName)
        ? request.credentialName
        : unparsed(request.credentialName);

      // Fetch agent identity from AIM (if configured)
      const agentIdentity = this.aimClient
        ? await this.aimClient.getAgentIdentity(request.agentId)
        : undefined;

      // Evaluate policy
      const evaluation = policy.evaluate(
        request.agentId,
        request.credentialName,
        agentIdentity,
      );

      const latencyMs = Date.now() - startTime;

      // An evaluation that waits on a scope lookup is decided below, on the value to be served.
      if (!evaluation.allowed && !evaluation.awaitsScopeLookup) {
        this.audit.logEvent(
          'resolve',
          recordedAgent,
          recordedName,
          evaluation.matchedRuleId,
          'denied',
          evaluation.code,
          latencyMs,
        );
        this.sendJson(res, 403, { error: 'Access denied', reason: evaluation.reason });
        return;
      }

      // Resolve the credential
      try {
        const value = await resolver.resolve(request.credentialName);
        if (value === undefined) {
          this.audit.logEvent(
            'resolve',
            recordedAgent,
            recordedName,
            evaluation.matchedRuleId,
            'denied',
            'credential-not-found',
            Date.now() - startTime,
          );
          this.sendJson(res, 404, { error: 'Credential not found' });
          return;
        }

        // The resolver returned a value for the name, so the name is one it resolves.
        recordedName = request.credentialName;

        // The lookup is made with the value read above, and that value is the one sent, so the
        // permissions checked are those of the credential the agent gets.
        const decision = evaluation.awaitsScopeLookup
          ? policy.applyScopeLookup(evaluation, request.credentialName, await lookUpScope(value))
          : evaluation;
        if (!decision.allowed) {
          this.audit.logEvent(
            'resolve',
            recordedAgent,
            recordedName,
            decision.matchedRuleId,
            'denied',
            decision.code,
            Date.now() - startTime,
          );
          this.sendJson(res, 403, { error: 'Access denied', reason: decision.reason });
          return;
        }

        this.audit.logEvent(
          'resolve',
          recordedAgent,
          recordedName,
          decision.matchedRuleId,
          'allowed',
          decision.code,
          Date.now() - startTime,
        );

        this.sendJson(res, 200, { value });
      } catch {
        // The backend's message is written nowhere: nothing closes what a backend puts in it, and
        // a backend that echoes its input could put a credential value there.
        this.audit.logEvent(
          'resolve',
          recordedAgent,
          recordedName,
          evaluation.matchedRuleId,
          'denied',
          'backend-error',
          Date.now() - startTime,
        );
        this.sendJson(res, 500, { error: 'Internal error' });
      }
    }).catch(() => {
      this.sendJson(res, 400, { error: 'Failed to read request body' });
    });
  }

  /**
   * Handle POST /grant — the AAP §6 resolution endpoint.
   *
   * The agent presents its ATX, a grant reference, and a logical operation. The broker
   * verifies, authorizes, resolves a scoped credential, runs the operation in an ephemeral
   * worker, and returns ONLY the result. Every failure is the same opaque denial (§6.6).
   */
  private handleGrant(req: http.IncomingMessage, res: http.ServerResponse): void {
    if (!this.grantResolver) {
      // AAP authorization not configured on this broker.
      this.sendJson(res, 404, { error: 'Not found' });
      return;
    }

    this.readBody(req).then(async (body) => {
      // Strict-parse the raw body before JSON.parse can collapse it: the grant
      // request carries the signed ATX credential verbatim, and every member of
      // the body (agentId, grant, atx, operation) feeds an authorization
      // decision, so there is no layer with sanctioned RFC 8259 §4 last-wins
      // semantics. A duplicate member at any depth — exact-name or a
      // fold-colliding case variant — refuses the request. Dynamic import:
      // @opena2a/atx-verify is ESM-only and this package is CJS (same pattern
      // as the cli-ui/telemetry consumers in src/cli.ts).
      // The module resolution and the scan get SEPARATE arms. One `catch` used
      // to cover both, and its comment named only `StrictParseError` — so if
      // `@opena2a/atx-verify` ever failed to resolve, every grant request
      // returned `400 Invalid JSON` and told each caller their body was
      // malformed while the security module was silently absent. Nothing
      // anywhere said the check had not run. That is an undiagnosable outage,
      // and the rational operator response to one is to disable whatever looks
      // broken. Our fault and the caller's fault are different answers.
      let firstDuplicateMember: (text: string) => string | null;
      try {
        ({ firstDuplicateMember } = await import('@opena2a/atx-verify'));
      } catch {
        // As on /resolve: the code names the failed module load, and the loader's message is
        // written nowhere.
        this.audit.logEvent('error', 'broker', '', '', 'denied', 'scanner-unavailable-grant', 0);
        this.sendJson(res, 503, {
          error: 'Credential authorization is unavailable on this broker (see the broker audit log)',
        });
        return;
      }

      try {
        const dup = firstDuplicateMember(body);
        if (dup !== null) {
          this.sendJson(res, 400, {
            error: `Duplicate member "${dup}" in request body (duplicate JSON names are parser-divergent and refused)`,
          });
          return;
        }
      } catch {
        // StrictParseError: body is not a single well-formed JSON value. Same
        // rejection parseGrantResolveInput would produce — fail closed here.
        this.sendJson(res, 400, { error: 'Invalid JSON' });
        return;
      }

      let input: GrantResolveInput;
      try {
        input = parseGrantResolveInput(body);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Invalid request';
        this.sendJson(res, 400, { error: message });
        return;
      }

      const outcome = await this.grantResolver!.resolve(input);
      if (outcome.ok) {
        // Only the operation result crosses back — never the token or any backend detail.
        this.sendJson(res, 200, { result: outcome.result });
      } else {
        // Uniform opaque denial. Diagnostic detail is in the audit log, not here. A refusal by
        // the binding's guard alone carries a reason.
        this.sendJson(res, 403, deniedAnswer(outcome.denial));
      }
    }).catch(() => {
      this.sendJson(res, 400, { error: 'Failed to read request body' });
    });
  }

  /**
   * Handle `/g/<grant>/<path>`: a grant request written as the API call itself.
   *
   * The grant is the first path segment, the operation is the request's method, the rest of
   * its path, its query and its JSON body, and the credential is the one in the file named at
   * start. That input goes to the same `GrantResolver.resolve` that `/grant` calls, so the
   * checks, the audit record and the opaque denial are the ones a grant gets.
   *
   * Nothing the agent sends in a header is forwarded: the downstream caller builds its own
   * headers, and the scoped token is added there, inside the worker. Nothing the downstream
   * sends in a header is passed back: the answer is its status and body. Under a binding that
   * lists fields, that body is the one the resolver returns, with a stand-in for every value the
   * list does not name.
   */
  private async handleProxy(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    url: string,
    method: string,
    decision: DecisionSource | undefined,
  ): Promise<void> {
    const grantResolver = this.grantResolver;
    const agentAtxFile = this.agentAtxFile;
    if (!grantResolver || agentAtxFile === null) {
      // The answer /grant gives with no grant resolver.
      this.sendJson(res, 404, { error: 'Not found' });
      return;
    }

    try {
      if (!PROXY_METHODS.includes(method)) {
        this.sendJson(res, 405, { error: 'Method not allowed' }, { Allow: PROXY_METHODS.join(', ') });
        return;
      }

      const target = parseProxyTarget(url);
      if ('error' in target) {
        this.sendJson(res, 400, { error: target.error });
        return;
      }

      let body: string;
      try {
        body = await this.readBody(req);
      } catch {
        this.sendJson(res, 400, { error: 'Failed to read request body' });
        return;
      }

      const operation: AgentOperation = { method, path: target.path };
      if (target.query !== undefined) operation.query = target.query;

      if (body !== '') {
        // The worker sends a body as JSON and nothing else, so a body in another form could
        // only be forwarded as something the agent's client did not send.
        if (!isJsonContentType(req.headers['content-type'])) {
          this.sendJson(res, 415, { error: 'Unsupported media type: a request body must be application/json' });
          return;
        }
        // The same scan as /grant, on the raw body before JSON.parse keeps the last copy of a
        // repeated member: the downstream would otherwise act on a body its own parser might
        // read differently from the one recorded here.
        const scanned = await parseJsonRefusingDuplicates(body);
        if (!scanned.ok) {
          if (scanned.reason === 'scanner-unavailable') {
            this.refuseProxyWithoutScanner(res, decision);
          } else if (scanned.reason === 'duplicate-member') {
            this.sendJson(res, 400, {
              error: `Duplicate member "${scanned.member}" in request body (duplicate JSON names are parser-divergent and refused)`,
            });
          } else {
            this.sendJson(res, 400, { error: 'Invalid JSON' });
          }
          return;
        }
        operation.body = scanned.value;
      }

      // Read on each call, so a credential renewed in place is the one presented.
      const read = await readAgentCredential(agentAtxFile);
      if (!read.ok) {
        if (read.reason === 'scanner-unavailable') {
          this.refuseProxyWithoutScanner(res, decision);
          return;
        }
        // Fixed text and one code: the file's path, its content and the reason it could not be
        // read are written nowhere.
        this.audit.logEvent('proxy', 'broker', '', '', 'denied', 'proxy-agent-credential-unreadable', 0, decision);
        this.sendJson(res, 503, {
          error: 'The proxy route is unavailable on this broker (see the broker audit log)',
        });
        return;
      }

      const input: GrantResolveInput = {
        agentId: read.credential.agentId,
        atx: read.credential.atx,
        grant: target.grant,
        operation,
      };
      const outcome = await grantResolver.resolve(input);
      if (outcome.ok) {
        // Only the operation result crosses back — never the token or any backend detail.
        this.sendDownstreamResult(res, outcome.result);
      } else {
        // Uniform opaque denial, as on /grant. Diagnostic detail is in the audit log, not here.
        this.sendJson(res, 403, deniedAnswer(outcome.denial));
      }
    } catch {
      // Nothing above is expected to throw. The text of what did is written nowhere.
      if (!res.headersSent) this.sendJson(res, 500, { error: 'Internal error' });
      else res.end();
    }
  }

  /**
   * What a decision event may say of a call on the proxy route besides its record: the grant its
   * URL names and that grant's upstream, as `GrantResolver.decisionContext` gives them. Every
   * record this server writes for such a call is handed it, the refusal of a call with no broker
   * token among them, since none of those records holds the grant. Undefined for any other URL.
   *
   * It is a function the logger calls only when it writes decision events: with none written,
   * the URL is not read here and the answer and the record are the ones given without it.
   */
  private proxyDecision(url: string): DecisionSource | undefined {
    if (!url.startsWith(PROXY_PREFIX)) return undefined;
    return () => this.grantResolver?.decisionContext(proxyGrantRef(url));
  }

  /** The proxy route's answer when the duplicate-member scanner did not load, as on /grant. */
  private refuseProxyWithoutScanner(res: http.ServerResponse, decision: DecisionSource | undefined): void {
    this.audit.logEvent('error', 'broker', '', '', 'denied', 'scanner-unavailable-grant', 0, decision);
    this.sendJson(res, 503, {
      error: 'Credential authorization is unavailable on this broker (see the broker audit log)',
    });
  }

  /**
   * Answer a proxied call with the downstream's status and body: as JSON when the worker parsed
   * the body as JSON, and as `text/plain` when it left it as text. No downstream header is
   * passed back.
   */
  private sendDownstreamResult(res: http.ServerResponse, result: OperationResult): void {
    const status = result.status;
    if (!Number.isInteger(status) || status < 200 || status > 599) {
      // Not a status this server can answer with: the downstream gave none, or an interim one.
      this.sendJson(res, 502, { error: 'Bad gateway' });
      return;
    }
    const headers = { 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' };
    // Statuses that carry no body (RFC 9110).
    if (status === 204 || status === 205 || status === 304) {
      res.writeHead(status, headers);
      res.end();
      return;
    }
    const isText = typeof result.body === 'string' || result.body === undefined;
    const body = isText ? ((result.body as string | undefined) ?? '') : JSON.stringify(result.body);
    res.writeHead(status, {
      'Content-Type': isText ? 'text/plain; charset=utf-8' : 'application/json',
      'Content-Length': Buffer.byteLength(body),
      ...headers,
    });
    res.end(body);
  }

  /** Read and parse request body with size limit. */
  private readBody(req: http.IncomingMessage): Promise<string> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      let size = 0;

      req.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_BODY_SIZE) {
          req.destroy();
          reject(new Error('Request body too large'));
          return;
        }
        chunks.push(chunk);
      });

      req.on('end', () => {
        resolve(Buffer.concat(chunks).toString('utf-8'));
      });

      req.on('error', reject);
    });
  }

  /** Send a JSON response with security headers. */
  private sendJson(
    res: http.ServerResponse,
    statusCode: number,
    data: unknown,
    extraHeaders?: Record<string, string>,
  ): void {
    const body = JSON.stringify(data);
    res.writeHead(statusCode, {
      ...extraHeaders,
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    });
    res.end(body);
  }

  /** Check if a Unix socket is already in use. */
  private isSocketInUse(socketPath: string): Promise<boolean> {
    return new Promise((resolve) => {
      const client = net.createConnection({ path: socketPath }, () => {
        client.end();
        resolve(true);
      });
      client.on('error', () => {
        resolve(false);
      });
    });
  }
}

/**
 * The body of a denied grant: `{ "error": "denied" }`, and beside it `reason` when the binding's
 * guard refused, the one denial with a code an agent can read.
 */
function deniedAnswer(denial: TypedDenial): { error: 'denied'; reason?: string } {
  return denial.reason === undefined ? { error: 'denied' } : { error: 'denied', reason: denial.reason };
}

/** Validate a parsed resolve request body. */
function parseResolveRequest(parsed: unknown): ResolveRequest {
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Request body must be a JSON object');
  }

  const obj = parsed as Record<string, unknown>;

  if (typeof obj.agentId !== 'string' || !obj.agentId) {
    throw new Error('Missing or invalid "agentId"');
  }

  if (typeof obj.credentialName !== 'string' || !obj.credentialName) {
    throw new Error('Missing or invalid "credentialName"');
  }

  return {
    agentId: obj.agentId,
    credentialName: obj.credentialName,
  };
}

/** Parse and validate a grant-resolve request body (AAP §6). */
function parseGrantResolveInput(body: string): GrantResolveInput {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    throw new Error('Invalid JSON');
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Request body must be a JSON object');
  }
  const obj = parsed as Record<string, unknown>;

  if (typeof obj.agentId !== 'string' || !obj.agentId) {
    throw new Error('Missing or invalid "agentId"');
  }
  if (typeof obj.grant !== 'string' || !obj.grant) {
    throw new Error('Missing or invalid "grant"');
  }
  if (!obj.atx || typeof obj.atx !== 'object') {
    throw new Error('Missing or invalid "atx"');
  }
  if (!obj.operation || typeof obj.operation !== 'object') {
    throw new Error('Missing or invalid "operation"');
  }
  const op = obj.operation as Record<string, unknown>;
  if (typeof op.method !== 'string' || typeof op.path !== 'string') {
    throw new Error('"operation" requires string "method" and "path"');
  }

  return {
    agentId: obj.agentId,
    grant: obj.grant,
    // Validated structurally here; cryptographic verification happens in the resolver.
    atx: obj.atx as GrantResolveInput['atx'],
    operation: obj.operation as GrantResolveInput['operation'],
  };
}
